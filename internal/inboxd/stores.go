package inboxd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwbind"
	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/policy"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// Compile-time checks that the stores implement the shared ports.
var (
	_ gwcore.RevokeChecker = (*RevokeStore)(nil)
	_ gwcore.BindingStore  = (*BindingStore)(nil)
	_ gwcore.Heartbeat     = (*HeartbeatFile)(nil)
)

// ErrStale is returned when the heartbeat is older than StaleHeartbeat.
var ErrStale = errors.New("The inbox service is not running, so revokes cannot be applied. Ask the admin to check fhirctl gateway inboxd.")

// RevokeStore is a session's read-only view of the protected revoke store
// (R-C9). Entries are verified once and cached by content hash. Every entry
// ever seen is remembered in the seen file, so deleting an entry from the
// store does not lift it; the removal is logged.
type RevokeStore struct {
	OS     OS
	Layout Layout
	Config *signed.Config
	Policy *policy.Policy
	Log    LogSink
	// ReadOnly is set for gateway sessions: they read the store and the
	// seen set but never write either. Only inboxd adds to the seen set.
	ReadOnly bool

	mu      sync.Mutex
	cache   map[string]*gwbind.Entry // content hash -> verified entry
	bad     map[string]bool          // names that failed, logged once
	missing map[string]bool          // seen entries gone from the store, logged once
}

// Entries returns every entry in force or lifted, from the store and the
// seen set. Any read error is returned; callers fail closed.
func (r *RevokeStore) Entries(ctx context.Context) ([]gwbind.StoredEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cache == nil {
		r.cache, r.bad, r.missing = map[string]*gwbind.Entry{}, map[string]bool{}, map[string]bool{}
	}
	if err := r.loadSeen(); err != nil {
		return nil, err
	}
	names, err := r.OS.Names(r.Layout.RevokeStore())
	if err != nil {
		return nil, fmt.Errorf("revoke store %s cannot be read: %v", r.Layout.RevokeStore(), err)
	}
	present := map[string]bool{}
	for _, n := range names {
		h, ok := strings.CutSuffix(n, ".json")
		if !ok || len(h) != 64 {
			continue
		}
		present[h] = true
		if r.cache[h] != nil || r.bad[h] {
			continue
		}
		_, data, err := r.OS.OpenRead(path.Join(r.Layout.RevokeStore(), n), gwbind.MaxFile)
		if err != nil {
			return nil, fmt.Errorf("revoke store entry cannot be read: %v", err)
		}
		e, verr := gwbind.VerifyEntry(data, r.Config, r.Policy)
		if verr != nil || gwbind.ContentHash(data) != h {
			// A broken file is ignored and logged, so a bad file cannot stop every agent.
			r.bad[h] = true
			r.log(ctx, "revoke-entry-invalid", h)
			continue
		}
		if !r.ReadOnly {
			line := h + " " + base64.StdEncoding.EncodeToString(data) + "\n"
			if err := r.OS.Append(r.Layout.Seen(), []byte(line), StoreFileMode); err != nil {
				return nil, fmt.Errorf("revoke seen set cannot be written: %v", err)
			}
		}
		r.cache[h] = e
	}
	out := make([]gwbind.StoredEntry, 0, len(r.cache))
	for h, e := range r.cache {
		if !present[h] && !r.missing[h] {
			r.missing[h] = true
			r.log(ctx, "revoke-entry-removed", h)
		}
		out = append(out, gwbind.StoredEntry{Hash: h, Entry: e})
	}
	return out, nil
}

// loadSeen reads entries remembered from earlier reads, verifying each again.
func (r *RevokeStore) loadSeen() error {
	_, data, err := r.OS.OpenRead(r.Layout.Seen(), 64<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("revoke seen set cannot be read: %v", err)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 1<<17), 1<<17)
	for sc.Scan() {
		h, b64, ok := strings.Cut(sc.Text(), " ")
		if !ok || r.cache[h] != nil {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || gwbind.ContentHash(raw) != h {
			continue
		}
		if e, err := gwbind.VerifyEntry(raw, r.Config, r.Policy); err == nil {
			r.cache[h] = e
		}
	}
	return nil
}

func (r *RevokeStore) log(ctx context.Context, reason, hash string) {
	if r.Log != nil {
		_ = r.Log.Append(ctx, gwcore.LogRecord{Time: r.OS.Now(), Tool: "revoke-store", Decision: "error", Reason: reason,
			Fields: map[string]string{"content_sha256": hash}})
	}
}

// Revoked implements gwcore.RevokeChecker. Any error means revoked.
func (r *RevokeStore) Revoked(agent, bindingID string) (bool, error) {
	es, err := r.Entries(context.Background())
	if err != nil {
		return true, err
	}
	return gwbind.Revoked(es, agent, bindingID), nil
}

// BindingStore is a session's read-only view of the protected binding
// folder. Current returns the binding with the highest serial for an agent
// (R-V48), never one older than a binding this process already used
// (R-V11). The cross-process highest-seen value lives in the shared counters
// store, which another part owns.
type BindingStore struct {
	OS     OS
	Layout Layout
	Config *signed.Config
	Policy *policy.Policy

	mu      sync.Mutex
	raw     map[string][]byte // name -> bytes (names are content hashes, so never change)
	highest map[string]int64  // binding key -> highest serial used
}

// ErrNoBinding means no valid binding exists for the agent.
var ErrNoBinding = errors.New("no valid binding for this agent; ask a binder to run fhirctl gateway bind")

// Current implements gwcore.BindingStore. agent is the agent name in the
// policy.
func (b *BindingStore) Current(agent string) (gwcore.Binding, error) {
	return b.CurrentFor(agent, "")
}

// CurrentFor is Current limited to bindings for one agent OS user (the
// binding key on stdio is agent plus OS user). An empty osUser
// matches every OS user.
func (b *BindingStore) CurrentFor(agent, osUser string) (gwcore.Binding, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.raw == nil {
		b.raw, b.highest = map[string][]byte{}, map[string]int64{}
	}
	names, err := b.OS.Names(b.Layout.BindingStore())
	if err != nil {
		return gwcore.Binding{}, fmt.Errorf("binding folder cannot be read: %v", err)
	}
	now := b.OS.Now()
	var valid []*gwbind.Binding
	for _, n := range names {
		if !strings.HasSuffix(n, ".json") {
			continue
		}
		data, ok := b.raw[n]
		if !ok {
			_, d, err := b.OS.OpenRead(path.Join(b.Layout.BindingStore(), n), gwbind.MaxFile)
			if err != nil {
				return gwcore.Binding{}, fmt.Errorf("binding copy cannot be read: %v", err)
			}
			data = d
			b.raw[n] = d
		}
		// Verified at every call: expiry depends on the time.
		if v, err := gwbind.VerifyBinding(data, b.Config, b.Policy, now); err == nil && v.Agent == agent && (osUser == "" || v.OSUser == osUser) {
			valid = append(valid, v)
		}
	}
	var best *gwbind.Binding
	for _, v := range valid {
		if c := gwbind.Newest(valid, v.Key(), b.highest[v.Key()]); c != nil && (best == nil || c.Serial > best.Serial) {
			best = c
		}
	}
	if best == nil {
		return gwcore.Binding{}, ErrNoBinding
	}
	b.highest[best.Key()] = best.Serial
	return best.Core(), nil
}

// HeartbeatFile reads the age of the inboxd heartbeat from its
// modification time (R-V56).
type HeartbeatFile struct {
	OS     OS
	Layout Layout
}

// Age implements gwcore.Heartbeat. A missing file is an error.
func (h *HeartbeatFile) Age() (time.Duration, error) {
	st, err := h.OS.Lstat(h.Layout.Heartbeat())
	if err != nil {
		return 0, fmt.Errorf("inboxd heartbeat %s is missing: %v", h.Layout.Heartbeat(), err)
	}
	return h.OS.Now().Sub(st.MTime), nil
}

// Fresh returns ErrStale when the heartbeat is missing or older than
// StaleHeartbeat. Sessions call it before every call.
func Fresh(h gwcore.Heartbeat) error {
	age, err := h.Age()
	if err != nil || age > StaleHeartbeat {
		return ErrStale
	}
	return nil
}
