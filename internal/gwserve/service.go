// Package gwserve answers the gateway's tool calls: fhir_search, fhir_read,
// fhir_count and fhir_explain_policy.
//
// Each call goes through the same steps: the inbox heartbeat must be fresh,
// the agent must hold an active binding that is not revoked, the call must
// fit the agent's limits, the policy must allow it, and it must stay inside
// the bound patients. Every resource from the FHIR server is checked against
// the bound patients (R-V9), released by the policy (types, labels,
// categories, fields), then masked and scrubbed. Every call is logged
// through the single log writer, with parameter values and patient ids
// replaced by keyed hashes (R-V38). If the log write fails, the call returns
// nothing.
//
// The parts it relies on (binding store, revoke store, heartbeat, log
// writer, upstream) are gwcore interfaces. Milestone 1 builds most of them in
// other packages. Until they are merged, only the --dev wiring in this
// package exists, and the command refuses to run without --dev.
package gwserve

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/gwlog"
	"github.com/Nirmitee-tech/fhirctl/internal/mask"
	"github.com/Nirmitee-tech/fhirctl/internal/mcp"
	"github.com/Nirmitee-tech/fhirctl/internal/policy"
	"github.com/Nirmitee-tech/fhirctl/internal/scrub"
)

// Defaults.
const (
	DefaultMaxHeartbeat = 10 * time.Second
	DefaultCountCap     = 1000
	DefaultByteCap      = 8 << 20
	// DefaultResponseCap is the most upstream bytes one read or search may
	// return to the agent. Judgement, not measured: 50 masked records are far
	// smaller, and an upstream padding a record would pass it otherwise.
	DefaultResponseCap = 4 << 20
	// DefaultConcurrent is the most calls one session runs at once. The stdio
	// server handles one call at a time today; this guards other transports.
	DefaultConcurrent = 4
)

// Config wires one service.
type Config struct {
	Policy       *policy.Policy
	PolicyHash   string
	Agent        string // agent name in the policy
	Identity     gwcore.IdentitySource
	Bindings     gwcore.BindingStore
	Revoke       gwcore.RevokeChecker
	Heartbeat    gwcore.Heartbeat
	Log          gwcore.LogWriter
	Upstream     gwcore.Upstream
	UpstreamBase string
	HMACKey      []byte
	Dev          bool
	Now          func() time.Time
	MaxHeartbeat time.Duration
	CountCap     int // most records a count may read
	ByteCap      int // most bytes a count may read
	ResponseCap  int // most upstream bytes a read or search may return
	// Current, when set, is asked at the start of every call for the policy
	// in force. A different hash switches this session to the new policy
	// for new calls (a signed reload). An error refuses the call, for
	// example an attestation that has expired since start.
	Current func(ctx context.Context) (*policy.Policy, string, error)
	// Shared holds the limits and session records every gateway process of
	// the deployment shares (inboxd). When nil, this process counts alone,
	// which is right only for one process (--dev and tests).
	Shared     Shared
	Concurrent int // most calls running at once in this session
}

// Shared is the shared counter store (gwlog.Client in a real gateway).
type Shared interface {
	Take(ctx context.Context, agent string, perMinute, perDay int) error
	Session(ctx context.Context, agent, binding string, bindingEnd time.Time) (string, bool, error)
}

// ErrSharedLimit is what Shared.Take returns when a limit is used up. Any
// other error means the counters could not be reached.
var ErrSharedLimit = gwlog.ErrLimit

// Service is the mcp.Handler for one gateway process.
type Service struct {
	cfg    Config
	agent  *policy.Agent
	caller gwcore.Caller
	keyID  string

	running chan struct{}
	cursors map[string]*cursor // paging state, held here; the agent sees only the ID

	mu    sync.Mutex
	calls []time.Time // call times in the last day, for per-minute and per-day limits
}

// Errors from New.
var (
	ErrRawMode  = errors.New("the agent's policy asks for raw mode, which this release refuses in every case")
	ErrDevSetup = errors.New("--dev needs dev_marker in the policy and the upstream listed under dev_servers")
	ErrConfig   = errors.New("gateway configuration is incomplete")
	ErrPolicy   = errors.New("policy check refuses this policy")
)

// New checks the configuration and establishes the caller.
func New(ctx context.Context, cfg Config) (*Service, error) {
	if cfg.Policy == nil || cfg.Identity == nil || cfg.Bindings == nil || cfg.Revoke == nil ||
		cfg.Heartbeat == nil || cfg.Log == nil || cfg.Upstream == nil || len(cfg.HMACKey) < 16 {
		return nil, ErrConfig
	}
	a, err := cfg.Policy.Agent(cfg.Agent)
	if err != nil {
		return nil, err
	}
	if rep := policy.Check(cfg.Policy); len(rep.Refusals) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrPolicy, strings.Join(rep.Refusals, " "))
	}
	if a.Masking == policy.MaskingRaw {
		return nil, ErrRawMode
	}
	if cfg.Dev && (cfg.Policy.DevMarker == nil || !contains(cfg.Policy.DevServers, cfg.UpstreamBase)) {
		return nil, ErrDevSetup
	}
	caller, err := cfg.Identity.Caller(ctx)
	if err != nil {
		return nil, fmt.Errorf("the caller could not be identified: %w", err)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MaxHeartbeat == 0 {
		cfg.MaxHeartbeat = DefaultMaxHeartbeat
	}
	if cfg.CountCap == 0 {
		cfg.CountCap = DefaultCountCap
	}
	if cfg.ResponseCap == 0 {
		cfg.ResponseCap = DefaultResponseCap
	}
	if cfg.Concurrent == 0 {
		cfg.Concurrent = DefaultConcurrent
	}
	if cfg.ByteCap == 0 {
		cfg.ByteCap = DefaultByteCap
	}
	return &Service{cfg: cfg, agent: a, caller: caller, keyID: gwlog.HMACKeyID(cfg.HMACKey), running: make(chan struct{}, cfg.Concurrent), cursors: map[string]*cursor{}}, nil
}

// Tools returns the fixed tools.
func (s *Service) Tools() []mcp.Tool { return Tools() }

// Caller is who this process serves.
func (s *Service) Caller() gwcore.Caller { return s.caller }

// Agent is the policy agent this session serves.
func (s *Service) Agent() string { return s.cfg.Agent }

// KeyID names the HMAC key used in the log.
func (s *Service) KeyID() string { return s.keyID }

// outcome is what one tool produced, before logging.
type outcome struct {
	result   mcp.Result
	decision string
	reason   string
	fields   map[string]string
	// noLog skips the log record: inboxd, which hosts the log writer, did
	// not answer, so a log write would only wait out its own timeout and the
	// refusal would pass the 2-second limit.
	noLog bool
}

func refused(msg, reason string) outcome {
	return outcome{result: errResult(msg), decision: "refused", reason: reason, fields: map[string]string{}}
}

func errResult(msg string) mcp.Result {
	b, _ := json.Marshal(map[string]string{"error": msg})
	return mcp.Result{Text: string(b), IsError: true}
}

// Call runs one tool call.
func (s *Service) Call(ctx context.Context, name string, args json.RawMessage) mcp.Result {
	now := s.cfg.Now()
	rec := gwcore.LogRecord{Time: now, Agent: s.caller.Username, Tool: name}
	var out outcome
	select {
	case s.running <- struct{}{}:
		out = s.call(ctx, name, args, now, &rec)
		<-s.running
	default:
		out = refused(MsgBusy, "concurrency")
	}
	rec.Decision, rec.Reason = out.decision, out.reason
	sess := rec.Fields["session"]
	rec.Fields = out.fields
	if sess != "" {
		rec.Fields["session"] = sess
	}
	rec.Fields["policy_hash"] = s.cfg.PolicyHash
	rec.Fields["hmac_key_id"] = s.keyID
	rec.Fields["base_url"] = s.cfg.UpstreamBase
	rec.Fields["launcher"] = s.caller.Launcher
	if s.cfg.Dev {
		rec.Fields["dev"] = "signatures prove nothing in --dev"
	}
	if out.noLog {
		return out.result
	}
	if err := s.cfg.Log.Append(ctx, rec); err != nil {
		return errResult(MsgLogFailed)
	}
	return out.result
}

// refresh applies a reloaded policy before a call. It returns a refusal when
// the policy in force cannot be confirmed.
func (s *Service) refresh(ctx context.Context) *outcome {
	if s.cfg.Current == nil {
		return nil
	}
	pol, hash, err := s.cfg.Current(ctx)
	if err != nil {
		o := refused(MsgAttestation, "attestation")
		return &o
	}
	s.mu.Lock()
	old := s.cfg.PolicyHash
	if hash == old {
		s.mu.Unlock()
		return nil
	}
	a, err := pol.Agent(s.cfg.Agent)
	if err != nil || a.Masking == policy.MaskingRaw {
		s.mu.Unlock()
		o := refused(MsgNoBinding, "agent-not-in-reloaded-policy")
		return &o
	}
	s.cfg.Policy, s.cfg.PolicyHash, s.agent = pol, hash, a
	s.mu.Unlock()
	_ = s.cfg.Log.Append(ctx, gwcore.LogRecord{Time: s.cfg.Now(), Agent: s.caller.Username, Tool: "policy-reload", Decision: "allowed",
		Fields: map[string]string{"policy_hash_before": old, "policy_hash": hash}})
	return nil
}

func (s *Service) call(ctx context.Context, name string, args json.RawMessage, now time.Time, rec *gwcore.LogRecord) outcome {
	if o := s.refresh(ctx); o != nil {
		return *o
	}
	if age, err := s.cfg.Heartbeat.Age(); err != nil || age > s.cfg.MaxHeartbeat {
		return refused(MsgInbox, "heartbeat-stale")
	}
	// Bindings and revokes name the agent as the policy does; the caller's
	// OS user is checked by the binding store the session was given.
	b, err := s.cfg.Bindings.Current(s.cfg.Agent)
	if err != nil || len(b.PatientRefs) == 0 || (!b.NotAfter.IsZero() && now.After(b.NotAfter)) {
		return refused(MsgNoBinding, "no-binding")
	}
	rec.Person, rec.BindingID = b.Person, b.ID
	revoked, err := s.cfg.Revoke.Revoked(s.cfg.Agent, b.ID)
	if err != nil || revoked {
		return refused(MsgRevoked, "revoked")
	}
	if s.cfg.Shared != nil {
		if err := s.cfg.Shared.Take(ctx, s.cfg.Agent, s.agent.Limits.PerMinute, s.agent.Limits.PerDay); err != nil {
			if errors.Is(err, ErrSharedLimit) {
				return refused(MsgLimit, "limit")
			}
			o := refused(MsgInbox, "counters-unavailable")
			o.noLog = true
			return o
		}
		id, _, err := s.cfg.Shared.Session(ctx, s.cfg.Agent, b.ID, b.NotAfter)
		if err != nil {
			o := refused(MsgInbox, "counters-unavailable")
			o.noLog = true
			return o
		}
		rec.Fields = map[string]string{"session": id}
	} else if !s.take(now) {
		return refused(MsgLimit, "limit")
	}
	bound := map[string]bool{}
	var ids []string
	for _, r := range b.PatientRefs {
		id := strings.TrimPrefix(r, "Patient/")
		bound[id] = true
		ids = append(ids, id)
	}
	sort.Strings(ids)
	c := &compartment{base: s.cfg.UpstreamBase, bound: bound, nonPatient: map[string]bool{}, binding: b.ID}
	for _, t := range s.agent.NonPatientTypes {
		c.nonPatient[t] = true
	}
	var out outcome
	switch name {
	case ToolRead:
		out = s.read(ctx, args, c)
	case ToolSearch:
		out = s.search(ctx, args, c)
	case ToolCount:
		out = s.count(ctx, args, c, ids)
	default:
		out = s.explain(args, len(ids))
	}
	out.fields["signer"] = b.Signer
	if b.Signer != b.Person {
		out.fields["on_behalf"] = b.Person
	}
	return out
}

// take counts a call against the per-minute and per-day limits.
func (s *Service) take(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := s.calls[:0]
	minute := 0
	for _, t := range s.calls {
		if now.Sub(t) < 24*time.Hour {
			keep = append(keep, t)
			if now.Sub(t) < time.Minute {
				minute++
			}
		}
	}
	s.calls = keep
	l := s.agent.Limits
	if (l.PerMinute > 0 && minute >= l.PerMinute) || (l.PerDay > 0 && len(s.calls) >= l.PerDay) {
		return false
	}
	s.calls = append(s.calls, now)
	return true
}

// hash is the keyed HMAC of a value, bound to the upstream base (R-V38).
// hash is the keyed hash the log keeps in place of a patient id or a
// parameter value, in the log's own format, so the access report finds it.
func (s *Service) hash(v string) string { return gwlog.HMAC(s.cfg.HMACKey, s.cfg.UpstreamBase, v) }

var (
	typeRe = regexp.MustCompile(`^[A-Z][A-Za-z]{0,63}$`)
	idRe   = regexp.MustCompile(`^[A-Za-z0-9\-.]{1,64}$`)
)

// decodeArgs decodes tool arguments strictly.
func decodeArgs(raw json.RawMessage, v any) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return false
	}
	return !dec.More()
}

type readArgs struct {
	ResourceType *string `json:"resourceType"`
	ID           *string `json:"id"`
}

func (s *Service) read(ctx context.Context, raw json.RawMessage, c *compartment) outcome {
	var a readArgs
	if !decodeArgs(raw, &a) || a.ResourceType == nil || a.ID == nil || !typeRe.MatchString(*a.ResourceType) || !idRe.MatchString(*a.ID) {
		return refused(MsgArgs, "arguments")
	}
	t, id := *a.ResourceType, *a.ID
	f := map[string]string{"resource_type": t, "param_names": "id"}
	if personTypes[t] {
		f["id_hmac"] = s.hash(id)
	} else {
		f["resource_ids"] = t + "/" + id
	}
	if err := s.agent.CheckRead(t); err != nil {
		o := refused(MsgType, "type")
		o.fields = f
		return o
	}
	if personTypes[t] && !c.bound[id] {
		o := refused(MsgNotFound, "not-found")
		o.fields = f
		return o
	}
	body, err := s.cfg.Upstream.Read(ctx, t, id)
	if err != nil {
		var se *fhir.StatusError
		msg, reason := MsgUpstream, "upstream"
		if errors.As(err, &se) && (se.Status == 404 || se.Status == 410) {
			msg, reason = MsgNotFound, "not-found"
		}
		o := refused(msg, reason)
		o.fields = f
		return o
	}
	if len(body) > s.cfg.ResponseCap {
		o := refused(MsgTooLarge, "response-cap")
		o.fields = f
		return o
	}
	res, why := s.process(body, c)
	if why != "" {
		o := refused(MsgNotFound, "not-found")
		f["withheld"] = "1"
		f["withheld_reason"] = why
		o.fields = f
		return o
	}
	return s.envelope([]item{res}, f, -1)
}

type searchArgs struct {
	ResourceType *string `json:"resourceType"`
	Query        *string `json:"query"`
	Count        *int    `json:"count"`
	Cursor       *string `json:"cursor"`
}

// cursor is one search's paging state. The agent gets only its random ID, so
// it never sends an upstream URL (R-B6). A page re-runs the upstream search
// and skips what earlier pages released.
type cursor struct {
	t, q, binding string
	limit, offset int
	made          time.Time
}

// Paging limits (judgement, not measured).
const (
	cursorLife = 15 * time.Minute
	maxCursors = 100
)

// revokeEvery is how often a long fetch checks for a revoke (R-C9: an
// in-flight search stops returning data within 1 second).
const revokeEvery = 250 * time.Millisecond

var errRevokedMidway = errors.New("revoked during the call")

// errStop ends an upstream search early.
var errStop = errors.New("stop")

func (s *Service) search(ctx context.Context, raw json.RawMessage, c *compartment) outcome {
	var a searchArgs
	if !decodeArgs(raw, &a) || a.ResourceType == nil || a.Query == nil || !typeRe.MatchString(*a.ResourceType) ||
		(a.Count != nil && *a.Count < 1) {
		return refused(MsgArgs, "arguments")
	}
	t, q := *a.ResourceType, *a.Query
	f := map[string]string{"resource_type": t}
	limit := s.agent.Limits.MaxPerCall
	if a.Count != nil {
		limit = *a.Count
	}
	offset := 0
	if a.Cursor != nil {
		cur := s.takeCursor(*a.Cursor, t, q, c.binding)
		if cur == nil {
			o := refused(MsgCursor, "cursor")
			o.fields = f
			return o
		}
		offset, limit = cur.offset, cur.limit
		f["page_offset"] = strconv.Itoa(offset)
	}
	if err := s.agent.CheckRead(t); err != nil {
		o := refused(MsgType, "type")
		o.fields = f
		return o
	}
	params, perr := policy.ParseSearch(q)
	if perr == nil {
		s.paramFields(f, params)
	}
	if err := s.agent.CheckSearch(t, q, limit); err != nil {
		o := refused(MsgParam, "param")
		if errors.Is(err, policy.ErrTooMany) {
			o = refused(MsgLimit, "per-call")
		}
		o.fields = f
		return o
	}
	for _, p := range params {
		if p.Name == "_count" {
			if n, _ := strconv.Atoi(p.Value); n > 0 && n < limit {
				limit = n
			}
		}
	}
	named, inside := s.patientScope(t, params, c)
	if !named {
		o := refused(MsgPatientParam, "patient-param")
		o.fields = f
		return o
	}
	if !inside {
		// A patient outside the set returns nothing, as if it had no records.
		return s.envelope(nil, f, -1)
	}
	kept, withheld, more, err := s.page(ctx, t, params, limit, offset, c)
	if errors.Is(err, errRevokedMidway) {
		o := refused(MsgRevoked, "revoked")
		o.fields = f
		return o
	}
	if errors.Is(err, errTooLarge) {
		o := refused(MsgTooLarge, "response-cap")
		o.fields = f
		return o
	}
	if err != nil {
		o := refused(MsgUpstream, "upstream")
		o.fields = f
		return o
	}
	if withheld > 0 {
		f["withheld"] = strconv.Itoa(withheld)
	}
	out := s.envelope(kept, f, -1)
	if more {
		next := s.putCursor(&cursor{t: t, q: q, binding: c.binding, limit: limit, offset: offset + len(kept), made: s.cfg.Now()})
		out = withNext(out, next)
	}
	return out
}

// page runs the search and returns up to limit released resources after
// skipping offset of them, and whether more were released after those.
func (s *Service) page(ctx context.Context, t string, params []policy.Param, limit, offset int, c *compartment) ([]item, int, bool, error) {
	kept, withheld, err := s.fetch(ctx, t, params, offset+limit+1, c, 0)
	if err != nil {
		return nil, 0, false, err
	}
	if offset >= len(kept) {
		return nil, withheld, false, nil
	}
	kept = kept[offset:]
	more := len(kept) > limit
	if more {
		kept = kept[:limit]
	}
	return kept, withheld, more, nil
}

func (s *Service) putCursor(c *cursor) string {
	b := make([]byte, 16)
	rand.Read(b)
	id := hex.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	for k, o := range s.cursors {
		if now.Sub(o.made) > cursorLife {
			delete(s.cursors, k)
		}
	}
	if len(s.cursors) >= maxCursors {
		for k := range s.cursors { // drop any one; the oldest is not tracked
			delete(s.cursors, k)
			break
		}
	}
	s.cursors[id] = c
	return id
}

// takeCursor returns and removes the cursor id names, if it exists, is fresh,
// and was made for this search and binding. A crafted value (an upstream URL,
// another session's cursor) is never found.
func (s *Service) takeCursor(id, t, q, binding string) *cursor {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cursors[id]
	if c == nil || c.t != t || c.q != q || c.binding != binding || s.cfg.Now().Sub(c.made) > cursorLife {
		return nil
	}
	delete(s.cursors, id)
	return c
}

func withNext(o outcome, next string) outcome {
	var env map[string]any
	if json.Unmarshal(o.result.Structured, &env) != nil {
		return o
	}
	env["next"] = next
	b, _ := json.Marshal(env)
	o.result.Text, o.result.Structured = string(b), b
	o.fields["next_page"] = "yes"
	return o
}

func (s *Service) paramFields(f map[string]string, params []policy.Param) {
	var names, values []string
	for _, p := range params {
		names = append(names, p.Name)
		values = append(values, s.hash(p.Value))
	}
	f["param_names"] = strings.Join(names, ",")
	if len(values) > 0 {
		f["param_values_hmac"] = strings.Join(values, ",")
	}
}

// patientScope reports whether the search names a patient through a patient
// parameter (or _id for Patient), and whether every named patient is bound.
func (s *Service) patientScope(t string, params []policy.Param, c *compartment) (named, inside bool) {
	rule := s.agent.Read[t]
	inside = true
	for _, p := range params {
		isPatient := (t == "Patient" && p.Name == "_id") || contains(rule.PatientParams, p.Name)
		if !isPatient {
			continue
		}
		named = true
		for _, v := range strings.Split(p.Value, ",") {
			v = strings.TrimPrefix(c.normalise(v), "Patient/")
			if !c.bound[v] {
				inside = false
			}
		}
	}
	return named, inside
}

// fetch runs one upstream search and keeps up to limit released resources.
// With byteCap above zero it refuses (errCap) once the fetched bytes, before
// filtering, pass the cap, or the fetched records pass the count cap.
func (s *Service) fetch(ctx context.Context, t string, params []policy.Param, limit int, c *compartment, byteCap int) ([]item, int, error) {
	up := map[string][]string{}
	for _, p := range params {
		k := p.Name
		if p.Modifier != "" {
			k += ":" + p.Modifier
		}
		up[k] = append(up[k], p.Value)
	}
	if byteCap == 0 {
		up["_count"] = []string{strconv.Itoa(limit)}
	}
	var kept []item
	withheld, bytesRead, seen := 0, 0, 0
	lastCheck := time.Now()
	_, err := s.cfg.Upstream.Search(ctx, t, up, func(raw []byte) error {
		seen++
		if c.binding != "" && time.Since(lastCheck) >= revokeEvery {
			lastCheck = time.Now()
			if revoked, err := s.cfg.Revoke.Revoked(s.cfg.Agent, c.binding); err != nil || revoked {
				return errRevokedMidway
			}
		}
		bytesRead += len(raw)
		if byteCap > 0 && (bytesRead > byteCap || seen > s.cfg.CountCap) {
			return errCap
		}
		if byteCap == 0 && bytesRead > s.cfg.ResponseCap {
			return errTooLarge
		}
		res, why := s.process(raw, c)
		if why != "" {
			withheld++
			return nil
		}
		kept = append(kept, res)
		if byteCap == 0 && len(kept) >= limit {
			return errStop
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return nil, 0, err
	}
	return kept, withheld, nil
}

var (
	errCap      = errors.New("count cap")
	errTooLarge = errors.New("response cap")
)

type countArgs struct {
	ResourceType *string `json:"resourceType"`
	Query        *string `json:"query"`
}

func (s *Service) count(ctx context.Context, raw json.RawMessage, c *compartment, ids []string) outcome {
	var a countArgs
	if !decodeArgs(raw, &a) || a.ResourceType == nil || !typeRe.MatchString(*a.ResourceType) {
		return refused(MsgArgs, "arguments")
	}
	t, q := *a.ResourceType, ""
	if a.Query != nil {
		q = *a.Query
	}
	f := map[string]string{"resource_type": t}
	if params, err := policy.ParseSearch(q); err == nil {
		s.paramFields(f, params)
	}
	if err := s.agent.CheckRead(t); err != nil {
		o := refused(MsgType, "type")
		o.fields = f
		return o
	}
	total, withheld := 0, 0
	for _, id := range ids {
		var full string
		var err error
		if t == "Patient" {
			if err = s.agent.CheckSearch(t, q, 0); err == nil && strings.Contains("&"+q, "&_id=") {
				err = policy.ErrParamNotAllow
			}
			full = strings.Trim(q+"&_id="+id, "&")
		} else {
			full, err = s.agent.CountQuery(t, q, id)
		}
		if err != nil {
			o := refused(MsgParam, "param")
			o.fields = f
			return o
		}
		params, _ := policy.ParseSearch(full)
		kept, w, err := s.fetch(ctx, t, params, 0, c, s.cfg.ByteCap)
		if errors.Is(err, errCap) {
			o := refused(MsgCountCap, "count-cap")
			o.fields = f
			return o
		}
		if err != nil {
			o := refused(MsgUpstream, "upstream")
			o.fields = f
			return o
		}
		total += len(kept)
		withheld += w
	}
	if withheld > 0 {
		f["withheld"] = strconv.Itoa(withheld)
	}
	cnt := s.agent.CountOf(total)
	if cnt.FewerThan > 0 {
		return s.envelope(nil, f, -cnt.FewerThan)
	}
	return s.envelope(nil, f, cnt.Total)
}

// envelope builds a successful result (R-V21). total < 0 means "fewer than
// -total"; total == -1 means "count the resources".
func (s *Service) envelope(kept []item, f map[string]string, total int) outcome {
	resources := make([]json.RawMessage, 0, len(kept))
	var versions, ids, persons []string
	for _, r := range kept {
		resources = append(resources, r.body)
		if r.version != "" {
			versions = append(versions, r.version)
		}
		if personTypes[r.typ] {
			persons = append(persons, s.hash(r.id))
		} else {
			ids = append(ids, r.typ+"/"+r.id)
		}
	}
	env := map[string]any{"resources": resources, "next": nil, "masked": true}
	switch {
	case total == -1:
		env["total"] = len(resources)
	case total < 0:
		env["fewer_than"] = -total
	default:
		env["total"] = total
	}
	b, _ := json.Marshal(env)
	f["returned"] = strconv.Itoa(len(resources))
	if len(versions) > 0 {
		f["version_ids"] = strings.Join(versions, ",")
	}
	if len(ids) > 0 {
		f["resource_ids"] = strings.Join(ids, ",")
	}
	if len(persons) > 0 {
		f["patient_ids_hmac"] = strings.Join(persons, ",")
	}
	return outcome{result: mcp.Result{Text: string(b), Structured: b}, decision: "allowed", fields: f}
}

// item is one released resource and what the log keeps about it.
type item struct {
	body             []byte
	typ, id, version string
}

// process checks, releases, masks and scrubs one upstream resource. It
// returns a reason code when the resource is withheld.
func (s *Service) process(raw []byte, c *compartment) (item, string) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return item{}, "not-json"
	}
	if s.cfg.Dev && !hasTag(m, s.cfg.Policy.DevMarker) {
		return item{}, "no-dev-marker"
	}
	if why := c.check(m); why != "" {
		return item{}, why
	}
	it := item{}
	it.typ, _ = m["resourceType"].(string)
	it.id, _ = m["id"].(string)
	if meta, ok := m["meta"].(map[string]any); ok {
		it.version, _ = meta["versionId"].(string)
	}
	c.tidy(m, 0)
	tidied, _ := json.Marshal(m)
	rel, err := s.agent.Release(tidied)
	if err != nil {
		return item{}, "policy"
	}
	// Release returns valid JSON, so masking and scrubbing cannot fail here.
	masked, _ := mask.Resource(rel)
	it.body, _, _ = (&scrub.Scrubber{}).Resource(masked)
	return it, ""
}

func hasTag(m map[string]any, want *policy.Coding) bool {
	meta, _ := m["meta"].(map[string]any)
	tags, _ := meta["tag"].([]any)
	for _, x := range tags {
		t, _ := x.(map[string]any)
		if t["system"] == want.System && t["code"] == want.Code {
			return true
		}
	}
	return false
}

func (s *Service) explain(raw json.RawMessage, patients int) outcome {
	var empty struct{}
	if !decodeArgs(raw, &empty) {
		return refused(MsgArgs, "arguments")
	}
	type typeRule struct {
		Fields        []string `json:"fields"`
		Search        []string `json:"search"`
		PatientParams []string `json:"patient_params"`
	}
	types := map[string]typeRule{}
	for t, r := range s.agent.Read {
		types[t] = typeRule{Fields: r.Fields, Search: r.Search, PatientParams: r.PatientParams}
	}
	var allowed []string
	for _, l := range s.agent.AllowLabels {
		allowed = append(allowed, l.Label) // the reason is admin free text and is never shown
	}
	b, _ := json.Marshal(map[string]any{
		"readable_types":    types,
		"non_patient_types": s.agent.NonPatientTypes,
		"limits":            s.agent.Limits,
		"min_count":         s.agent.MinCount,
		"masking":           s.agent.Masking,
		"allowed_labels":    allowed,
		"denied_categories": s.agent.DenyCategories,
		"denied_codes":      s.agent.DenyCodes,
		"bound_patients":    patients,
		"never_readable":    []string{"Bundle", "Group", "List"},
	})
	return outcome{result: mcp.Result{Text: string(b)}, decision: "allowed", fields: map[string]string{}}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
