package inboxd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwbind"
	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/policy"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// Limits from R-V54.
const (
	MaxPerPoll      = 100
	MaxPerWriter    = 1000
	MaxSkip         = 10000
	TmpMaxAge       = 10 * time.Minute
	RejectedMaxAge  = 7 * 24 * time.Hour
	OutcomeMaxAge   = time.Hour
	DefaultInterval = 250 * time.Millisecond
	StaleHeartbeat  = 10 * time.Second
)

// Refusal reason codes written to outcome files and the log (R-V54).
const (
	ReasonExtraLink        = "extra-link"
	ReasonExtraLinkApplied = "extra-link-applied"
	ReasonGatewayOwned     = "gateway-owned"
	ReasonNotMember        = "not-member"
	ReasonUnreadable       = "unreadable"
	ReasonNotRegular       = "not-regular"
	ReasonTooLarge         = "too-large"
	ReasonOverCap          = "over-cap"
	ReasonInvalid          = "invalid"
	ReasonSigner           = "signer"
	ReasonExpired          = "expired"
	ReasonNotInPolicy      = "not-in-policy"
	ReasonSerial           = "serial"
	OutcomeCopied          = "copied"
	OutcomeDuplicate       = "duplicate"
)

// LogSink is where inboxd sends its own records. It has the shape of the
// gateway log writer; it is defined here so this package does not import
// the log package (R-V59 log writer runs in inboxd, built elsewhere).
type LogSink interface {
	Append(ctx context.Context, r gwcore.LogRecord) error
}

// LogService is the one log writer of R-V59. inboxd hosts it in its own
// goroutine, so a slow log never delays revokes.
type LogService interface {
	Run(ctx context.Context) error
}

// Options configure the service.
type Options struct {
	OS     OS
	Layout Layout
	Config *signed.Config
	Policy *policy.Policy
	Log    LogSink    // may be nil
	Writer LogService // may be nil
	// Seen, when set, is read after each poll so every verified revoke in
	// the store is added to the seen set. Sessions read the store
	// read-only, so inboxd is the only process that writes the seen set.
	Seen     *RevokeStore
	Interval time.Duration
	// Dev skips the separate-user, group and folder-mode checks. In --dev
	// the agent and gateway are one OS user (R-V56 "--dev").
	Dev bool
}

// Service is a running inboxd.
type Service struct {
	o       Options
	gwUID   int
	skip    map[string]skipRow // inbox path + "/" + name
	release func()
	members map[string]bool // per poll: "uid/group"
	lastGC  time.Time
	// Stats, read by tests and doctor.
	Copied, Duplicates, Rejected, Skipped int
}

type skipRow struct {
	st Stat
}

// New makes a service. Call Start before Poll or Run.
func New(o Options) *Service {
	if o.Interval <= 0 {
		o.Interval = DefaultInterval
	}
	return &Service{o: o, gwUID: o.OS.UID(), skip: map[string]skipRow{}}
}

// Start runs the start checks and takes the lock. It returns the first
// fatal check as an error; the caller exits (R-V56 "Start checks").
func (s *Service) Start() error {
	for _, c := range s.Checks() {
		if !c.OK && c.Fatal {
			return fmt.Errorf("%s: %s", c.Name, c.Message)
		}
	}
	rel, err := s.o.OS.Lock(s.o.Layout.Lock())
	if err != nil {
		return fmt.Errorf("inbox lock: %v. Only one fhirctl gateway inboxd may run", err)
	}
	s.release = rel
	return nil
}

// Close releases the lock.
func (s *Service) Close() {
	if s.release != nil {
		s.release()
		s.release = nil
	}
}

// Checks are the inbox folder and group checks of R-V54 and R-V56. Other
// start checks (host-check record, R-V46 secrets) belong to other parts.
func (s *Service) Checks() []gwcore.StartupCheck {
	l := s.o.Layout
	var out []gwcore.StartupCheck
	add := func(name string, err error) {
		c := gwcore.StartupCheck{Name: name, OK: err == nil, Fatal: true}
		if err != nil {
			c.Message = err.Error()
		}
		out = append(out, c)
	}
	if s.o.Dev {
		for _, d := range []string{l.State, l.Inbox(), l.Bindings(), l.Revoke(), l.Rejected(), l.Outcome(false), l.Outcome(true), l.BindingStore(), l.RevokeStore()} {
			st, err := s.o.OS.Lstat(d)
			if err == nil && !st.Mode.IsDir() {
				err = fmt.Errorf("%s is not a folder", d)
			}
			add("folder "+d, err)
		}
		return out
	}
	gids := map[string]int{}
	for _, g := range []string{GroupBinders, GroupRevokers} {
		gid, err := s.o.OS.GroupID(g)
		if err != nil {
			add("group "+g, fmt.Errorf("group %s does not exist: %v. Create it as the setup guide says", g, err))
			continue
		}
		gids[g] = gid
		ok, err := s.o.OS.ProcessHasGroup(gid)
		if err == nil && !ok {
			err = errors.New("The gateway process does not hold the inbox groups. Restart the gateway service after adding the gateway user to them.")
		}
		add("process group "+g, err)
	}
	want := []struct {
		dir   string
		mode  fs.FileMode
		group string
	}{
		{l.State, 0o711, ""},
		{l.Inbox(), 0o711, ""},
		{l.Bindings(), fs.ModeSetgid | fs.ModeSticky | 0o770, GroupBinders},
		{l.Revoke(), fs.ModeSetgid | fs.ModeSticky | 0o770, GroupRevokers},
		{l.Rejected(), 0o700, ""},
		{l.Outcome(false), 0o750, GroupBinders},
		{l.Outcome(true), 0o750, GroupRevokers},
		{l.BindingStore(), 0o700, ""},
		{l.RevokeStore(), 0o700, ""},
	}
	for _, w := range want {
		add("folder "+w.dir, s.checkDir(w.dir, w.mode, w.group, gids))
	}
	return out
}

func (s *Service) checkDir(dir string, mode fs.FileMode, group string, gids map[string]int) error {
	st, err := s.o.OS.Lstat(dir)
	if err != nil {
		return fmt.Errorf("%s: %v. Create it as the setup guide says", dir, err)
	}
	if !st.Mode.IsDir() {
		return fmt.Errorf("%s is not a folder", dir)
	}
	if st.UID != s.gwUID {
		return fmt.Errorf("%s is owned by user ID %d, not the gateway user (%d). Fix: chown it to the gateway user", dir, st.UID, s.gwUID)
	}
	got := st.Mode & (fs.ModePerm | fs.ModeSetgid | fs.ModeSticky)
	if got != mode {
		return fmt.Errorf("%s has mode %s, needs %s. Fix: chmod %s %s", dir, octal(got), octal(mode), octal(mode), dir)
	}
	if group != "" {
		if gid, ok := gids[group]; ok && st.GID != gid {
			return fmt.Errorf("%s has group ID %d, needs %s (%d). Fix: chgrp %s %s", dir, st.GID, group, gid, group, dir)
		}
	}
	return nil
}

// octal prints a mode as chmod takes it, with setgid and sticky bits.
func octal(m fs.FileMode) string {
	v := uint32(m.Perm())
	if m&fs.ModeSetgid != 0 {
		v |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		v |= 0o1000
	}
	return fmt.Sprintf("%04o", v)
}

// Run polls until ctx ends. The log writer, when set, runs in its own
// goroutine.
func (s *Service) Run(ctx context.Context) error {
	if s.o.Writer != nil {
		go func() { _ = s.o.Writer.Run(ctx) }()
	}
	t := time.NewTicker(s.o.Interval)
	defer t.Stop()
	for {
		s.Poll(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Poll handles the revoke inbox first, then the binding inbox, then writes
// the heartbeat (R-V54, R-V56).
func (s *Service) Poll(ctx context.Context) {
	s.members = map[string]bool{}
	s.pollInbox(ctx, true)
	s.pollInbox(ctx, false)
	if s.o.Seen != nil {
		if _, err := s.o.Seen.Entries(ctx); err != nil {
			s.log(ctx, "seen", "error", "seen-set-failed", nil)
		}
	}
	now := s.o.OS.Now()
	if err := s.o.OS.Replace(s.o.Layout.Heartbeat(), []byte(now.UTC().Format(time.RFC3339Nano)+"\n"), HeartbeatMode); err != nil {
		s.log(ctx, "heartbeat", "error", "heartbeat-write-failed", nil)
	}
	if now.Sub(s.lastGC) >= time.Minute {
		s.lastGC = now
		s.gc(s.o.Layout.Rejected(), RejectedMaxAge)
		s.gc(s.o.Layout.Outcome(true), OutcomeMaxAge)
		s.gc(s.o.Layout.Outcome(false), OutcomeMaxAge)
	}
}

func (s *Service) gc(dir string, age time.Duration) {
	names, _ := s.o.OS.Names(dir)
	now := s.o.OS.Now()
	for _, n := range names {
		if st, err := s.o.OS.Lstat(path.Join(dir, n)); err == nil && now.Sub(st.MTime) > age {
			_ = s.o.OS.Remove(path.Join(dir, n))
		}
	}
}

func (s *Service) log(ctx context.Context, tool, decision, reason string, fields map[string]string) {
	if s.o.Log == nil {
		return
	}
	_ = s.o.Log.Append(ctx, gwcore.LogRecord{Time: s.o.OS.Now(), Tool: "inboxd." + tool, Decision: decision, Reason: reason, Fields: fields})
}

type pending struct {
	name string
	st   Stat
}

func (s *Service) pollInbox(ctx context.Context, revoke bool) {
	dir, group, kind := s.o.Layout.Bindings(), GroupBinders, "bindings"
	if revoke {
		dir, group, kind = s.o.Layout.Revoke(), GroupRevokers, "revoke"
	}
	names, err := s.o.OS.Names(dir)
	if err != nil {
		s.log(ctx, kind, "error", "inbox-unreadable", nil)
		return
	}
	now := s.o.OS.Now()
	perWriter := map[int]int{}
	var todo []pending
	live := map[string]bool{}
	for _, n := range names {
		p := path.Join(dir, n)
		st, err := s.o.OS.Lstat(p)
		if err != nil {
			continue
		}
		live[p] = true
		if strings.HasPrefix(n, ".tmp.") {
			if now.Sub(st.MTime) > TmpMaxAge {
				_ = s.o.OS.Remove(p)
			}
			continue
		}
		perWriter[st.UID]++
		if row, ok := s.skip[p]; ok {
			if sameEntry(row.st, st) {
				s.Skipped++
				continue
			}
			delete(s.skip, p) // name reused or entry changed: handle as new
		}
		todo = append(todo, pending{n, st})
	}
	for p := range s.skip {
		if strings.HasPrefix(p, dir+"/") && !live[p] {
			delete(s.skip, p)
		}
	}
	for writer, n := range perWriter {
		if n > MaxPerWriter {
			s.log(ctx, kind, "refused", ReasonOverCap, map[string]string{"owner_uid": strconv.Itoa(writer), "entries": strconv.Itoa(n)})
		}
	}
	handled := 0
	for _, e := range todo {
		if handled >= MaxPerPoll {
			break
		}
		handled++
		s.handle(ctx, dir, group, revoke, e, perWriter[e.st.UID] > MaxPerWriter)
	}
}

func sameEntry(a, b Stat) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.MTime.Equal(b.MTime) && a.Size == b.Size && a.Mode.Type() == b.Mode.Type()
}

func (s *Service) member(uid int, group string) bool {
	k := strconv.Itoa(uid) + "/" + group
	if v, ok := s.members[k]; ok {
		return v
	}
	ok, err := s.o.OS.IsMember(uid, group)
	v := err == nil && ok
	s.members[k] = v
	return v
}

func (s *Service) handle(ctx context.Context, dir, group string, revoke bool, e pending, overCap bool) {
	p := path.Join(dir, e.name)
	st := e.st
	if !st.Mode.IsRegular() {
		s.reject(ctx, dir, revoke, e, ReasonNotRegular)
		return
	}
	switch {
	case overCap:
		s.reject(ctx, dir, revoke, e, ReasonOverCap)
		return
	case st.UID == s.gwUID && !s.o.Dev:
		s.reject(ctx, dir, revoke, e, ReasonGatewayOwned)
		return
	case !s.o.Dev && !s.member(st.UID, group):
		s.reject(ctx, dir, revoke, e, ReasonNotMember)
		return
	case st.Nlink > 1 && !revoke:
		s.reject(ctx, dir, revoke, e, ReasonExtraLink)
		return
	}
	ost, data, err := s.o.OS.OpenRead(p, gwbind.MaxFile)
	if err != nil {
		s.reject(ctx, dir, revoke, e, ReasonUnreadable)
		return
	}
	// Judge the open handle: the name may have been swapped after lstat.
	e.st = ost
	switch {
	case !ost.Mode.IsRegular():
		s.reject(ctx, dir, revoke, e, ReasonNotRegular)
		return
	case ost.UID == s.gwUID && !s.o.Dev:
		s.reject(ctx, dir, revoke, e, ReasonGatewayOwned)
		return
	case !s.o.Dev && !s.member(ost.UID, group):
		s.reject(ctx, dir, revoke, e, ReasonNotMember)
		return
	case ost.Nlink > 1 && !revoke:
		s.reject(ctx, dir, revoke, e, ReasonExtraLink)
		return
	case int64(len(data)) > gwbind.MaxFile:
		s.reject(ctx, dir, revoke, e, ReasonTooLarge)
		return
	}
	now := s.o.OS.Now()
	var reason string
	if revoke {
		ent, err := gwbind.VerifyEntry(data, s.o.Config, s.o.Policy)
		switch {
		case err != nil:
			reason = reasonFor(err)
		case ost.Nlink > 1 && ent.Kind != gwbind.KindRevoke:
			reason = ReasonExtraLink // R-P17: only a revoke may carry a second link
		}
		if err != nil && ost.Nlink > 1 {
			reason = ReasonExtraLink
		}
	} else if _, err := gwbind.VerifyBinding(data, s.o.Config, s.o.Policy, now); err != nil {
		reason = reasonFor(err)
	}
	if reason != "" {
		s.reject(ctx, dir, revoke, e, reason)
		return
	}
	fields := map[string]string{"name_sha256": NameHash(e.name), "owner_uid": strconv.Itoa(ost.UID), "content_sha256": gwbind.ContentHash(data)}
	if ost.Mode.Perm()&0o004 != 0 {
		s.log(ctx, kindName(revoke), "allowed", "world-readable-pending-file", fields)
	}
	store := s.o.Layout.BindingStore()
	if revoke {
		store = s.o.Layout.RevokeStore()
	}
	outcome := OutcomeCopied
	err = s.o.OS.LinkNew(store, gwbind.ContentHash(data)+".json", data, StoreFileMode)
	switch {
	case errors.Is(err, ErrExist):
		outcome = OutcomeDuplicate
		s.Duplicates++
	case err != nil:
		// Leave the entry; the next poll tries again. Nothing was lost.
		s.log(ctx, kindName(revoke), "error", "copy-failed", fields)
		return
	default:
		s.Copied++
	}
	_ = s.o.OS.Remove(p)
	if ost.Nlink > 1 {
		s.removeOtherNames(dir, ost)
		fields["reason"] = ReasonExtraLinkApplied
		s.log(ctx, kindName(revoke), "allowed", ReasonExtraLinkApplied, fields)
	}
	s.writeOutcome(revoke, e.name, outcome)
	s.log(ctx, kindName(revoke), "allowed", outcome, fields)
}

// removeOtherNames removes every other name in dir for the same file
// (R-P17: "every name for it that inboxd can see in the inbox").
func (s *Service) removeOtherNames(dir string, st Stat) {
	names, _ := s.o.OS.Names(dir)
	for _, n := range names {
		if o, err := s.o.OS.Lstat(path.Join(dir, n)); err == nil && o.Dev == st.Dev && o.Ino == st.Ino {
			_ = s.o.OS.Remove(path.Join(dir, n))
		}
	}
}

func kindName(revoke bool) string {
	if revoke {
		return "revoke"
	}
	return "bindings"
}

func reasonFor(err error) string {
	switch {
	case errors.Is(err, gwbind.ErrSigner):
		return ReasonSigner
	case errors.Is(err, gwbind.ErrExpired):
		return ReasonExpired
	case errors.Is(err, gwbind.ErrNotInPolicy):
		return ReasonNotInPolicy
	case errors.Is(err, gwbind.ErrSerial):
		return ReasonSerial
	}
	return ReasonInvalid
}

// reject renames an entry into rejected, or puts it on the skip list when it
// cannot be moved, and writes the outcome. It never deletes silently.
func (s *Service) reject(ctx context.Context, dir string, revoke bool, e pending, reason string) {
	s.Rejected++
	fields := map[string]string{"name_sha256": NameHash(e.name), "owner_uid": strconv.Itoa(e.st.UID)}
	if reason == ReasonExtraLink {
		fields["note"] = "the owner shown wrote the file and may not be the person who added the link"
	}
	to := path.Join(s.o.Layout.Rejected(), NameHash(e.name)+"."+strconv.FormatInt(s.o.OS.Now().UnixNano(), 10))
	if err := s.o.OS.Rename(path.Join(dir, e.name), to); err != nil {
		if len(s.skip) < MaxSkip {
			s.skip[path.Join(dir, e.name)] = skipRow{st: e.st}
		} else {
			s.log(ctx, kindName(revoke), "error", "skip-list-full", fields)
		}
	}
	s.writeOutcome(revoke, e.name, reason)
	s.log(ctx, kindName(revoke), "refused", reason, fields)
}

func (s *Service) writeOutcome(revoke bool, name, outcome string) {
	_ = s.o.OS.Replace(path.Join(s.o.Layout.Outcome(revoke), NameHash(name)), []byte(outcome+"\n"), OutcomeFileMode)
}

// SkipLen is the size of the skip list, for doctor.
func (s *Service) SkipLen() int { return len(s.skip) }
