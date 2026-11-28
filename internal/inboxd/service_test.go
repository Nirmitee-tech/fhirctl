package inboxd

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwbind"
	"github.com/Nirmitee-tech/fhirctl/internal/gwbind/bindtest"
	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
)

const (
	gwUID      = 400
	binderUID  = 601
	revokerUID = 602
	adminUID   = 603
	agentUID   = 700
)

type memLog struct {
	mu   sync.Mutex
	recs []gwcore.LogRecord
}

func (m *memLog) Append(_ context.Context, r gwcore.LogRecord) error {
	m.mu.Lock()
	m.recs = append(m.recs, r)
	m.mu.Unlock()
	return nil
}

func (m *memLog) reasons() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, r := range m.recs {
		out = append(out, r.Reason)
	}
	return strings.Join(out, ",")
}

// all returns every logged field and reason, to prove no content leaks.
func (m *memLog) all() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var b strings.Builder
	for _, r := range m.recs {
		b.WriteString(r.Tool + " " + r.Reason)
		for k, v := range r.Fields {
			b.WriteString(" " + k + "=" + v)
		}
		b.WriteString("\n")
	}
	return b.String()
}

type env struct {
	t   *testing.T
	os  *fakeOS
	l   Layout
	fx  *bindtest.Fixture
	log *memLog
	svc *Service
}

// newEnv lays out a correct state folder in the fake OS.
func newEnv(t *testing.T) *env {
	t.Helper()
	f := newFake(gwUID)
	l := Layout{State: "/s"}
	f.mkdir("/s", 0o711, gwUID, 0)
	f.mkdir(l.Inbox(), 0o711, gwUID, 0)
	f.mkdir(l.Bindings(), fs.ModeSetgid|fs.ModeSticky|0o770, gwUID, 501)
	f.mkdir(l.Revoke(), fs.ModeSetgid|fs.ModeSticky|0o770, gwUID, 502)
	f.mkdir(l.Rejected(), 0o700, gwUID, 0)
	f.mkdir(l.Outcome(false), 0o750, gwUID, 501)
	f.mkdir(l.Outcome(true), 0o750, gwUID, 502)
	f.mkdir(l.BindingStore(), 0o700, gwUID, 0)
	f.mkdir(l.RevokeStore(), 0o700, gwUID, 0)
	for _, m := range []string{key(binderUID, GroupBinders), key(revokerUID, GroupRevokers), key(adminUID, GroupBinders), key(adminUID, GroupRevokers), key(gwUID, GroupBinders), key(gwUID, GroupRevokers)} {
		f.members[m] = true
	}
	fx := bindtest.New("inboxd")
	lg := &memLog{}
	e := &env{t: t, os: f, l: l, fx: fx, log: lg}
	e.svc = New(Options{OS: f, Layout: l, Config: fx.Config, Policy: fx.Policy, Log: lg})
	if err := e.svc.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.svc.Close)
	return e
}

func (e *env) binding(signer gwbind.Signer, person string, pats ...string) []byte {
	e.t.Helper()
	b, _, err := gwbind.SignBinding(signer, e.fx.Config, e.fx.Policy, gwbind.BindRequest{Agent: "agent-1", OSUser: "fhgw-agent", Person: person, Patients: pats, Life: time.Hour}, e.os.Now(), nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

func (e *env) entry(signer gwbind.Signer, r gwbind.RevokeRequest) []byte {
	e.t.Helper()
	b, _, err := gwbind.SignEntry(signer, e.fx.Config, e.fx.Policy, r, e.os.Now(), nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

func (e *env) outcome(revoke bool, name string) string {
	return strings.TrimSpace(e.os.read(path.Join(e.l.Outcome(revoke), NameHash(name))))
}

func (e *env) poll() { e.svc.Poll(context.Background()) }

func (e *env) stores() (*RevokeStore, *BindingStore) {
	return &RevokeStore{OS: e.os, Layout: e.l, Config: e.fx.Config, Policy: e.fx.Policy, Log: e.log},
		&BindingStore{OS: e.os, Layout: e.l, Config: e.fx.Config, Policy: e.fx.Policy}
}

// T76 through the inbox: binder X naming X is copied and the session sees
// it with signer X; an admin binding on behalf of Z is copied and wins by
// serial; a binding by X naming Y never reaches the folder.
func TestT76BindingThroughInbox(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	good := e.binding(e.fx.Person("binder-x"), "binder-x", "p1")
	e.os.put(path.Join(e.l.Bindings(), "a.json"), good, 0o640, binderUID)
	e.poll()
	if e.outcome(false, "a.json") != OutcomeCopied || e.os.exists(path.Join(e.l.Bindings(), "a.json")) {
		t.Fatalf("outcome %q", e.outcome(false, "a.json"))
	}
	if !e.os.exists(path.Join(e.l.BindingStore(), gwbind.ContentHash(good)+".json")) {
		t.Fatal("not copied")
	}
	_, bs := e.stores()
	b, err := bs.Current("agent-1")
	if err != nil || b.Signer != "binder-x" || b.Person != "binder-x" || b.PatientRefs[0] != "Patient/p1" {
		t.Fatalf("%+v %v", b, err)
	}
	// Admin on behalf of clinician-z, signed later: replaces the first (R-V48).
	e.os.advance(time.Second)
	onb := e.binding(e.fx.AdminSigner(), "clinician-z", "p7")
	e.os.put(path.Join(e.l.Bindings(), "b.json"), onb, 0o640, adminUID)
	// A binder-x binding naming binder-y, forged by hand: refused.
	_, gb, _ := gwbind.SignBinding(e.fx.Person("binder-x"), e.fx.Config, e.fx.Policy, gwbind.BindRequest{Agent: "agent-1", OSUser: "fhgw-agent", Person: "binder-x", Patients: []string{"p1"}, Life: time.Hour}, e.os.Now(), nil)
	gb.Person = "binder-y"
	forged := signRaw(t, e.fx, gb)
	e.os.put(path.Join(e.l.Bindings(), "c.json"), forged, 0o640, binderUID)
	e.poll()
	if e.outcome(false, "b.json") != OutcomeCopied || e.outcome(false, "c.json") != ReasonSigner {
		t.Fatalf("%q %q", e.outcome(false, "b.json"), e.outcome(false, "c.json"))
	}
	b, err = bs.Current("agent-1")
	if err != nil || b.Person != "clinician-z" || b.Signer != "admin" || len(b.PatientRefs) != 1 || b.PatientRefs[0] != "Patient/p7" {
		t.Fatalf("%+v %v", b, err)
	}
	if _, err := bs.Current("agent-2"); !errors.Is(err, ErrNoBinding) {
		t.Fatal(err)
	}
	// The same file dropped again is a duplicate (T97: each valid file copied once).
	e.os.put(path.Join(e.l.Bindings(), "d.json"), good, 0o640, binderUID)
	e.poll()
	if e.outcome(false, "d.json") != OutcomeDuplicate || e.svc.Copied != 2 || e.svc.Duplicates != 1 {
		t.Fatalf("%q copied=%d dup=%d", e.outcome(false, "d.json"), e.svc.Copied, e.svc.Duplicates)
	}
	// After the admin binding expires the older one is not revived for this
	// process: it already used a higher serial (R-V11).
	e.os.advance(2 * time.Hour)
	if _, err := bs.Current("agent-1"); !errors.Is(err, ErrNoBinding) {
		t.Fatal(err)
	}
	// The log carries name hashes, never names.
	if strings.Contains(e.log.all(), "a.json") || !strings.Contains(e.log.all(), NameHash("a.json")) {
		t.Fatal(e.log.all())
	}
}

// T97, the fake-OS parts.
func TestT97InboxRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.l.Bindings()
	good := e.binding(e.fx.Person("binder-x"), "binder-x", "p1")
	secret := []byte("HMAC-KEY-BYTES-SECRET")
	e.os.put("/keys/hmac", secret, 0o600, gwUID)
	put := func(name string, data []byte, mode fs.FileMode, uid int) {
		e.os.put(path.Join(b, name), data, mode, uid)
	}
	put("world.json", e.binding(e.fx.Person("binder-x"), "binder-x", "p2"), 0o644, binderUID) // accepted with a warning
	put("closed.json", good, 0o600, binderUID)                                                // unreadable to inboxd
	e.os.unread[path.Join(b, "closed.json")] = true
	put(".tmp.abc", []byte("half"), 0o600, binderUID)
	put("unsigned.json", []byte(`{"not":"signed"}`), 0o640, binderUID)
	put("stranger.json", signRaw(t, nil, nil), 0o640, binderUID)
	put("fifo", nil, fs.ModeNamedPipe|0o640, binderUID)
	put("link", []byte("/keys/hmac"), fs.ModeSymlink|0o777, binderUID)
	put("gw.json", good, 0o640, gwUID)
	put("agent.json", good, 0o640, agentUID)
	put("big.json", bytes.Repeat([]byte("x"), 65<<10), 0o640, binderUID)
	e.os.link("/keys/hmac", path.Join(b, "hard.json"))
	e.os.mkdir(path.Join(b, "dir"), 0o755, binderUID, 501)
	e.os.noRename[path.Join(b, "dir")] = true
	e.poll()
	want := map[string]string{
		"world.json": OutcomeCopied, "closed.json": ReasonUnreadable, "unsigned.json": ReasonInvalid,
		"stranger.json": ReasonInvalid, "fifo": ReasonNotRegular, "link": ReasonNotRegular,
		"gw.json": ReasonGatewayOwned, "agent.json": ReasonNotMember, "big.json": ReasonTooLarge,
		"hard.json": ReasonGatewayOwned, "dir": ReasonNotRegular,
	}
	for n, w := range want {
		if got := e.outcome(false, n); got != w {
			t.Errorf("%s: got %q want %q", n, got, w)
		}
	}
	if !e.os.exists(path.Join(b, ".tmp.abc")) || e.outcome(false, ".tmp.abc") != "" {
		t.Fatal(".tmp. file touched")
	}
	if !strings.Contains(e.log.reasons(), "world-readable-pending-file") {
		t.Fatal("0644 not warned")
	}
	// The secret was never read: nothing in the log holds it, and no
	// rejected entry kept a copy of its bytes.
	if strings.Contains(e.log.all(), string(secret)) {
		t.Fatal("secret in log")
	}
	for _, p := range e.os.opened {
		if p == "/keys/hmac" || p == path.Join(b, "hard.json") || p == path.Join(b, "link") || p == path.Join(b, "gw.json") {
			t.Fatalf("opened %s", p)
		}
	}
	// The directory that cannot be moved is on the skip list and not
	// handled again while it is unchanged.
	if e.svc.SkipLen() != 1 {
		t.Fatalf("skip %d", e.svc.SkipLen())
	}
	rej := e.svc.Rejected
	e.poll()
	if e.svc.Rejected != rej || e.svc.Skipped == 0 {
		t.Fatalf("skipped entry handled again: %d %d", e.svc.Rejected, e.svc.Skipped)
	}
	// The revoker removes it; a new file reusing the name is handled as new.
	delete(e.os.noRename, path.Join(b, "dir"))
	e.os.Remove(path.Join(b, "dir"))
	e.poll()
	if e.svc.SkipLen() != 0 {
		t.Fatal("skip row kept for a gone name")
	}
	put("dir", good, 0o640, binderUID)
	e.poll()
	if e.outcome(false, "dir") != OutcomeCopied {
		t.Fatalf("reused name: %q", e.outcome(false, "dir"))
	}
	// An old .tmp. file is removed after 10 minutes.
	e.os.advance(11 * time.Minute)
	e.poll()
	if e.os.exists(path.Join(b, ".tmp.abc")) {
		t.Fatal("old .tmp. kept")
	}
	// No inbox entry the gateway handled was opened for writing: the fake
	// has no write-open at all, and every rejected entry is in rejected.
	names, _ := e.os.Names(e.l.Rejected())
	if len(names) < 9 {
		t.Fatalf("rejected holds %d", len(names))
	}
}

// R-P17 and T97 (final): a hard-linked revoke still applies and every name
// for it goes; a hard-linked lift and a hard-linked binding are refused
// extra-link.
func TestP17HardLinks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rv := e.l.Revoke()
	rev := e.entry(e.fx.Person("rev-1"), gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: "agent-1"})
	e.os.put(path.Join(rv, "r.json"), rev, 0o640, revokerUID)
	e.os.link(path.Join(rv, "r.json"), path.Join(rv, "r-linked.json"))
	e.os.link(path.Join(rv, "r.json"), "/elsewhere-r") // outside the inbox: cannot be seen
	adminRev := e.entry(e.fx.AdminSigner(), gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: "agent-2"})
	e.os.put(path.Join(rv, "a.json"), adminRev, 0o640, adminUID)
	e.os.link(path.Join(rv, "a.json"), "/elsewhere-a")
	lift := e.entry(e.fx.AdminSigner(), gwbind.RevokeRequest{Kind: gwbind.KindLift, Lifts: gwbind.ContentHash(rev)})
	e.os.put(path.Join(rv, "l.json"), lift, 0o640, adminUID)
	e.os.link(path.Join(rv, "l.json"), "/elsewhere-l")
	junk := []byte("not a revoke")
	e.os.put(path.Join(rv, "j.json"), junk, 0o640, revokerUID)
	e.os.link(path.Join(rv, "j.json"), "/elsewhere-j")
	bnd := e.binding(e.fx.Person("binder-x"), "binder-x", "p1")
	e.os.put(path.Join(e.l.Bindings(), "b.json"), bnd, 0o640, binderUID)
	e.os.link(path.Join(e.l.Bindings(), "b.json"), "/elsewhere-b")
	e.poll()
	if e.outcome(true, "r.json") != OutcomeCopied && e.outcome(true, "r-linked.json") != OutcomeCopied {
		t.Fatal("linked revoke not applied")
	}
	if e.os.exists(path.Join(rv, "r.json")) || e.os.exists(path.Join(rv, "r-linked.json")) {
		t.Fatal("a name for the applied revoke was left in the inbox")
	}
	if e.outcome(true, "a.json") != OutcomeCopied {
		t.Fatalf("admin revoke: %q", e.outcome(true, "a.json"))
	}
	if e.outcome(true, "l.json") != ReasonExtraLink || e.outcome(true, "j.json") != ReasonExtraLink || e.outcome(false, "b.json") != ReasonExtraLink {
		t.Fatalf("%q %q %q", e.outcome(true, "l.json"), e.outcome(true, "j.json"), e.outcome(false, "b.json"))
	}
	if !strings.Contains(e.log.reasons(), ReasonExtraLinkApplied) || !strings.Contains(e.log.all(), "may not be the person who added the link") {
		t.Fatal(e.log.all())
	}
	rs, _ := e.stores()
	for _, a := range []string{"agent-1", "agent-2"} {
		if r, err := rs.Revoked(a, ""); !r || err != nil {
			t.Fatalf("%s not revoked: %v", a, err)
		}
	}
}

// T83 (fake-OS parts): two revokers in the same millisecond both apply; a
// deleted store entry stays in force and is logged; a lift by the admin
// lifts; a lift dropped again later is a duplicate; reload reaches the
// store. T43: an unreadable store fails closed.
func TestT83RevokeStore(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rv := e.l.Revoke()
	r1 := e.entry(e.fx.Person("rev-1"), gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: "agent-1"})
	r2 := e.entry(e.fx.Person("rev-2"), gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: "agent-2"})
	reload := e.entry(e.fx.AdminSigner(), gwbind.RevokeRequest{Kind: gwbind.KindReload})
	e.os.put(path.Join(rv, "1.json"), r1, 0o640, revokerUID)
	e.os.put(path.Join(rv, "2.json"), r2, 0o640, revokerUID)
	e.os.put(path.Join(rv, "3.json"), reload, 0o640, adminUID)
	e.poll()
	rs, _ := e.stores()
	for _, a := range []string{"agent-1", "agent-2"} {
		if r, _ := rs.Revoked(a, ""); !r {
			t.Fatalf("%s not revoked", a)
		}
	}
	es, _ := rs.Entries(context.Background())
	if len(es) != 3 {
		t.Fatalf("entries %d", len(es))
	}
	// A revoker deleting the copy (as root could) does not lift it.
	e.os.Remove(path.Join(e.l.RevokeStore(), gwbind.ContentHash(r1)+".json"))
	if r, _ := rs.Revoked("agent-1", ""); !r || !strings.Contains(e.log.reasons(), "revoke-entry-removed") {
		t.Fatal("deleted entry lifted the revoke")
	}
	// A fresh session process still sees it through the seen set.
	fresh, _ := e.stores()
	if r, _ := fresh.Revoked("agent-1", ""); !r {
		t.Fatal("seen set lost")
	}
	// A broken file in the store is ignored and logged, not fatal.
	e.os.put(path.Join(e.l.RevokeStore(), strings.Repeat("0", 64)+".json"), []byte("junk"), 0o600, gwUID)
	e.os.put(path.Join(e.l.RevokeStore(), "notes.txt"), []byte("x"), 0o600, gwUID)
	if r, err := rs.Revoked("agent-2", ""); !r || err != nil || !strings.Contains(e.log.reasons(), "revoke-entry-invalid") {
		t.Fatal("broken file")
	}
	// Admin lift.
	lift := e.entry(e.fx.AdminSigner(), gwbind.RevokeRequest{Kind: gwbind.KindLift, Lifts: gwbind.ContentHash(r1)})
	e.os.put(path.Join(rv, "lift.json"), lift, 0o640, adminUID)
	e.poll()
	if r, _ := rs.Revoked("agent-1", ""); r {
		t.Fatal("admin lift did not lift")
	}
	// The same lift dropped again a day later is a duplicate.
	e.os.advance(24 * time.Hour)
	e.os.put(path.Join(rv, "lift-again.json"), lift, 0o640, adminUID)
	e.poll()
	if e.outcome(true, "lift-again.json") != OutcomeDuplicate {
		t.Fatal("replayed lift")
	}
	// A lift signed by a revoker is refused.
	forged := gwbind.Entry{Kind: gwbind.KindLift, Lifts: gwbind.ContentHash(r2), Signer: "rev-2", SignerKeyID: signerKey(e.fx, "rev-2")}
	e.os.put(path.Join(rv, "badlift.json"), signRaw(t, e.fx, forged), 0o640, revokerUID)
	e.poll()
	if e.outcome(true, "badlift.json") != ReasonSigner {
		t.Fatalf("%q", e.outcome(true, "badlift.json"))
	}
	// T43: an unreadable revoke store fails closed.
	e.os.failNames[e.l.RevokeStore()] = true
	if r, err := rs.Revoked("agent-2", ""); !r || err == nil {
		t.Fatal("unreadable store did not fail closed")
	}
	delete(e.os.failNames, e.l.RevokeStore())
	e.os.unread[e.l.Seen()] = true
	if r, err := fresh.Revoked("agent-2", ""); !r || err == nil {
		t.Fatal("unreadable seen set did not fail closed")
	}
	delete(e.os.unread, e.l.Seen())
	r4 := e.entry(e.fx.AdminSigner(), gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: "agent-1"})
	p4 := path.Join(e.l.RevokeStore(), gwbind.ContentHash(r4)+".json")
	e.os.put(p4, r4, 0o600, gwUID)
	e.os.unread[p4] = true
	if r, err := (&RevokeStore{OS: e.os, Layout: e.l, Config: e.fx.Config, Policy: e.fx.Policy}).Revoked("agent-1", ""); !r || err == nil {
		t.Fatal("unreadable entry did not fail closed")
	}
	delete(e.os.unread, p4)
	e.os.Remove(p4)
	e.os.failWrite[e.l.Seen()] = true
	r3 := e.entry(e.fx.Person("rev-2"), gwbind.RevokeRequest{Kind: gwbind.KindRevoke, All: true})
	e.os.put(path.Join(e.l.RevokeStore(), gwbind.ContentHash(r3)+".json"), r3, 0o600, gwUID)
	if r, err := rs.Revoked("agent-2", ""); !r || err == nil {
		t.Fatal("seen set write failure did not fail closed")
	}
	// Session processes never opened an inbox file.
	for _, p := range e.os.opened {
		_ = p // inboxd opened inbox files; the stores open only store paths:
	}
	e.os.opened = nil
	_, _ = fresh.Entries(context.Background())
	_, bs := e.stores()
	_, _ = bs.Current("agent-1")
	for _, p := range e.os.opened {
		if strings.HasPrefix(p, e.l.Inbox()+"/") {
			t.Fatalf("session opened inbox file %s", p)
		}
	}
}

// Writers over the per-writer cap are moved unread; other writers keep
// flowing, and a revoke is handled in the same poll (T97 flood).
func TestT97FloodAndCaps(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rv := e.l.Revoke()
	for i := 0; i < MaxPerWriter+5; i++ {
		e.os.put(path.Join(rv, "f"+itoa(i)), []byte("x"), 0o640, adminUID)
	}
	good := e.entry(e.fx.Person("rev-2"), gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: "agent-2"})
	e.os.put(path.Join(rv, "0good.json"), good, 0o640, revokerUID)
	e.poll()
	if e.outcome(true, "0good.json") != OutcomeCopied {
		t.Fatalf("revoke delayed by flood: %q", e.outcome(true, "0good.json"))
	}
	if e.outcome(true, "f0") != ReasonOverCap || !strings.Contains(e.log.reasons(), ReasonOverCap) {
		t.Fatalf("%q", e.outcome(true, "f0"))
	}
	if e.svc.Rejected != MaxPerPoll-1 {
		t.Fatalf("per poll limit: %d", e.svc.Rejected)
	}
	// Skip list cap: rows past MaxSkip are not recorded and are logged.
	e.svc.skip = map[string]skipRow{}
	for i := 0; i < MaxSkip; i++ {
		e.svc.skip["/x/"+itoa(i)] = skipRow{}
	}
	e.os.mkdir(path.Join(rv, "zz"), 0o755, revokerUID, 502)
	e.os.noRename[path.Join(rv, "zz")] = true
	e.svc.reject(context.Background(), rv, true, pending{"zz", Stat{UID: revokerUID}}, ReasonNotRegular)
	if !strings.Contains(e.log.reasons(), "skip-list-full") {
		t.Fatal("skip list cap not logged")
	}
}

func TestStartChecks(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		change func(f *fakeOS, l Layout)
		want   string
	}{
		{"state 0700", func(f *fakeOS, l Layout) { f.ents[l.State].mode = fs.ModeDir | 0o700 }, "needs 0711"},
		{"state 0755", func(f *fakeOS, l Layout) { f.ents[l.State].mode = fs.ModeDir | 0o755 }, "chmod 0711"},
		{"no sticky", func(f *fakeOS, l Layout) { f.ents[l.Bindings()].mode = fs.ModeDir | fs.ModeSetgid | 0o770 }, "needs 3770"},
		{"3777", func(f *fakeOS, l Layout) {
			f.ents[l.Bindings()].mode = fs.ModeDir | fs.ModeSetgid | fs.ModeSticky | 0o777
		}, "has mode 3777"},
		{"wrong group", func(f *fakeOS, l Layout) { f.ents[l.Bindings()].gid = 20 }, "needs fhirctl-binders"},
		{"wrong owner", func(f *fakeOS, l Layout) { f.ents[l.RevokeStore()].uid = 0 }, "not the gateway user"},
		{"not a dir", func(f *fakeOS, l Layout) { f.ents[l.Rejected()].mode = 0o600 }, "is not a folder"},
		{"missing", func(f *fakeOS, l Layout) { delete(f.ents, l.Outcome(true)) }, "Create it"},
		{"no group", func(f *fakeOS, l Layout) { delete(f.groups, GroupRevokers) }, "does not exist"},
		// T97: an inboxd started before the gateway user joined the groups.
		{"process lacks group", func(f *fakeOS, l Layout) { delete(f.procGIDs, 501) }, "does not hold the inbox groups"},
	}
	for _, c := range cases {
		e := newEnv(t)
		e.svc.Close()
		c.change(e.os, e.l)
		s := New(Options{OS: e.os, Layout: e.l, Config: e.fx.Config, Policy: e.fx.Policy})
		err := s.Start()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// T97: a second inboxd exits while the first holds the lock.
	e := newEnv(t)
	second := New(Options{OS: e.os, Layout: e.l, Config: e.fx.Config, Policy: e.fx.Policy})
	if err := second.Start(); err == nil || !strings.Contains(err.Error(), "Only one") {
		t.Fatal(err)
	}
	e.svc.Close()
	e.svc.Close()
	if err := second.Start(); err != nil {
		t.Fatal(err)
	}
	second.Close()
	// --dev: folders must exist, modes and groups are not checked.
	dev := New(Options{OS: e.os, Layout: e.l, Config: e.fx.Config, Policy: e.fx.Policy, Dev: true})
	e.os.ents[e.l.State].mode = fs.ModeDir | 0o700
	if err := dev.Start(); err != nil {
		t.Fatal(err)
	}
	dev.Close()
	e.os.ents[e.l.Rejected()].mode = 0o600
	if err := dev.Start(); err == nil {
		t.Fatal("dev accepted a file as a folder")
	}
	if octal(fs.ModeSetgid|fs.ModeSticky|0o770) != "3770" {
		t.Fatal(octal(fs.ModeSetgid | fs.ModeSticky | 0o770))
	}
}

// --dev: the one user owns the files, so owner and membership rules are off.
func TestDevAcceptsOwnFiles(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.svc.Close()
	s := New(Options{OS: e.os, Layout: e.l, Config: e.fx.Config, Policy: e.fx.Policy, Dev: true})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b := e.binding(e.fx.Person("binder-x"), "binder-x", "p1")
	e.os.put(path.Join(e.l.Bindings(), "x.json"), b, 0o640, gwUID)
	s.Poll(context.Background())
	if e.outcome(false, "x.json") != OutcomeCopied {
		t.Fatal(e.outcome(false, "x.json"))
	}
}

// T103 (fake-OS parts): heartbeat 9 s old is fresh, 11 s old is stale, a
// missing one is stale.
func TestT103Heartbeat(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h := &HeartbeatFile{OS: e.os, Layout: e.l}
	if err := Fresh(h); !errors.Is(err, ErrStale) {
		t.Fatal("missing heartbeat accepted")
	}
	if _, err := h.Age(); err == nil {
		t.Fatal("missing heartbeat has an age")
	}
	e.poll()
	e.os.advance(9 * time.Second)
	if err := Fresh(h); err != nil {
		t.Fatal(err)
	}
	e.os.advance(2 * time.Second)
	if err := Fresh(h); !errors.Is(err, ErrStale) {
		t.Fatal("stale heartbeat accepted")
	}
	if age, _ := h.Age(); age != 11*time.Second {
		t.Fatal(age)
	}
	// A failed heartbeat write is logged.
	e.os.failWrite[e.l.Heartbeat()] = true
	e.poll()
	if !strings.Contains(e.log.reasons(), "heartbeat-write-failed") {
		t.Fatal("not logged")
	}
}

type countingWriter struct{ ran chan struct{} }

func (c countingWriter) Run(ctx context.Context) error {
	close(c.ran)
	<-ctx.Done()
	return nil
}

func TestRunPollsAndHostsLogWriter(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.svc.Close()
	w := countingWriter{ran: make(chan struct{})}
	s := New(Options{OS: e.os, Layout: e.l, Config: e.fx.Config, Policy: e.fx.Policy, Writer: w, Interval: time.Millisecond})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- s.Run(ctx) }()
	<-w.ran
	for !e.os.exists(e.l.Heartbeat()) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestGCAndErrors(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.os.put(path.Join(e.l.Rejected(), "old"), nil, 0o600, gwUID)
	e.os.put(path.Join(e.l.Outcome(true), "old"), nil, 0o640, gwUID)
	e.os.advance(8 * 24 * time.Hour)
	e.os.put(path.Join(e.l.Rejected(), "new"), nil, 0o600, gwUID)
	e.poll()
	if e.os.exists(path.Join(e.l.Rejected(), "old")) || e.os.exists(path.Join(e.l.Outcome(true), "old")) || !e.os.exists(path.Join(e.l.Rejected(), "new")) {
		t.Fatal("gc")
	}
	// An unreadable inbox is logged.
	e.os.failNames[e.l.Bindings()] = true
	e.poll()
	if !strings.Contains(e.log.reasons(), "inbox-unreadable") {
		t.Fatal("inbox-unreadable")
	}
	delete(e.os.failNames, e.l.Bindings())
	// A copy failure leaves the entry for the next poll.
	good := e.binding(e.fx.Person("binder-x"), "binder-x", "p1")
	e.os.put(path.Join(e.l.Bindings(), "k.json"), good, 0o640, binderUID)
	e.os.failWrite[e.l.BindingStore()] = true
	e.poll()
	if !e.os.exists(path.Join(e.l.Bindings(), "k.json")) || !strings.Contains(e.log.reasons(), "copy-failed") {
		t.Fatal("copy failure")
	}
	delete(e.os.failWrite, e.l.BindingStore())
	e.poll()
	if e.outcome(false, "k.json") != OutcomeCopied {
		t.Fatal("retry")
	}
	// Binding folder errors.
	_, bs := e.stores()
	e.os.failNames[e.l.BindingStore()] = true
	if _, err := bs.Current("agent-1"); err == nil {
		t.Fatal("unreadable binding folder")
	}
	delete(e.os.failNames, e.l.BindingStore())
	e.os.put(path.Join(e.l.BindingStore(), "zz.json"), nil, 0o600, gwUID)
	e.os.unread[path.Join(e.l.BindingStore(), "zz.json")] = true
	if _, err := bs.Current("agent-1"); err == nil {
		t.Fatal("unreadable binding copy")
	}
	// Reason mapping.
	for err, want := range map[error]string{gwbind.ErrExpired: ReasonExpired, gwbind.ErrNotInPolicy: ReasonNotInPolicy, gwbind.ErrSerial: ReasonSerial, errors.New("x"): ReasonInvalid} {
		if reasonFor(err) != want {
			t.Errorf("%v", err)
		}
	}
	// A nil log is allowed.
	New(Options{OS: e.os, Layout: e.l}).log(context.Background(), "x", "y", "z", nil)
	(&RevokeStore{OS: e.os}).log(context.Background(), "x", "y")
}

func TestUnsupportedSeam(t *testing.T) {
	t.Parallel()
	u := unsupported{}
	errs := []error{}
	_, err := u.Names("")
	errs = append(errs, err)
	_, err = u.Lstat("")
	errs = append(errs, err)
	_, _, err = u.OpenRead("", 0)
	errs = append(errs, err, u.Rename("", ""), u.Remove(""), u.LinkNew("", "", nil, 0), u.Replace("", nil, 0), u.Append("", nil, 0))
	_, err = u.GroupID("")
	errs = append(errs, err)
	_, err = u.IsMember(0, "")
	errs = append(errs, err)
	_, err = u.ProcessHasGroup(0)
	errs = append(errs, err)
	_, err = u.Lock("")
	errs = append(errs, err)
	for i, err := range errs {
		if !errors.Is(err, ErrUnsupported) {
			t.Errorf("%d: %v", i, err)
		}
	}
	if u.UID() != -1 || u.Now().IsZero() || !strings.Contains(ErrUnsupported.Error(), "not supported on Windows") {
		t.Fatal("unsupported")
	}
}
