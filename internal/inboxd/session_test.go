package inboxd

import (
	"errors"
	"path"
	"strings"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/gwbind"
)

// Sessions read the revoke store read-only and see bindings only for their
// own OS user; inboxd keeps the seen set, so a copy removed later still
// counts for a fresh session.
func TestSessionViewsAndSeenUpkeep(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	seen := &RevokeStore{OS: e.os, Layout: e.l, Config: e.fx.Config, Policy: e.fx.Policy}
	e.svc.o.Seen = seen
	r1 := e.entry(e.fx.Person("rev-1"), gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: "agent-1"})
	e.os.put(path.Join(e.l.Revoke(), "1.json"), r1, 0o640, revokerUID)
	b := e.binding(e.fx.Person("binder-x"), "binder-x", "p1")
	e.os.put(path.Join(e.l.Bindings(), "b.json"), b, 0o640, binderUID)
	e.poll()
	if !e.os.exists(e.l.Seen()) {
		t.Fatal("inboxd did not write the seen set")
	}
	// A read-only session view never writes the seen set.
	e.os.Remove(e.l.Seen())
	ro := &RevokeStore{OS: e.os, Layout: e.l, Config: e.fx.Config, Policy: e.fx.Policy, ReadOnly: true}
	if r, err := ro.Revoked("agent-1", ""); !r || err != nil {
		t.Fatal(r, err)
	}
	if e.os.exists(e.l.Seen()) {
		t.Fatal("a read-only view wrote the seen set")
	}
	// The next poll writes it again; then the copy is removed and a fresh
	// read-only session still sees the revoke.
	seen.cache = nil
	e.poll()
	e.os.Remove(path.Join(e.l.RevokeStore(), gwbind.ContentHash(r1)+".json"))
	fresh := &RevokeStore{OS: e.os, Layout: e.l, Config: e.fx.Config, Policy: e.fx.Policy, ReadOnly: true}
	if r, _ := fresh.Revoked("agent-1", ""); !r {
		t.Fatal("seen set lost")
	}
	// A seen set that cannot be read is logged, and polling goes on.
	e.os.unread[e.l.Seen()] = true
	seen.cache = nil
	e.poll()
	if !strings.Contains(e.log.reasons(), "seen-set-failed") {
		t.Fatal(e.log.reasons())
	}
	delete(e.os.unread, e.l.Seen())
	// Bindings by OS user.
	_, bs := e.stores()
	if got, err := bs.CurrentFor("agent-1", "fhgw-agent"); err != nil || got.Person != "binder-x" {
		t.Fatal(got, err)
	}
	if _, err := bs.CurrentFor("agent-1", "someone-else"); !errors.Is(err, ErrNoBinding) {
		t.Fatal(err)
	}
}
