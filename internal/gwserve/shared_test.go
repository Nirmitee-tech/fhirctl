//go:build !windows

package gwserve

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/gwlog"
)

// sharedStore runs the inboxd counters on a real socket.
func sharedStore(t *testing.T) *gwlog.Client {
	t.Helper()
	state, err := os.MkdirTemp("/tmp", "gs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(state) })
	os.Mkdir(filepath.Join(state, "log"), 0o700)
	l, err := gwlog.Listen(gwlog.RealOS{}, state, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	srv := &gwlog.Server{OS: gwlog.RealOS{}, GatewayUID: os.Getuid(), Counters: &gwlog.Counters{}}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	t.Cleanup(func() { l.Close(); <-done })
	return &gwlog.Client{Socket: gwlog.SocketPath(state)}
}

// T7, T49 (budget part), T75: two session processes for one agent share one
// limit, count calls are counted too, and both log the same session record
// for the same binding.
func TestSharedBudgetAcrossProcesses(t *testing.T) {
	t.Parallel()
	store := sharedStore(t)
	a := newRig(t, "agent-2", func(c *Config) { c.Shared = store })
	b := newRig(t, "agent-2", func(c *Config) { c.Shared = &gwlog.Client{Socket: store.Socket} })
	a.up.search["Observation"] = []string{obs("o1", "A", "")}
	b.up.search["Observation"] = a.up.search["Observation"]
	if res, _ := a.call(t, ToolSearch, `{"resourceType":"Observation","query":"patient=A"}`); res.IsError {
		t.Fatal(res.Text)
	}
	if res, _ := b.call(t, ToolSearch, `{"resourceType":"Observation","query":"patient=A"}`); res.IsError {
		t.Fatal(res.Text)
	}
	// agent-2 allows 2 calls a minute: a count in the first process is the
	// third call for the agent, so the shared limit refuses it.
	res, _ := a.call(t, ToolCount, `{"resourceType":"Observation"}`)
	wantErr(t, res, MsgLimit)
	if sa, sb := a.log.all()[0].Fields["session"], b.log.all()[0].Fields["session"]; sa == "" || sa != sb {
		t.Fatalf("session records %q %q", sa, sb)
	}
}

// R-V10: when the shared counters cannot be reached, calls fail.
func TestSharedUnavailableRefuses(t *testing.T) {
	t.Parallel()
	r := newRig(t, "agent-1", func(c *Config) { c.Shared = &gwlog.Client{Socket: "/tmp/no-such-fhirctl.sock"} })
	r.up.read["Observation/o1"] = obs("o1", "A", "")
	res, _ := r.call(t, ToolRead, `{"resourceType":"Observation","id":"o1"}`)
	wantErr(t, res, MsgInbox)
	// inboxd also hosts the log writer, so no record is attempted: a write
	// would only wait out its timeout.
	if n := len(r.log.all()); n != 0 {
		t.Fatalf("%d records written", n)
	}
}
