//go:build linux || darwin

package launch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
)

// sockPath returns a short socket path; macOS limits it to 104 bytes.
func sockPath(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "fl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return filepath.Join(d, "g.sock")
}

// pretendOtherUser is the real OS with a different effective user ID, so a
// connection from this test process counts as another user. Peer credentials,
// user lookup, dial and listen are the real calls.
type pretendOtherUser struct{ OS }

func (pretendOtherUser) Geteuid() int { return -12345 }

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuf) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func me(t *testing.T) string {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.Username
}

func startServer(t *testing.T, v OS, ag Agents, h Handler) (string, *syncBuf, func()) {
	t.Helper()
	p := sockPath(t)
	ln, err := RealOS().Listen(p, 0o666)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o666 {
		t.Fatalf("socket mode: %v %v", fi, err)
	}
	log := &syncBuf{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	s := &Server{OS: v, Agents: ag, Handler: h, Log: log}
	go func() { done <- s.Serve(ctx, ln) }()
	return p, log, func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}
}

// T53 (same user, real calls): the server reads the real peer credentials of
// the bridge process and passes the Caller to the handler. The bridge copies
// bytes both ways.
func TestServerAndBridgeRealSocket(t *testing.T) {
	t.Parallel()
	got := make(chan gwcore.Caller, 1)
	h := func(ctx context.Context, c net.Conn, id gwcore.IdentitySource) {
		caller, err := id.Caller(ctx)
		if err != nil {
			t.Error(err)
			return
		}
		got <- caller
		line := make([]byte, 7)
		io.ReadFull(c, line)
		c.Write([]byte(`{"ok":` + string(line) + "}\n"))
	}
	p, log, stop := startServer(t, pretendOtherUser{RealOS()}, agentSet{me(t): true}, h)
	defer stop()
	var out bytes.Buffer
	if err := Bridge(nil, RealOS(), p, strings.NewReader(`"hello"`), &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "{\"ok\":\"hello\"}\n" {
		t.Fatalf("%q", out.String())
	}
	c := <-got
	if c.UID != os.Getuid() || c.Username != me(t) || c.Launcher != LauncherSocket {
		t.Fatalf("%+v", c)
	}
	if log.String() != "" {
		t.Fatalf("log: %s", log.String())
	}
}

// T10 (same user, real calls): a caller running as the gateway's own user is
// refused, the handler never runs, the client gets one JSON-RPC error line
// with the refusal and no detail, and the reason goes to the log.
func TestServerRefusesSameUser(t *testing.T) {
	t.Parallel()
	ran := make(chan bool, 1)
	p, log, stop := startServer(t, RealOS(), agentSet{me(t): true}, func(context.Context, net.Conn, gwcore.IdentitySource) { ran <- true })
	var out bytes.Buffer
	if err := Bridge(nil, RealOS(), p, strings.NewReader("{}"), &out); err != nil {
		t.Fatal(err)
	}
	stop()
	if out.String() != string(refusalLine) || len(ran) != 0 || strings.Contains(out.String(), "own user") {
		t.Fatalf("out %q ran %d", out.String(), len(ran))
	}
	if !strings.Contains(log.String(), "gateway's own user") {
		t.Fatalf("log: %q", log.String())
	}
}

func TestServerRefusesUnmapped(t *testing.T) {
	t.Parallel()
	p, log, stop := startServer(t, pretendOtherUser{RealOS()}, agentSet{}, func(context.Context, net.Conn, gwcore.IdentitySource) { t.Error("handler ran") })
	c, err := net.Dial("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(c)
	c.Close()
	stop()
	if string(b) != string(refusalLine) || !strings.Contains(log.String(), "not mapped") {
		t.Fatalf("%q %q", b, log.String())
	}
	var msg struct {
		Error struct{ Message string } `json:"error"`
	}
	if err := json.Unmarshal(b, &msg); err != nil || msg.Error.Message != MsgNotAgent {
		t.Fatalf("not valid JSON-RPC: %v %q", err, b)
	}
}

func TestServeErrors(t *testing.T) {
	t.Parallel()
	if err := (&Server{}).Serve(context.Background(), nil); err == nil {
		t.Fatal("empty server accepted")
	}
	ln, err := RealOS().Listen(sockPath(t), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	s := &Server{OS: RealOS(), Handler: func(context.Context, net.Conn, gwcore.IdentitySource) {}}
	if err := s.Serve(context.Background(), ln); err == nil || !strings.Contains(err.Error(), "accepting") {
		t.Fatalf("%v", err)
	}
}

func TestRealOS(t *testing.T) {
	t.Parallel()
	v := RealOS()
	if v.Getuid() != os.Getuid() || v.Geteuid() != os.Geteuid() {
		t.Fatal("uid")
	}
}

// Not parallel: it sets a variable and changes the working directory of the
// test process. Top-level parallel tests wait until it returns.
func TestRealOSCalls(t *testing.T) {
	v := RealOS()
	os.Setenv("FHIRCTL_LAUNCH_PROBE", "x")
	defer os.Unsetenv("FHIRCTL_LAUNCH_PROBE")
	if s, ok := v.Getenv("FHIRCTL_LAUNCH_PROBE"); !ok || s != "x" {
		t.Fatal("getenv")
	}
	if n, err := v.Username(os.Getuid()); err != nil || n != me(t) {
		t.Fatalf("%q %v", n, err)
	}
	if _, err := v.Username(2147480000); err == nil {
		t.Fatal("made-up user found")
	}
	if _, err := v.Listen("/nonexistent-dir-fhirctl/x.sock", 0o600); err == nil {
		t.Fatal("listen in missing dir")
	}
	if _, err := v.Dial("/nonexistent-dir-fhirctl/x.sock"); err == nil {
		t.Fatal("dial missing")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, err := v.PeerUID(a); err == nil {
		t.Fatal("pipe has peer credentials")
	}
	// Prepare on the real process: change to / and back, core limit 0.
	wd, _ := os.Getwd()
	defer os.Chdir(wd)
	if err := Prepare(v); err != nil {
		t.Fatal(err)
	}
	if now, _ := os.Getwd(); now != "/" {
		t.Fatalf("cwd %s", now)
	}
}

func TestPeerUIDOnClosedConn(t *testing.T) {
	t.Parallel()
	p := sockPath(t)
	ln, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := net.Dial("unix", p)
		if err == nil {
			c.Close()
		}
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if _, err := RealOS().PeerUID(c); err == nil || errors.Is(err, nil) {
		t.Fatal("closed connection gave peer credentials")
	}
}
