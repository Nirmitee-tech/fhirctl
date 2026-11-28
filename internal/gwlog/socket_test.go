//go:build !windows

package gwlog

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// serve starts the writer socket in a short state folder with the given OS
// view and returns the socket path.
func serve(t *testing.T, r *rig, o OS, gwUID int, refused ...func(int, string)) (string, *Server) {
	t.Helper()
	state := shortDir(t)
	os.Mkdir(filepath.Join(state, "log"), 0o700)
	if f, ok := o.(*fakeOS); ok {
		f.stats[filepath.Join(state, "log")] = FileInfo{Mode: os.ModeDir | 0o700, UID: gwUID}
	}
	l, err := Listen(o, state, gwUID)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{W: r.w, OS: o, GatewayUID: gwUID}
	if len(refused) > 0 {
		srv.Refused = refused[0]
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	t.Cleanup(func() {
		l.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return SocketPath(state), srv
}

// T24 (v9), T49 (log part), T106 (log part): several session processes write
// at once through the one writer; verify passes and every second-store
// sequence number appears once. Uses the real peer check on this machine,
// where the test user stands in for the gateway user.
func TestConcurrentClientsOneChain(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.open(t, nil)
	sock, _ := serve(t, r, RealOS{}, os.Getuid())
	var wg sync.WaitGroup
	for s := 0; s < 4; s++ {
		wg.Add(1)
		go func(s int) {
			defer wg.Done()
			c := &Client{Socket: sock}
			// 4 clients x 20 records: enough to interleave on the one chain.
			// Each record costs two fsyncs, which are slow on macOS.
			for i := 0; i < 20; i++ {
				if err := c.Append(context.Background(), rec(fmt.Sprintf("agent-%d", s%2), "fhir_read", nil)); err != nil {
					t.Error(err)
					return
				}
			}
		}(s)
	}
	wg.Wait()
	res, err := r.verify()
	if err != nil || res.Records != 80 || res.StoreLast != 80 {
		t.Fatalf("%+v %v", res, err)
	}
	b, _ := os.ReadFile(r.store)
	if n := strings.Count(string(b), "\n"); n != 80 {
		t.Fatalf("second store has %d lines", n)
	}
}

// T106: a connection from any user other than the gateway user is refused,
// and the session gets the fixed message.
func TestPeerRefused(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.open(t, nil)
	o := newFakeOS(600)
	o.peer = 701
	var refused []int
	var mu sync.Mutex
	sock, _ := serve(t, r, o, 600, func(uid int, _ string) { mu.Lock(); refused = append(refused, uid); mu.Unlock() })
	err := (&Client{Socket: sock}).Append(context.Background(), rec("a", "t", nil))
	if !errors.Is(err, ErrLogUnavailable) || !strings.Contains(err.Error(), "user ID 701") {
		t.Fatalf("%v", err)
	}
	o.mu.Lock()
	o.peerEr = errors.New("no creds")
	o.mu.Unlock()
	if err := (&Client{Socket: sock}).Append(context.Background(), rec("a", "t", nil)); !errors.Is(err, ErrLogUnavailable) {
		t.Fatalf("%v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(refused) != 2 || refused[0] != 701 {
		t.Fatalf("%v", refused)
	}
	if _, err := os.Stat(r.logPath); !os.IsNotExist(err) {
		t.Fatal("a refused peer reached the log")
	}
}

// T102/T106: with inboxd stopped, or not answering, a call fails within the
// timeout with the fixed message.
func TestInboxdDownFailsFast(t *testing.T) {
	t.Parallel()
	if CallTimeout != 2*time.Second {
		t.Fatalf("R-V59 sets 2 seconds, got %v", CallTimeout)
	}
	dir := shortDir(t)
	c := &Client{Socket: filepath.Join(dir, "none.sock"), Timeout: 300 * time.Millisecond}
	if err := c.Append(context.Background(), rec("a", "t", nil)); !errors.Is(err, ErrLogUnavailable) {
		t.Fatalf("%v", err)
	}
	// A listener that accepts and never answers, like a stopped inboxd.
	l, err := net.Listen("unix", filepath.Join(dir, "stuck.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	c.Socket = filepath.Join(dir, "stuck.sock")
	start := time.Now()
	err = c.Append(context.Background(), rec("a", "t", nil))
	if !errors.Is(err, ErrLogUnavailable) || time.Since(start) > time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	if _, err := c.PruneCommit(context.Background(), []byte("x")); !errors.Is(err, ErrLogUnavailable) {
		t.Fatal(err)
	}
}

func TestServerProtocol(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.open(t, nil)
	sock, _ := serve(t, r, newFakeOS(600), 600)
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	ask := func(s string) string {
		conn.Write([]byte(s + "\n"))
		line, _ := br.ReadString('\n')
		return line
	}
	if got := ask("nope"); !strings.Contains(got, "could not be read") {
		t.Fatal(got)
	}
	if got := ask(`{"op":"other"}`); !strings.Contains(got, "unknown log request") {
		t.Fatal(got)
	}
	if got := ask(`{"op":"append","record":{"Tool":"t","Decision":"allowed","Fields":{"name":"Smith"}}}`); !strings.Contains(got, "not allowed in plain form") {
		t.Fatal(got)
	}
	if got := ask(`{"op":"prune_commit","checkpoint":"eA=="}`); !strings.Contains(got, `"ok":false`) {
		t.Fatal(got)
	}
	if got := ask(`{"op":"append","record":{"Tool":"t","Decision":"allowed"}}`); !strings.Contains(got, `"ok":true`) {
		t.Fatal(got)
	}
	// R-C8: an oversized request is refused with a plain reason.
	if got := ask(strings.Repeat("x", MaxRequest+10)); !strings.Contains(got, "larger than 64 KiB") {
		t.Fatal(got)
	}
	// A rejecting writer still answers with the fixed message.
	r.w.Close()
	if err := (&Client{Socket: sock}).Append(context.Background(), rec("a", "t", nil)); !errors.Is(err, ErrLogUnavailable) {
		t.Fatal(err)
	}
	if _, err := (&Client{Socket: sock}).PruneCommit(context.Background(), []byte("x")); err == nil {
		t.Fatal("closed writer")
	}
}

func TestListenChecksFolder(t *testing.T) {
	t.Parallel()
	o := newFakeOS(600)
	state := shortDir(t)
	dir := filepath.Join(state, "log")
	if _, err := Listen(o, state, 600); err == nil || !strings.Contains(err.Error(), "log folder") {
		t.Fatal(err)
	}
	for _, fi := range []FileInfo{{Mode: os.ModeDir | 0o750, UID: 600}, {Mode: os.ModeDir | 0o700, UID: 0}, {Mode: 0o700, UID: 600}} {
		o.stats[dir] = fi
		if _, err := Listen(o, state, 600); err == nil || !strings.Contains(err.Error(), "mode 0700") {
			t.Fatalf("%+v: %v", fi, err)
		}
	}
	// A stale socket that cannot be removed (a non-empty folder in its place).
	o.stats[dir] = FileInfo{Mode: os.ModeDir | 0o700, UID: 600}
	os.MkdirAll(filepath.Join(dir, "writer.sock", "x"), 0o700)
	if _, err := Listen(o, state, 600); err == nil {
		t.Fatal("stale path")
	}
}

// Too many connections are refused with a plain reason (R-C8).
func TestConnectionCap(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.open(t, nil)
	sock, _ := serve(t, r, newFakeOS(600), 600)
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := 0; i < MaxConns; i++ {
		var c net.Conn
		var err error
		for try := 0; try < 100; try++ {
			if c, err = net.Dial("unix", sock); err == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	// Each held connection is served once it is accepted; prove they are.
	for _, c := range conns[:1] {
		c.Write([]byte(`{"op":"other"}` + "\n"))
		bufio.NewReader(c).ReadString('\n')
	}
	waitFor(t, func() bool {
		c, err := net.Dial("unix", sock)
		if err != nil {
			return false
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(time.Second))
		line, _ := bufio.NewReader(c).ReadString('\n')
		return strings.Contains(line, "too many connections")
	})
}

func TestRealOS(t *testing.T) {
	t.Parallel()
	o := RealOS{}
	if o.Getuid() != os.Getuid() {
		t.Fatal("uid")
	}
	p := filepath.Join(t.TempDir(), "f")
	os.WriteFile(p, nil, 0o600)
	fi, err := o.Stat(p)
	if err != nil || fi.AppendOnly || fi.UID != os.Getuid() || fi.Mode.Perm() != 0o600 {
		t.Fatalf("%+v %v", fi, err)
	}
	if _, err := o.Stat(p + "x"); err == nil {
		t.Fatal("missing")
	}
	if fi, err := o.Stat(filepath.Dir(p)); err != nil || !fi.Mode.IsDir() {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, err := o.PeerUID(a); err == nil {
		t.Fatal("pipe has no peer")
	}
	lock := filepath.Join(t.TempDir(), ".writer.lock")
	un, err := o.Lock(lock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Lock(lock); !errors.Is(err, ErrLocked) {
		t.Fatalf("%v", err)
	}
	un()
	if _, err := o.Lock(filepath.Join(p, "x")); err == nil {
		t.Fatal("lock under a file")
	}
}

// T106: a second --dev process on the same log exits at start, with the real
// flock.
func TestDevLockReal(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	d, err := OpenDev(RealOS{}, r.cfg(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := OpenDev(RealOS{}, r.cfg(nil)); err == nil || !strings.Contains(err.Error(), "already writing") {
		t.Fatalf("%v", err)
	}
}
