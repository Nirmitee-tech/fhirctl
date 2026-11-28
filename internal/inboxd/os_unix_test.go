//go:build linux || darwin

package inboxd

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwbind"
	"github.com/Nirmitee-tech/fhirctl/internal/gwbind/bindtest"
)

// These run the real OS seam as the current user in a temp folder. They need
// no root and no other users.

func TestRealFiles(t *testing.T) {
	t.Parallel()
	r := NewOS()
	dir := t.TempDir()
	reg := filepath.Join(dir, "reg")
	if err := os.WriteFile(reg, []byte("hello"), 0o640); err != nil {
		t.Fatal(err)
	}
	st, data, err := r.OpenRead(reg, 3)
	if err != nil || string(data) != "hell" || !st.Mode.IsRegular() || st.Nlink != 1 || st.UID != os.Getuid() || st.Size != 5 {
		t.Fatalf("%+v %q %v", st, data, err)
	}
	// A symlink is refused by O_NOFOLLOW (ELOOP) and never read.
	if err := os.Symlink(reg, filepath.Join(dir, "sym")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.OpenRead(filepath.Join(dir, "sym"), 10); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("symlink: %v", err)
	}
	if st, _ := r.Lstat(filepath.Join(dir, "sym")); st.Mode&fs.ModeSymlink == 0 {
		t.Fatal("lstat followed the link")
	}
	// A FIFO opens without blocking (O_NONBLOCK) and is not read.
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o640); err != nil {
		t.Fatal(err)
	}
	done := make(chan error)
	go func() {
		st, d, err := r.OpenRead(fifo, 10)
		if err == nil && (st.Mode&fs.ModeNamedPipe == 0 || d != nil) {
			err = errors.New("fifo read")
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("FIFO open blocked")
	}
	// A hard link shows in the link count.
	if err := os.Link(reg, filepath.Join(dir, "hard")); err != nil {
		t.Fatal(err)
	}
	if st, _ := r.Lstat(reg); st.Nlink != 2 {
		t.Fatalf("nlink %d", st.Nlink)
	}
	if _, err := r.Lstat(filepath.Join(dir, "none")); err == nil {
		t.Fatal("lstat of nothing")
	}
	if _, _, err := r.OpenRead(filepath.Join(dir, "none"), 1); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	names, err := r.Names(dir)
	if err != nil || strings.Join(names, ",") != "fifo,hard,reg,sym" {
		t.Fatalf("%v %v", names, err)
	}
	if _, err := r.Names(filepath.Join(dir, "none")); err == nil {
		t.Fatal("names of nothing")
	}
	// LinkNew never replaces; it sets the mode whatever the umask.
	old := syscall.Umask(0o077)
	err = r.LinkNew(dir, "copy", []byte("a"), 0o640)
	syscall.Umask(old)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "copy")); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if err := r.LinkNew(dir, "copy", []byte("b"), 0o640); !errors.Is(err, ErrExist) {
		t.Fatal(err)
	}
	if err := r.LinkNew(filepath.Join(dir, "none"), "x", nil, 0o600); err == nil {
		t.Fatal("link into nothing")
	}
	if err := r.LinkNew(dir, "a/b", nil, 0o600); err == nil {
		t.Fatal("link to a bad name")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "copy")); string(b) != "a" {
		t.Fatal("replaced")
	}
	if err := r.Replace(filepath.Join(dir, "hb"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Replace(filepath.Join(dir, "none", "hb"), []byte("1"), 0o600); err == nil {
		t.Fatal("replace into nothing")
	}
	if err := r.Replace(filepath.Join(dir, "fifo-dir-target"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := r.Replace(filepath.Join(dir, "d"), nil, 0o600); err == nil {
		t.Fatal("replace over a folder")
	}
	for i := 0; i < 2; i++ {
		if err := r.Append(filepath.Join(dir, "seen"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "seen")); string(b) != "xx" {
		t.Fatal(string(b))
	}
	if err := r.Append(filepath.Join(dir, "none", "x"), nil, 0o600); err == nil {
		t.Fatal("append into nothing")
	}
	if err := r.Rename(filepath.Join(dir, "copy"), filepath.Join(dir, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := r.Remove(filepath.Join(dir, "moved")); err != nil {
		t.Fatal(err)
	}
	if r.UID() != os.Getuid() || time.Since(r.Now()) > time.Minute {
		t.Fatal("uid or clock")
	}
}

func TestRealLock(t *testing.T) {
	t.Parallel()
	r := NewOS()
	p := filepath.Join(t.TempDir(), ".lock")
	rel, err := r.Lock(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Lock(p); err == nil || !strings.Contains(err.Error(), "another fhirctl gateway inboxd") {
		t.Fatalf("second lock: %v", err)
	}
	rel()
	// Another parallel test that starts a process at this moment holds a
	// copy of the lock's file handle until that process starts its program,
	// so the lock can stay taken for a moment after rel. Retry briefly.
	var rel2 func()
	for i := 0; ; i++ {
		if rel2, err = r.Lock(p); err == nil || i == 50 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	rel2()
	if _, err := r.Lock(filepath.Join(p, "x", "y")); err == nil {
		t.Fatal("lock in nothing")
	}
}

func TestRealGroups(t *testing.T) {
	t.Parallel()
	r := &Real{}
	g, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		t.Skip("primary group has no name here")
	}
	gid, err := r.GroupID(g.Name)
	if err != nil || gid != os.Getegid() {
		t.Fatalf("%d %v", gid, err)
	}
	if ok, err := r.ProcessHasGroup(os.Getegid()); !ok || err != nil {
		t.Fatal("own group")
	}
	if ok, _ := r.ProcessHasGroup(987654); ok {
		t.Fatal("group not held")
	}
	if _, err := r.GroupID("fhirctl-no-such-group-x"); err == nil {
		t.Fatal("missing group")
	}
	// The real membership call for the current user and its primary group.
	// Primary-group membership is reported differently by the two systems,
	// so this checks only that the call runs.
	if _, err := r.IsMember(os.Getuid(), g.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := r.IsMember(987654, g.Name); err == nil {
		t.Fatal("unknown user")
	}
	if _, code, err := r.exec("/nonexistent/fhirctl-test"); err == nil || code != -1 {
		t.Fatal("exec of nothing")
	}
}

// The parsing of dseditgroup and id output, with the command faked.
func TestMembershipParsing(t *testing.T) {
	t.Parallel()
	fake := func(out string, code int, err error) *Real {
		return &Real{run: func(string, ...string) ([]byte, int, error) { return []byte(out), code, err }}
	}
	cases := []struct {
		r    *Real
		goos string
		ok   bool
		fail bool
	}{
		{fake("yes fhgw-gateway is a member of fhirctl-binders\n", 0, nil), "darwin", true, false},
		{fake("no fhgw-agent is NOT a member of admin\n", 67, nil), "darwin", false, false},
		{fake("", 67, nil), "darwin", false, false},
		{fake("odd", 2, nil), "darwin", false, true},
		{fake("", -1, errors.New("no exec")), "darwin", false, true},
	}
	for i, c := range cases {
		ok, err := c.r.isMember(c.goos, "u", "g")
		if ok != c.ok || (err != nil) != c.fail {
			t.Errorf("case %d: %v %v", i, ok, err)
		}
	}
	g, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		t.Skip("primary group has no name here")
	}
	gid := strconv.Itoa(os.Getegid())
	if ok, err := fake("1 "+gid+" 3\n", 0, nil).isMember("linux", "u", g.Name); !ok || err != nil {
		t.Fatal("linux member")
	}
	if ok, err := fake("1 2\n", 0, nil).isMember("linux", "u", g.Name); ok || err != nil {
		t.Fatal("linux non-member")
	}
	if _, err := fake("", 1, nil).isMember("linux", "u", g.Name); err == nil {
		t.Fatal("linux id failure")
	}
	if _, err := fake("", 0, nil).isMember("linux", "u", "fhirctl-no-such-group-x"); err == nil {
		t.Fatal("linux missing group")
	}
}

// The service on the real OS in --dev (one user): a binding and a revoke
// written by WriteInbox are copied, a FIFO and a symlink in the inbox are
// handled without blocking, and the writer sees "delivered".
func TestRealServiceDev(t *testing.T) {
	t.Parallel()
	state := t.TempDir()
	l := Layout{State: state}
	for _, d := range []string{l.Inbox(), l.Bindings(), l.Revoke(), l.Rejected(), l.Outcome(false), l.Outcome(true), l.BindingStore(), l.RevokeStore()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	fx := bindtest.New("real")
	r := NewOS()
	svc := New(Options{OS: r, Layout: l, Config: fx.Config, Policy: fx.Policy, Dev: true})
	if err := svc.Start(); err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	b, _, _ := gwbind.SignBinding(fx.Person("binder-x"), fx.Config, fx.Policy, gwbind.BindRequest{Agent: "agent-1", OSUser: "u", Person: "binder-x", Patients: []string{"p1"}, Life: time.Hour}, time.Now(), nil)
	old := syscall.Umask(0o077)
	name, err := WriteInbox(l.Bindings(), b)
	syscall.Umask(old)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(l.Bindings(), name)); fi.Mode().Perm() != InboxFileMode {
		t.Fatalf("pending file mode %v under umask 077", fi.Mode())
	}
	rev, _, _ := gwbind.SignEntry(fx.Person("rev-1"), fx.Config, fx.Policy, gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: "agent-1"}, time.Now(), nil)
	rname, _ := WriteInbox(l.Revoke(), rev)
	if err := syscall.Mkfifo(filepath.Join(l.Bindings(), "fifo"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hosts", filepath.Join(l.Bindings(), "sym")); err != nil {
		t.Fatal(err)
	}
	if d := WaitOutcome(l, false, name, "Binding", 0, true); d.Code != ExitNotYet || !strings.Contains(d.Message, "--dev gateway is not running") {
		t.Fatalf("%+v", d)
	}
	if d := WaitOutcome(l, false, name, "Binding", 0, false); d.Code != ExitNotYet || !strings.Contains(d.Message, "inbox service is not running") {
		t.Fatalf("%+v", d)
	}
	svc.Poll(context.Background())
	if d := WaitOutcome(l, false, name, "Binding", time.Second, false); d.Code != ExitDelivered || d.Message != "Binding delivered." {
		t.Fatalf("%+v", d)
	}
	if d := WaitOutcome(l, true, rname, "Revoke", time.Second, false); d.Code != ExitDelivered {
		t.Fatalf("%+v", d)
	}
	if d := WaitOutcome(l, false, "fifo", "Binding", time.Second, false); d.Code != ExitRefused || !strings.Contains(d.Message, "refused: not-regular") {
		t.Fatalf("%+v", d)
	}
	if d := WaitOutcome(l, false, "unknown", "Binding", 60*time.Millisecond, false); d.Code != ExitNotYet || d.Message != "Binding written, not yet picked up." {
		t.Fatalf("%+v", d)
	}
	rs := &RevokeStore{OS: r, Layout: l, Config: fx.Config, Policy: fx.Policy}
	if rv, err := rs.Revoked("agent-1", ""); !rv || err != nil {
		t.Fatal("revoke not applied")
	}
	bs := &BindingStore{OS: r, Layout: l, Config: fx.Config, Policy: fx.Policy}
	if c, err := bs.Current("agent-1"); err != nil || c.Person != "binder-x" {
		t.Fatal(err)
	}
	h := &HeartbeatFile{OS: r, Layout: l}
	if err := Fresh(h); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteInbox(filepath.Join(state, "none"), nil); err == nil {
		t.Fatal("write to a missing inbox")
	}
}
