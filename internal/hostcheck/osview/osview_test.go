package osview

import (
	"context"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// These run the real implementation against this machine, as the current
// user. They prove the calls work here, not what another user would see.

func TestRealFiles(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("the gateway does not run on Windows")
	}
	o := Real{}
	dir := t.TempDir()
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, []byte("hello"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("f", filepath.Join(dir, "l")); err != nil {
		t.Fatal(err)
	}
	fi, err := o.Lstat(f)
	if err != nil || fi.Size != 5 || fi.Mode.Perm() != 0o640 || fi.UID != os.Getuid() || fi.Nlink != 1 || fi.Inode == 0 || fi.CTime.IsZero() {
		t.Fatalf("%+v %v", fi, err)
	}
	li, err := o.Lstat(filepath.Join(dir, "l"))
	if err != nil || li.Link != "f" {
		t.Fatalf("%+v %v", li, err)
	}
	if _, err := o.Lstat(filepath.Join(dir, "missing")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if b, err := o.ReadFile(f); err != nil || string(b) != "hello" {
		t.Fatal(err)
	}
	if n, err := o.ReadDirNames(dir); err != nil || len(n) != 2 || n[0] != "f" {
		t.Fatal(n, err)
	}
	if _, err := o.ReadDirNames(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("want error")
	}
	if _, err := o.Getxattr(f, "system.posix_acl_access"); err == nil {
		t.Fatal("no ACL was set, want an error")
	}
	if o.GOOS() != runtime.GOOS || o.Getuid() != os.Getuid() {
		t.Fatal("identity")
	}
}

func TestRealUsersAndRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway does not run on Windows")
	}
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	o := Real{}
	u, err := o.LookupUser(me.Username)
	if err != nil || u.UID != os.Getuid() || u.Home == "" {
		t.Fatalf("%+v %v", u, err)
	}
	if _, err := o.LookupUser("no-such-user-fhirctl-test"); err == nil {
		t.Fatal("want error")
	}
	t.Setenv("OSVIEW_TEST_VAR", "x")
	if o.Getenv("OSVIEW_TEST_VAR") != "x" {
		t.Fatal("getenv")
	}
	if p, err := o.Executable(); err != nil || p == "" {
		t.Fatal(err)
	}
	ctx := context.Background()
	if r := o.Run(ctx, "/bin/echo", "hi"); r.Err != nil || r.Exit != 0 || string(r.Stdout) != "hi\n" {
		t.Fatalf("%+v", r)
	}
	if r := o.Run(ctx, "/bin/sh", "-c", "exit 3"); r.Exit != 3 {
		t.Fatalf("%+v", r)
	}
	if r := o.Run(ctx, "/no/such/binary"); r.Err == nil || r.Exit != -1 {
		t.Fatalf("%+v", r)
	}
}

func TestRealNetwork(t *testing.T) {
	t.Parallel()
	o := Real{}
	ctx := context.Background()
	if ips, err := o.Resolve(ctx, "127.0.0.1"); err != nil || !ips[0].IsLoopback() {
		t.Fatal(ips, err)
	}
	if ips, err := o.Resolve(ctx, "localhost"); err != nil || len(ips) == 0 {
		t.Fatal(ips, err)
	}
	if _, err := o.Resolve(ctx, "no-such-host.invalid"); err == nil {
		t.Fatal("want error")
	}
	ifs, err := o.Interfaces()
	if err != nil || len(ifs) == 0 {
		t.Fatal(ifs, err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if err := o.Dial(ctx, "tcp", addr, time.Second); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if err := o.Dial(ctx, "tcp", addr, time.Second); err == nil {
		t.Fatal("closed port accepted a connect")
	}
}
