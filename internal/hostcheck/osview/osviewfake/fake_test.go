package osviewfake

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview"
)

func TestFake(t *testing.T) {
	t.Parallel()
	f := New().Dir("/", 0o755, 0, 0).Dir("/etc", 0o755, 0, 0).File("/etc/a", 0o644, 0, 0, "x").Link("/etc/l", "a", 0).
		Cmd("out", 3, "/bin/x", "-y").User("u", 7, 8, "/home/u")
	f.Denied["/etc/secret"] = true
	f.Xattrs["/etc/a\x00n"] = []byte{1}
	f.Env["E"] = "v"
	f.DNS["h"] = []net.IP{net.ParseIP("10.0.0.1")}
	f.Ifaces = []osview.Iface{{Name: "lo0"}}
	f.Open["tcp 1.2.3.4:5"] = true
	ctx := context.Background()

	if f.GOOS() != "darwin" || f.Getuid() != 0 {
		t.Fatal("identity")
	}
	f.Name = ""
	if f.GOOS() != "darwin" {
		t.Fatal("default name")
	}
	if fi, err := f.Lstat("/etc/a"); err != nil || fi.Size != 1 {
		t.Fatal(fi, err)
	}
	if _, err := f.Lstat("/etc/secret"); !errors.Is(err, fs.ErrPermission) {
		t.Fatal(err)
	}
	if _, err := f.Lstat("/nope"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if b, err := f.ReadFile("/etc/a"); err != nil || string(b) != "x" {
		t.Fatal(err)
	}
	if _, err := f.ReadFile("/etc/secret"); !errors.Is(err, fs.ErrPermission) {
		t.Fatal(err)
	}
	if _, err := f.ReadFile("/nope"); err == nil {
		t.Fatal("want error")
	}
	if n, err := f.ReadDirNames("/etc"); err != nil || len(n) != 2 {
		t.Fatal(n, err)
	}
	if _, err := f.ReadDirNames("/etc/a"); err == nil {
		t.Fatal("want error")
	}
	if b, err := f.Getxattr("/etc/a", "n"); err != nil || len(b) != 1 {
		t.Fatal(err)
	}
	if _, err := f.Getxattr("/etc/a", "m"); err == nil {
		t.Fatal("want error")
	}
	if u, err := f.LookupUser("u"); err != nil || u.UID != 7 {
		t.Fatal(err)
	}
	if _, err := f.LookupUser("v"); err == nil {
		t.Fatal("want error")
	}
	if f.Getenv("E") != "v" {
		t.Fatal("env")
	}
	if p, err := f.Executable(); err != nil || p == "" {
		t.Fatal(err)
	}
	f.Exe = ""
	if _, err := f.Executable(); err == nil {
		t.Fatal("want error")
	}
	if r := f.Run(ctx, "/bin/x", "-y"); r.Exit != 3 || string(r.Stdout) != "out" {
		t.Fatal(r)
	}
	if r := f.Run(ctx, "/bin/z"); r.Exit != 127 || r.Err == nil || len(f.Calls) != 2 {
		t.Fatal(r)
	}
	if ips, err := f.Resolve(ctx, "h"); err != nil || len(ips) != 1 {
		t.Fatal(err)
	}
	if ips, err := f.Resolve(ctx, "::1"); err != nil || !ips[0].IsLoopback() {
		t.Fatal(err)
	}
	if _, err := f.Resolve(ctx, "x"); err == nil {
		t.Fatal("want error")
	}
	if ifs, _ := f.Interfaces(); len(ifs) != 1 {
		t.Fatal("ifaces")
	}
	if f.Dial(ctx, "tcp", "1.2.3.4:5", 0) != nil || f.Dial(ctx, "tcp", "1.2.3.4:6", 0) == nil {
		t.Fatal("dial")
	}
}
