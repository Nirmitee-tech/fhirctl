//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/launch"
)

type otherEUID struct{ launch.OS }

func (otherEUID) Geteuid() int { return -12345 }

type oneAgent string

func (a oneAgent) IsAgent(n string) bool { return n == string(a) }

// Binary test (T53, same user): a fhirctl built with its socket path fixed at
// build time, run as `fhirctl gateway bridge` with FHIRCTL_* and SUDO_UID
// variables set, reaches the socket server, which identifies it from peer
// credentials. Its stdout carries only the server's bytes. The server
// pretends to run as another user, since this test has only one user.
func TestBinaryBridgeToSocketServer(t *testing.T) {
	t.Parallel()
	d, err := os.MkdirTemp("/tmp", "fb")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	sock := filepath.Join(d, "g.sock")
	b := filepath.Join(d, "fhirctl")
	ld := "-X github.com/Nirmitee-tech/fhirctl/internal/launch.SocketPath=" + sock
	if out, err := exec.Command("go", "build", "-ldflags", ld, "-o", b, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := launch.RealOS().Listen(sock, 0o666)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan gwcore.Caller, 1)
	srv := &launch.Server{OS: otherEUID{launch.RealOS()}, Agents: oneAgent(u.Username), Log: io.Discard,
		Handler: func(ctx context.Context, c net.Conn, id gwcore.IdentitySource) {
			caller, _ := id.Caller(ctx)
			got <- caller
			in, _ := io.ReadAll(c)
			c.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":` + strings.TrimSpace(string(in)) + "}\n"))
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	defer func() { cancel(); <-done }()

	cmd := exec.Command(b, "gateway", "bridge")
	cmd.Env = append(os.Environ(), "SUDO_UID=0", "FHIRCTL_SOCKET=/elsewhere")
	cmd.Stdin = strings.NewReader(`{"x":1}` + "\n")
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v %s", err, e.String())
	}
	if o.String() != `{"jsonrpc":"2.0","id":1,"result":{"x":1}}`+"\n" || e.Len() != 0 {
		t.Fatalf("stdout %q stderr %q", o.String(), e.String())
	}
	c := <-got
	if c.UID != os.Getuid() || c.Username != u.Username || c.Launcher != "socket" {
		t.Fatalf("%+v", c)
	}
}
