package launch

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// T39a (bridge part): fhirctl gateway bridge given any argument refuses,
// before it touches the socket.
func TestBridgeRefusesArguments(t *testing.T) {
	t.Parallel()
	dialled := false
	f := &fakeOS{dial: func(string) (net.Conn, error) { dialled = true; return nil, errors.New("x") }}
	for _, args := range [][]string{{"--patient", "Patient/1"}, {""}, {"--dev"}} {
		var out bytes.Buffer
		if err := Bridge(args, f, "/s", strings.NewReader(""), &out); !errors.Is(err, ErrBridgeArgs) || out.Len() != 0 {
			t.Fatalf("%q: %v %q", args, err, out.String())
		}
	}
	if dialled {
		t.Fatal("dialled with arguments")
	}
}

func TestBridgeNoService(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	err := Bridge(nil, &fakeOS{}, "/var/run/fhirctl/gateway.sock", strings.NewReader("{}"), &out)
	if err == nil || !strings.Contains(err.Error(), "gateway doctor") || out.Len() != 0 {
		t.Fatalf("%v %q", err, out.String())
	}
}

// The bridge copies bytes both ways and nothing else reaches stdout.
func TestBridgeCopiesOverPipe(t *testing.T) {
	t.Parallel()
	cli, srv := net.Pipe()
	f := &fakeOS{dial: func(p string) (net.Conn, error) {
		if p != "/fixed" {
			t.Errorf("path %q", p)
		}
		return cli, nil
	}}
	go func() {
		buf := make([]byte, 5)
		io.ReadFull(srv, buf)
		srv.Write(append([]byte("echo:"), buf...))
		srv.Close()
	}()
	var out bytes.Buffer
	if err := Bridge(nil, f, "/fixed", strings.NewReader("hello"), &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "echo:hello" {
		t.Fatalf("%q", out.String())
	}
}

type brokenConn struct{ net.Conn }

func (brokenConn) Read([]byte) (int, error)        { return 0, errors.New("connection reset") }
func (brokenConn) Write(b []byte) (int, error)     { return len(b), nil }
func (brokenConn) Close() error                    { return nil }
func (brokenConn) SetDeadline(time.Time) error     { return nil }
func (brokenConn) SetReadDeadline(time.Time) error { return nil }

func TestBridgeBrokenConnection(t *testing.T) {
	t.Parallel()
	f := &fakeOS{dial: func(string) (net.Conn, error) { return brokenConn{}, nil }}
	var out bytes.Buffer
	err := Bridge(nil, f, "/s", strings.NewReader(""), &out)
	if err == nil || !strings.Contains(err.Error(), "broke") {
		t.Fatal(err)
	}
}
