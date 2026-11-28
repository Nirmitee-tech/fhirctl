package launch

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

const (
	gwUID    = 400
	agentUID = 501
	otherUID = 502
)

func baseOS() *fakeOS {
	return &fakeOS{
		uid: gwUID, euid: gwUID,
		env:   map[string]string{"SUDO_UID": "501"},
		users: map[int]string{gwUID: "fhgw-gateway", agentUID: "fhgw-agent", otherUID: "someone"},
	}
}

var agents = agentSet{"fhgw-agent": true}

// T53 (fake view): the sudo launcher trusts SUDO_UID only as the gateway user
// with a valid host-check record naming the sudo launcher, and refuses an
// unmapped user. T10 (fake view): each launcher refuses a caller it cannot
// identify.
func TestSudoIdentity(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		mod  func(*fakeOS, *SudoIdentity)
		want string // "" means accepted
	}{
		{"accepted", func(*fakeOS, *SudoIdentity) {}, ""},
		{"no host-check", func(_ *fakeOS, s *SudoIdentity) { s.HostCheck = nil }, "no host-check record"},
		{"invalid host-check", func(_ *fakeOS, s *SudoIdentity) { s.HostCheck = hostCheck{err: errors.New("signature does not match")} }, "not valid"},
		{"socket launcher ignores SUDO_UID", func(_ *fakeOS, s *SudoIdentity) { s.HostCheck = hostCheck{lt: LauncherSocket} }, "SUDO_UID is ignored"},
		{"real uid not gateway", func(f *fakeOS, _ *SudoIdentity) { f.uid = agentUID }, "real ID 501"},
		{"effective uid not gateway", func(f *fakeOS, _ *SudoIdentity) { f.euid = 0 }, "effective ID 0"},
		{"no SUDO_UID", func(f *fakeOS, _ *SudoIdentity) { delete(f.env, "SUDO_UID") }, "not set"},
		{"bad SUDO_UID", func(f *fakeOS, _ *SudoIdentity) { f.env["SUDO_UID"] = "501 " }, "not a user ID"},
		{"SUDO_UID is gateway", func(f *fakeOS, _ *SudoIdentity) { f.env["SUDO_UID"] = "400" }, "gateway's own user"},
		{"unknown user", func(f *fakeOS, _ *SudoIdentity) { f.env["SUDO_UID"] = "777" }, "no user name"},
		{"unmapped user", func(f *fakeOS, _ *SudoIdentity) { f.env["SUDO_UID"] = "502" }, "not mapped"},
		{"nil agents", func(_ *fakeOS, s *SudoIdentity) { s.Agents = nil }, "not mapped"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := baseOS()
			s := SudoIdentity{OS: f, HostCheck: hostCheck{lt: LauncherSudo}, Agents: agents, GatewayUID: gwUID}
			c.mod(f, &s)
			got, err := s.Caller(context.Background())
			if c.want == "" {
				if err != nil || got.UID != agentUID || got.Username != "fhgw-agent" || got.Launcher != "sudo" {
					t.Fatalf("%+v %v", got, err)
				}
				return
			}
			if err == nil || !errors.Is(err, ErrIdentity) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %+v %v", c.want, got, err)
			}
		})
	}
}

func TestIdentityCancelledContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := baseOS()
	if _, err := (SudoIdentity{OS: f, HostCheck: hostCheck{lt: LauncherSudo}, Agents: agents, GatewayUID: gwUID}).Caller(ctx); err == nil {
		t.Fatal("sudo: cancelled context accepted")
	}
	if _, err := (ConnIdentity{OS: f, Agents: agents}).Caller(ctx); err == nil {
		t.Fatal("conn: cancelled context accepted")
	}
	if _, err := (fixedIdentity{}).Caller(ctx); err == nil {
		t.Fatal("fixed: cancelled context accepted")
	}
}

// T53 and T10 (fake view): the socket server identifies a connection only
// from peer credentials, and never from SUDO_UID.
func TestConnIdentity(t *testing.T) {
	t.Parallel()
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()
	cases := []struct {
		name string
		mod  func(*fakeOS)
		want string
	}{
		{"accepted, SUDO_UID ignored", func(f *fakeOS) { f.env["SUDO_UID"] = "502" }, ""},
		{"no peer credentials", func(f *fakeOS) { f.peerErr = errors.New("bad socket") }, "cannot read the peer credentials"},
		{"negative uid", func(f *fakeOS) { f.peers[srv] = -1 }, "unknown"},
		{"same user as gateway", func(f *fakeOS) { f.peers[srv] = gwUID }, "gateway's own user"},
		{"unknown user", func(f *fakeOS) { f.peers[srv] = 9999 }, "no user name"},
		{"unmapped", func(f *fakeOS) { f.peers[srv] = otherUID }, "not mapped"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := baseOS()
			f.peers = map[net.Conn]int{srv: agentUID}
			c.mod(f)
			got, err := ConnIdentity{OS: f, Agents: agents, Conn: srv}.Caller(context.Background())
			if c.want == "" {
				if err != nil || got.UID != agentUID || got.Launcher != "socket" {
					t.Fatalf("%+v %v", got, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
		})
	}
}

func TestParseUID(t *testing.T) {
	t.Parallel()
	good := map[string]int{"0": 0, "501": 501, "4294967294": 4294967294}
	for s, want := range good {
		if got, err := ParseUID(s); err != nil || got != want {
			t.Errorf("%q: %d %v", s, got, err)
		}
	}
	for _, s := range []string{"", "-1", "+5", " 5", "5 ", "05", "0x10", "4294967295", "4294967296", "99999999999", "1e3", "٥"} {
		if _, err := ParseUID(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func FuzzParseUID(f *testing.F) {
	for _, s := range []string{"0", "501", "-1", "05", "4294967295", "", "12a"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := ParseUID(s)
		if err != nil {
			return
		}
		if n < 0 || n >= 0xFFFFFFFF {
			t.Fatalf("%q gave %d", s, n)
		}
		if back := itoa(n); back != s {
			t.Fatalf("%q is not canonical (%s)", s, back)
		}
	})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
