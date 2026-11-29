//go:build linux || darwin

package gwrun

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/fhirtest"
	"github.com/Nirmitee-tech/fhirctl/internal/gwbind"
	"github.com/Nirmitee-tech/fhirctl/internal/gwbind/bindtest"
	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/gwlog"
	"github.com/Nirmitee-tech/fhirctl/internal/gwserve"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview/osviewfake"
	"github.com/Nirmitee-tech/fhirctl/internal/inboxd"
	"github.com/Nirmitee-tech/fhirctl/internal/launch"
	"github.com/Nirmitee-tech/fhirctl/internal/policy"
)

// Every test here runs as the one test user, with fakes for the host view
// and the caller identity. The real OS calls are covered by the binary test
// in cmd/fhirctl and by the multi-user CI job.

const agentUser = "fhgw-agent"

// rig is one deployment on disk with a TLS upstream that needs a token.
type rig struct {
	fx                     *bindtest.Fixture
	dir, state, cfg, host  string
	settings               *hostcheck.Settings
	srv                    *fhirtest.Server
	base                   string
	now                    time.Time
	attestation, policySig string
}

func (r *rig) writeSettings(t *testing.T) {
	t.Helper()
	b, _ := json.Marshal(r.settings)
	if err := os.WriteFile(r.host, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "gwr") // Unix socket paths must stay short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func newRig(t *testing.T) *rig {
	t.Helper()
	fx := bindtest.New("gwrun")
	// A deployment has one upstream login, so its policy has one agent.
	var pm map[string]any
	json.Unmarshal(fx.PolicyBytes, &pm)
	delete(pm["agents"].(map[string]any), "agent-2")
	fx.PolicyBytes, _ = json.MarshalIndent(pm, "", "  ")
	if p, err := policy.Parse(fx.PolicyBytes); err != nil {
		t.Fatal(err)
	} else {
		fx.Policy = p
	}
	srv := fhirtest.NewWith(fhirtest.Options{TLS: true, Token: "tok"})
	t.Cleanup(srv.Close)
	srv.Seed(`{"resourceType":"Patient","id":"p1","gender":"female","birthDate":"1970-01-01"}`)
	u, _ := url.Parse(srv.URL)
	r := &rig{fx: fx, dir: shortDir(t), srv: srv, base: "https://localhost:" + u.Port(), now: time.Now()}
	r.state = filepath.Join(r.dir, "state")
	l := inboxd.Layout{State: r.state}
	for _, d := range []string{l.Bindings(), l.Revoke(), l.BindingStore(), l.RevokeStore(), filepath.Join(r.state, "log")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name string, b []byte) string {
		p := filepath.Join(r.dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	r.cfg = write("gateway.json", fx.Config.Marshal())
	pol := write("policy.json", fx.PolicyBytes)
	sig, err := policy.Sign(fx.PolicyBytes, fx.Admin, fx.Config)
	if err != nil {
		t.Fatal(err)
	}
	r.policySig = write("policy.json.sig", sig)
	att, _, err := gwbind.SignAttestation(fx.AdminSigner(), fx.Config, gwbind.AttestRequest{AdminPerson: "admin", Upstreams: []string{r.base},
		Basis: "synthetic", Life: 24 * time.Hour}, r.now)
	if err != nil {
		t.Fatal(err)
	}
	r.attestation = write("attestation.json", att)
	hk := make([]byte, 32)
	_, _ = rand.Read(hk)
	hmacKey := write("hmac.key", []byte(hex.EncodeToString(hk)))
	ca := write("ca.pem", srv.CAPEM())
	sum := sha256.Sum256(srv.CAPEM())
	tok := write("token", []byte("tok\n"))
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	audit := write("audit.key", []byte(hex.EncodeToString(priv)))
	r.settings = &hostcheck.Settings{Format: hostcheck.SettingsFormat, AgentUser: agentUser, GatewayUser: "fhgw-gateway", AdminUser: "admin",
		Launcher: "socket", HostCheckFile: filepath.Join(r.dir, "host-check.json"),
		Upstream: hostcheck.Upstream{Reach: "authenticated", BaseURL: r.base,
			TLS: hostcheck.UpstreamTLS{CAFile: ca, CASHA256: hex.EncodeToString(sum[:]), CredentialFile: tok}},
		StateDir: r.state, PolicyFile: pol, AttestationFile: r.attestation,
		Log: hostcheck.LogSettings{File: filepath.Join(r.state, "log", "gateway.log"), SecondStore: filepath.Join(r.dir, "second.jsonl"),
			AuditKey: audit, HMACKey: hmacKey}}
	r.host = filepath.Join(r.dir, "host.json")
	r.writeSettings(t)
	r.heartbeat(t)
	return r
}

func (r *rig) heartbeat(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(inboxd.Layout{State: r.state}.Heartbeat(), []byte("now\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (r *rig) load(t *testing.T) *Deployment {
	t.Helper()
	d, err := Load(r.cfg, r.host, r.now)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// checks is a host checker with fixed answers.
type checks []gwcore.StartupCheck

func (c checks) Check(context.Context) []gwcore.StartupCheck { return c }

var passing = checks{{Name: "users", OK: true}, {Name: "upstream-on-host", OK: true, Message: "a warning"}}

func seams() Seams {
	return Seams{Host: osviewfake.New(), Launch: launch.RealOS(), Inbox: inboxd.NewOS(), Log: gwlog.RealOS{}}
}

// memLog stands in for the log client in session tests.
type memLog struct {
	mu   sync.Mutex
	recs []gwcore.LogRecord
	fail bool
}

func (m *memLog) Append(_ context.Context, r gwcore.LogRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return errors.New("down")
	}
	m.recs = append(m.recs, r)
	return nil
}

func (r *rig) open(t *testing.T) (*Gateway, *bytes.Buffer) {
	t.Helper()
	var errw bytes.Buffer
	g, err := Open(context.Background(), r.load(t), seams(), passing, &errw)
	if err != nil {
		t.Fatal(err)
	}
	return g, &errw
}

// drop writes a signed file into a store folder under its content hash, as
// inboxd does.
func drop(t *testing.T, dir string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, gwbind.ContentHash(data)+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (r *rig) bind(t *testing.T, osUser string, patients ...string) {
	t.Helper()
	b, _, err := gwbind.SignBinding(r.fx.Person("binder-x"), r.fx.Config, r.fx.Policy,
		gwbind.BindRequest{Agent: "agent-1", OSUser: osUser, Person: "binder-x", Patients: patients, Life: time.Hour}, time.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	drop(t, inboxd.Layout{State: r.state}.BindingStore(), b)
}

func TestLoad(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	d := r.load(t)
	if d.Policy == nil || d.PolicyHash == "" || d.Attestation.Basis != "synthetic" || d.Layout().State != r.state {
		t.Fatalf("%+v", d)
	}
	// LoadDir reads the fixed names.
	if _, err := LoadDir(r.dir, r.now); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(r.dir, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"format":"x"}`), 0o600)
	none := filepath.Join(r.dir, "none")
	cases := []struct {
		name      string
		cfg, host string
		edit      func(s *hostcheck.Settings)
		want      string
	}{
		{"no config", none, r.host, nil, "gateway config"},
		{"bad config", bad, r.host, nil, "format"},
		{"no host", r.cfg, none, nil, "host settings"},
		{"bad host", r.cfg, bad, nil, "format"},
		{"incomplete", r.cfg, r.host, func(s *hostcheck.Settings) { s.StateDir, s.Log.HMACKey = "", "" }, "state_dir, log.hmac_key"},
		{"no policy", r.cfg, r.host, func(s *hostcheck.Settings) { s.PolicyFile = none }, "policy"},
		{"no signature", r.cfg, r.host, func(s *hostcheck.Settings) { s.PolicyFile = r.attestation }, "signature"},
		{"bad signature", r.cfg, r.host, func(s *hostcheck.Settings) {
			_ = os.WriteFile(filepath.Join(r.dir, "p2.json"), r.fx.PolicyBytes[1:], 0o600)
			_ = os.WriteFile(filepath.Join(r.dir, "p2.json.sig"), mustRead(t, r.policySig), 0o600)
			s.PolicyFile = filepath.Join(r.dir, "p2.json")
		}, "changed"},
		{"no attestation", r.cfg, r.host, func(s *hostcheck.Settings) { s.AttestationFile = none }, "attestation is missing"},
		{"attestation folder", r.cfg, r.host, func(s *hostcheck.Settings) { s.AttestationFile = r.dir }, "directory"},
		{"other upstream", r.cfg, r.host, func(s *hostcheck.Settings) { s.Upstream.BaseURL = "https://other.example" }, "not listed exactly"},
	}
	for _, c := range cases {
		host := c.host
		if c.edit != nil {
			s := *r.settings
			c.edit(&s)
			b, _ := json.Marshal(&s)
			host = filepath.Join(r.dir, "h-"+strings.ReplaceAll(c.name, " ", "-")+".json")
			_ = os.WriteFile(host, b, 0o600)
		}
		if _, err := Load(c.cfg, host, r.now); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGate(t *testing.T) {
	t.Parallel()
	cs := []gwcore.StartupCheck{{Name: "users", OK: true}, {Name: "same-host", Fatal: true, Message: "refused"},
		{Name: "secrets", Fatal: true, Message: "readable"}, {Name: "x", OK: true, Message: "note"}}
	var w bytes.Buffer
	err := Gate(cs, nil, &w)
	if err == nil || !strings.Contains(err.Error(), "same-host: refused") || !strings.Contains(err.Error(), "secrets: readable") || !strings.Contains(w.String(), "Warning: x: note") {
		t.Fatalf("%v %s", err, w.String())
	}
	w.Reset()
	err = Gate(cs, InboxdChecks, &w)
	if err == nil || strings.Contains(err.Error(), "same-host") || !strings.Contains(w.String(), "Warning: same-host: refused") {
		t.Fatalf("%v %s", err, w.String())
	}
	if err := Gate(cs[:1], nil, &w); err != nil {
		t.Fatal(err)
	}
}

func TestReadHexKey(t *testing.T) {
	t.Parallel()
	d := t.TempDir()
	for name, body := range map[string]string{"short": "abcd", "nothex": "zz", "ok": strings.Repeat("ab", 32)} {
		_ = os.WriteFile(filepath.Join(d, name), []byte(body+"\n"), 0o600)
	}
	if _, err := ReadHexKey(filepath.Join(d, "none"), 32); err == nil {
		t.Error("missing key read")
	}
	for _, n := range []string{"short", "nothex"} {
		if _, err := ReadHexKey(filepath.Join(d, n), 32); err == nil || !strings.Contains(err.Error(), "at least 32 bytes") {
			t.Errorf("%s: %v", n, err)
		}
	}
	if k, err := ReadHexKey(filepath.Join(d, "ok"), 32); err != nil || len(k) != 32 {
		t.Fatal(k, err)
	}
}

func TestNewUpstream(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := context.Background()
	up, err := NewUpstream(r.settings)
	if err != nil {
		t.Fatal(err)
	}
	b, err := up.Read(ctx, "Patient", "p1")
	if err != nil || !strings.Contains(string(b), "female") {
		t.Fatalf("%v %s", err, b)
	}
	// Without the token the server refuses: the token reached it only from
	// the credential file.
	s := *r.settings
	s.Upstream.TLS.CredentialFile = ""
	up, _ = NewUpstream(&s)
	if _, err := up.Read(ctx, "Patient", "p1"); err == nil {
		t.Fatal("read without the token")
	}
	bad := func(edit func(s *hostcheck.Settings), want string) {
		t.Helper()
		s := *r.settings
		edit(&s)
		if _, err := NewUpstream(&s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	empty := filepath.Join(r.dir, "empty")
	_ = os.WriteFile(empty, []byte(" \n"), 0o600)
	bad(func(s *hostcheck.Settings) { s.Upstream.TLS.CredentialFile = filepath.Join(r.dir, "none") }, "could not be read")
	bad(func(s *hostcheck.Settings) { s.Upstream.TLS.CredentialFile = empty }, "is empty")
	bad(func(s *hostcheck.Settings) { s.Upstream.TLS.CAFile, s.Upstream.TLS.CASHA256 = "", "" }, "no pinned CA or SPKI")
	bad(func(s *hostcheck.Settings) { s.Upstream.TLS.CASHA256 = strings.Repeat("0", 64) }, "")
	bad(func(s *hostcheck.Settings) { s.Upstream.Reach, s.Upstream.BaseURL = "socket", "https://x" }, "http+unix")

	// reach socket: plain HTTP over a Unix socket the gateway user owns.
	sock := filepath.Join(r.dir, "fhir.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	plain := fhirtest.New()
	t.Cleanup(plain.Close)
	plain.Seed(`{"resourceType":"Patient","id":"p9","gender":"other"}`)
	hs := &http.Server{Handler: plain.Config.Handler}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
	s = *r.settings
	s.Upstream = hostcheck.Upstream{Reach: "socket", Socket: sock, BaseURL: "http+unix://upstream/"}
	up, err = NewUpstream(&s)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := up.Read(ctx, "Patient", "p9"); err != nil || !strings.Contains(string(b), "other") {
		t.Fatalf("%v %s", err, b)
	}
}

// A redirect is not followed, so the upstream login never leaves the
// pinned server.
func TestNoRedirect(t *testing.T) {
	t.Parallel()
	if !errors.Is(noRedirect(nil, nil), http.ErrUseLastResponse) {
		t.Fatal("redirect followed")
	}
}

func TestOpenRefusals(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	d := r.load(t)
	ctx := context.Background()
	if _, err := Open(ctx, d, seams(), nil, io.Discard); err == nil {
		t.Error("no host checker accepted")
	}
	if _, err := Open(ctx, d, seams(), checks{{Name: "same-host", Fatal: true, Message: "on this Mac"}}, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "refused to start") || !strings.Contains(err.Error(), "same-host: on this Mac") {
		t.Errorf("fatal check: %v", err)
	}
	d2 := *d
	s2 := *d.Settings
	s2.Log.HMACKey = filepath.Join(r.dir, "none")
	d2.Settings = &s2
	if _, err := Open(ctx, &d2, seams(), passing, io.Discard); err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Errorf("hmac key: %v", err)
	}
	s3 := *d.Settings
	s3.Upstream.TLS.CAFile = ""
	s3.Upstream.TLS.CASHA256 = ""
	d2.Settings = &s3
	if _, err := Open(ctx, &d2, seams(), passing, io.Discard); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Errorf("upstream: %v", err)
	}
	// No heartbeat: inboxd is not running, so the gateway does not start.
	os.Remove(inboxd.Layout{State: r.state}.Heartbeat())
	if _, err := Open(ctx, d, seams(), passing, io.Discard); !errors.Is(err, inboxd.ErrStale) {
		t.Errorf("heartbeat: %v", err)
	}
	// A heartbeat older than 10 seconds refuses too.
	r.heartbeat(t)
	old := time.Now().Add(-11 * time.Second)
	_ = os.Chtimes(inboxd.Layout{State: r.state}.Heartbeat(), old, old)
	if _, err := Open(ctx, d, seams(), passing, io.Discard); !errors.Is(err, inboxd.ErrStale) {
		t.Errorf("stale heartbeat: %v", err)
	}
}

// mcpSession runs one MCP session and returns the tools/call answer.
func mcpSession(t *testing.T, g *Gateway, id gwcore.IdentitySource, call string) string {
	t.Helper()
	in := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":` + call + `}` + "\n"
	var out bytes.Buffer
	if err := g.Serve(context.Background(), id, strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("%s", out.String())
	}
	return lines[1]
}

const readP1 = `{"name":"fhir_read","arguments":{"resourceType":"Patient","id":"p1"}}`

func TestSessionBindRevokeAndLog(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	g, _ := r.open(t)
	mem := &memLog{}
	g.Log = mem
	g.Shared = nil // counts in this process; TestSharedCounters covers inboxd
	agent := fixedCaller{gwcore.Caller{UID: 4001, Username: agentUser, Launcher: "socket"}}

	// No binding: refused, and the session picked the first agent by name.
	if ans := mcpSession(t, g, agent, readP1); !strings.Contains(ans, gwserve.MsgNoBinding) {
		t.Fatalf("unbound: %s", ans)
	}
	// A binding for another OS user does not count for this one.
	r.bind(t, "someone-else", "p1")
	if ans := mcpSession(t, g, agent, readP1); !strings.Contains(ans, gwserve.MsgNoBinding) {
		t.Fatalf("other user's binding used: %s", ans)
	}
	r.bind(t, agentUser, "p1")
	if g.agentFor(agentUser) != "agent-1" {
		t.Fatal(g.agentFor(agentUser))
	}
	ans := mcpSession(t, g, agent, readP1)
	if strings.Contains(ans, `"isError":true`) || !strings.Contains(ans, "female") || strings.Contains(ans, "1970") {
		t.Fatalf("bound read: %s", ans)
	}
	last := mem.recs[len(mem.recs)-1]
	if last.Agent != agentUser || last.Decision != "allowed" || last.Fields["launcher"] != "socket" || last.Fields["base_url"] != r.base {
		t.Fatalf("%+v", last)
	}
	// Every record passes the real writer's minimising rules.
	for _, rec := range mem.recs {
		if err := gwlog.CheckRecord(rec); err != nil {
			t.Errorf("%v: %+v", err, rec)
		}
	}

	// A revoke in the store refuses the next call. The session reads the
	// store but never writes the seen set.
	e, _, err := gwbind.SignEntry(r.fx.Person("rev-1"), r.fx.Config, r.fx.Policy, gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: "agent-1"}, time.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	drop(t, inboxd.Layout{State: r.state}.RevokeStore(), e)
	if ans := mcpSession(t, g, agent, readP1); !strings.Contains(ans, gwserve.MsgRevoked) {
		t.Fatalf("revoked: %s", ans)
	}
	if _, err := os.Stat(inboxd.Layout{State: r.state}.Seen()); !os.IsNotExist(err) {
		t.Fatalf("the session wrote the seen set: %v", err)
	}

	// The log writer down: the call returns nothing.
	mem.fail = true
	if ans := mcpSession(t, g, agent, readP1); !strings.Contains(ans, gwserve.MsgLogFailed) {
		t.Fatalf("log down: %s", ans)
	}
}

// With no agent in the policy there is no session, and an identity that
// fails ends the session before any byte is served.
func TestSessionErrors(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	g, errw := r.open(t)
	bad := idFunc(func() (gwcore.Caller, error) { return gwcore.Caller{}, errors.New("no peer") })
	if err := g.Serve(context.Background(), bad, strings.NewReader(""), io.Discard); err == nil {
		t.Fatal("unidentified caller served")
	}
	a, b := net.Pipe()
	go b.Close()
	g.Handler(context.Background(), a, bad)
	if !strings.Contains(errw.String(), "A gateway session ended: no peer") {
		t.Fatalf("%q", errw.String())
	}
	empty := *g.D
	empty.Policy = &policy.Policy{}
	g.D = &empty
	if g.agentFor(agentUser) != "" {
		t.Fatal("agent from an empty policy")
	}
}

type idFunc func() (gwcore.Caller, error)

func (f idFunc) Caller(context.Context) (gwcore.Caller, error) { return f() }

// peerAs makes the test user look like another user on the socket.
type peerAs struct {
	launch.OS
	uid  int
	name string
}

func (p peerAs) PeerUID(net.Conn) (int, error) { return p.uid, nil }
func (p peerAs) Username(uid int) (string, error) {
	if uid == p.uid {
		return p.name, nil
	}
	return "", errors.New("no such user")
}

func TestServeSocket(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	g, errw := r.open(t)
	g.Log = &memLog{}
	g.Shared = nil
	r.bind(t, agentUser, "p1")
	for _, tc := range []struct {
		name, user string
		served     bool
	}{{"agent", agentUser, true}, {"not the agent", "intruder", false}} {
		g.S.Launch = peerAs{launch.RealOS(), 4001, tc.user}
		sock := filepath.Join(r.dir, "g.sock")
		ln, err := launch.RealOS().Listen(sock, 0o666)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- g.ServeSocket(ctx, ln) }()
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":` + readP1 + "}\n"))
		c.(*net.UnixConn).CloseWrite()
		br := bufio.NewReader(c)
		br.ReadString('\n')
		line, _ := br.ReadString('\n')
		c.Close()
		if got := strings.Contains(line, "female"); got != tc.served {
			t.Errorf("%s: %q", tc.name, line)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		os.Remove(sock)
	}
	if !strings.Contains(errw.String(), "Refused a socket connection") || !strings.Contains(errw.String(), "not mapped to an agent") {
		t.Fatalf("%s", errw.String())
	}
}

// sudoOS is the launcher's view: the process runs as the gateway user and
// sudo set SUDO_UID.
type sudoOS struct {
	launch.OS
	gw, caller int
	name       string
}

func (s sudoOS) Getuid() int  { return s.gw }
func (s sudoOS) Geteuid() int { return s.gw }
func (s sudoOS) Getenv(n string) (string, bool) {
	if n == "SUDO_UID" {
		return strconv.Itoa(s.caller), true
	}
	return "", false
}
func (s sudoOS) Username(uid int) (string, error) {
	if uid == s.caller {
		return s.name, nil
	}
	return "", errors.New("no such user")
}

func TestSudoIdentity(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.settings.Launcher, r.settings.LauncherPath = "sudo", "/usr/local/libexec/fhirctl-launcher"
	r.writeSettings(t)
	g, _ := r.open(t)
	host := osviewfake.New()
	g.S.Host = host
	if _, err := g.SudoIdentity(); err == nil {
		t.Fatal("no gateway user accepted")
	}
	host.User("fhgw-gateway", 502, 502, "/var/empty")
	g.S.Launch = sudoOS{launch.RealOS(), 502, 4001, agentUser}
	id, err := g.SudoIdentity()
	if err != nil {
		t.Fatal(err)
	}
	c, err := id.Caller(context.Background())
	if err != nil || c.Username != agentUser || c.Launcher != "sudo" || c.UID != 4001 {
		t.Fatalf("%+v %v", c, err)
	}
	if lt, _ := g.LauncherType(); lt != "sudo" || !g.IsAgent(agentUser) || g.IsAgent("") || g.IsAgent("root") {
		t.Fatal("agent mapping")
	}
	// SUDO_UID naming a user who is not the agent is refused.
	g.S.Launch = sudoOS{launch.RealOS(), 502, 0, "root"}
	id, _ = g.SudoIdentity()
	if _, err := id.Caller(context.Background()); err == nil {
		t.Fatal("root accepted as the agent")
	}
}

func TestLogService(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	d := r.load(t)
	if _, err := OpenLogService(&Deployment{Config: d.Config, Settings: &hostcheck.Settings{StateDir: r.state}}, gwlog.RealOS{}); !errors.Is(err, ErrSetup) {
		t.Fatalf("incomplete: %v", err)
	}
	s := *d.Settings
	s.Log.AuditKey = filepath.Join(r.dir, "none")
	if _, err := OpenLogService(&Deployment{Config: d.Config, Settings: &s}, gwlog.RealOS{}); err == nil {
		t.Fatal("missing audit key")
	}
	s = *d.Settings
	s.Log.File = r.dir // a folder is not a log
	if _, err := OpenLogService(&Deployment{Config: d.Config, Settings: &s}, gwlog.RealOS{}); err == nil {
		t.Fatal("folder as the log")
	}
	// The log folder must be 0700: open to others, the writer refuses.
	logDir := filepath.Join(r.state, "log")
	_ = os.Chmod(logDir, 0o755)
	if _, err := OpenLogService(d, gwlog.RealOS{}); err == nil || !strings.Contains(err.Error(), "0700") {
		t.Fatalf("open folder: %v", err)
	}
	_ = os.Chmod(logDir, 0o700)

	ls, err := OpenLogService(d, gwlog.RealOS{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ls.Run(ctx) }()
	c := &gwlog.Client{Socket: gwlog.SocketPath(r.state)}
	if err := c.Append(context.Background(), gwcore.LogRecord{Time: time.Now(), Agent: agentUser, Tool: "fhir_read", Decision: "allowed"}); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := c.Append(context.Background(), gwcore.LogRecord{Tool: "fhir_read", Decision: "allowed"}); !errors.Is(err, gwlog.ErrLogUnavailable) {
		t.Fatalf("stopped writer: %v", err)
	}
	// Reopen on the same log (the chain continues), then close without Run.
	ls, err = OpenLogService(d, gwlog.RealOS{})
	if err != nil {
		t.Fatal(err)
	}
	ls.Close()
	if b := mustRead(t, d.Settings.Log.File); strings.Count(string(b), "\n") != 1 {
		t.Fatalf("log: %s", b)
	}
}

// Seams.now falls back to the clock.
func TestSeamsNow(t *testing.T) {
	t.Parallel()
	fixed := time.Unix(1_700_000_000, 0)
	if (Seams{Now: func() time.Time { return fixed }}).now() != fixed || (Seams{}).now().IsZero() {
		t.Fatal("clock")
	}
}

// T52: a policy with two agents on the deployment's one upstream login does
// not start.
func TestOneLoginPerAgent(t *testing.T) {
	t.Parallel()
	two := bindtest.New("gwrun-two")
	if err := OneLoginPerAgent(two.Policy); !errors.Is(err, ErrSharedLogin) {
		t.Fatalf("two agents: %v", err)
	}
	r := newRig(t)
	if err := OneLoginPerAgent(r.fx.Policy); err != nil {
		t.Fatalf("one agent: %v", err)
	}
	d := r.load(t)
	d.Policy = two.Policy
	if _, err := Open(context.Background(), d, seams(), passing, io.Discard); !errors.Is(err, ErrSharedLogin) {
		t.Fatalf("open with two agents: %v", err)
	}
}

// T49 (session cap): with inboxd's counters on the real socket, a fifth
// session for the agent is refused while four are open.
func TestSessionCap(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	g, _ := r.open(t)
	l, err := gwlog.Listen(gwlog.RealOS{}, r.state, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	srv := &gwlog.Server{OS: gwlog.RealOS{}, GatewayUID: os.Getuid(), Counters: &gwlog.Counters{}}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	defer func() { l.Close(); <-done }()
	var holds []io.Closer
	for i := 0; i < gwlog.DefaultSessionCap; i++ {
		h, err := g.Shared.Open(context.Background(), "agent-1")
		if err != nil {
			t.Fatal(err)
		}
		holds = append(holds, h)
	}
	agent := fixedCaller{gwcore.Caller{UID: 4001, Username: agentUser, Launcher: "socket"}}
	err = g.Serve(context.Background(), agent, strings.NewReader(""), io.Discard)
	if !errors.Is(err, ErrSessionCap) {
		t.Fatalf("fifth session: %v", err)
	}
	holds[0].Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		err = g.Serve(context.Background(), agent, strings.NewReader(""), io.Discard)
		if !errors.Is(err, ErrSessionCap) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("closed place not freed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, h := range holds[1:] {
		h.Close()
	}
}

// T66 (syslog part): a plain UDP syslog target off this machine stops startup.
func TestPlainSyslogStopsStart(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	d := r.load(t)
	d.Settings.Log.Syslog = "udp://10.0.0.5:514"
	if _, err := Open(context.Background(), d, seams(), passing, io.Discard); !errors.Is(err, gwlog.ErrSyslogTarget) {
		t.Fatalf("got %v", err)
	}
	d.Settings.Log.Syslog = "udp://127.0.0.1:514"
	if _, err := Open(context.Background(), d, seams(), passing, io.Discard); err != nil {
		t.Fatalf("loopback refused: %v", err)
	}
}

// T45 (disk part): below log.free_floor a new session is refused and the
// condition is written to stderr; at or above it the session starts.
func TestFreeFloorRefusesNewSessions(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	g, errw := r.open(t)
	g.Shared = nil
	g.D.Settings.Log.FreeFloor = 1000
	g.FreeSpace = func(string) (uint64, error) { return 999, nil }
	agent := fixedCaller{gwcore.Caller{UID: 4001, Username: agentUser, Launcher: "socket"}}
	if err := g.Serve(context.Background(), agent, strings.NewReader(""), io.Discard); !errors.Is(err, ErrLowDisk) {
		t.Fatalf("low disk: %v", err)
	}
	if !strings.Contains(errw.String(), "999 bytes free") {
		t.Fatalf("not logged: %s", errw.String())
	}
	g.FreeSpace = func(string) (uint64, error) { return 1000, nil }
	if err := g.Serve(context.Background(), agent, strings.NewReader(""), io.Discard); err != nil {
		t.Fatalf("enough space: %v", err)
	}
	g.FreeSpace = func(string) (uint64, error) { return 0, errors.New("statfs failed") }
	if err := g.Serve(context.Background(), agent, strings.NewReader(""), io.Discard); err != nil {
		t.Fatalf("unreadable space refused: %v", err)
	}
	if free, err := FreeSpace(r.dir); err != nil || free == 0 {
		t.Fatalf("real free space: %d %v", free, err)
	}
}

// T11: a policy file changed while running has no effect until the admin
// signs a reload; then new calls use it, and a record carries both hashes.
// T56 (running part): an attestation that expires while the gateway runs
// stops new calls.
func TestReloadAndAttestationExpiry(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	g, _ := r.open(t)
	mem := &memLog{}
	g.Log = mem
	g.Shared = nil
	agent := fixedCaller{gwcore.Caller{UID: 4001, Username: agentUser, Launcher: "socket"}}
	r.bind(t, agentUser, "p1")
	if ans := mcpSession(t, g, agent, readP1); !strings.Contains(ans, "female") || strings.Contains(ans, "birthDate") {
		t.Fatalf("before: %s", ans)
	}
	_, oldHash := g.policyNow()

	// A new policy that also allows birthDate, signed and written in place.
	nb := strings.Replace(string(r.fx.PolicyBytes), `"gender"`, `"gender", "birthDate"`, 1)
	sig, err := policy.Sign([]byte(nb), r.fx.Admin, r.fx.Config)
	if err != nil {
		t.Fatal(err)
	}
	pf := g.D.Settings.PolicyFile
	if err := os.WriteFile(pf, []byte(nb), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pf+".sig", sig, 0o600); err != nil {
		t.Fatal(err)
	}
	if ans := mcpSession(t, g, agent, readP1); strings.Contains(ans, "birthDate") {
		t.Fatalf("file change took effect without a reload: %s", ans)
	}

	e, _, err := gwbind.SignEntry(r.fx.AdminSigner(), r.fx.Config, r.fx.Policy, gwbind.RevokeRequest{Kind: gwbind.KindReload}, time.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	drop(t, inboxd.Layout{State: r.state}.RevokeStore(), e)
	// birthDate is now a listed field (masked by default, so "***").
	if ans := mcpSession(t, g, agent, readP1); !strings.Contains(ans, "birthDate") || strings.Contains(ans, "1970") {
		t.Fatalf("after reload: %s", ans)
	}
	_, newHash := g.policyNow()
	found := false
	mem.mu.Lock()
	for _, rec := range mem.recs {
		if rec.Tool == "policy-reload" && rec.Fields["policy_hash_before"] == oldHash && rec.Fields["policy_hash"] == newHash {
			found = true
			if err := gwlog.CheckRecord(rec); err != nil {
				t.Errorf("reload record refused by the writer: %v", err)
			}
		}
	}
	mem.mu.Unlock()
	if !found || oldHash == newHash {
		t.Fatalf("no reload record with both hashes (%s, %s)", oldHash, newHash)
	}

	// The attestation expires while running: new calls are refused.
	g.S.Now = func() time.Time { return g.D.Attestation.NotAfter.Add(time.Second) }
	if ans := mcpSession(t, g, agent, readP1); !strings.Contains(ans, gwserve.MsgAttestation) || strings.Contains(ans, "female") {
		t.Fatalf("expired attestation: %s", ans)
	}
}
