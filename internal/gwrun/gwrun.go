// Package gwrun wires the gateway parts into one gateway that runs outside
// --dev: the startup gates (host checks, signed policy, attestation), the
// session stores read from inboxd's protected folders, the log client to
// inboxd's single writer, the pinned upstream, and the MCP session for each
// caller that the socket server or the sudo launcher identified.
//
// Every operating-system call goes through the views in Seams, so the fast
// tests and the gatewayfake test build can stand in for separate users. The
// gateway is a preview and must never be used with PHI.
package gwrun

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
	"github.com/Nirmitee-tech/fhirctl/internal/gwbind"
	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/gwlog"
	"github.com/Nirmitee-tech/fhirctl/internal/gwserve"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview"
	"github.com/Nirmitee-tech/fhirctl/internal/inboxd"
	"github.com/Nirmitee-tech/fhirctl/internal/launch"
	"github.com/Nirmitee-tech/fhirctl/internal/mcp"
	"github.com/Nirmitee-tech/fhirctl/internal/netcfg"
	"github.com/Nirmitee-tech/fhirctl/internal/policy"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// ConfigDir is the fixed, root-owned folder that holds gateway.json and
// host.json. `gateway serve` and `gateway inboxd` with no path flags read
// it. A different folder needs a build with
// -ldflags "-X github.com/Nirmitee-tech/fhirctl/internal/gwrun.ConfigDir=DIR".
var ConfigDir = "/etc/fhirctl"

// File names inside ConfigDir.
const (
	ConfigFile = "gateway.json"
	HostFile   = "host.json"
)

// Seams are the operating-system views the gateway uses. Release builds
// use the real ones; tests swap in fakes.
type Seams struct {
	Host   osview.OS
	Launch launch.OS
	Inbox  inboxd.OS
	Log    gwlog.OS
	Now    func() time.Time
}

func (s Seams) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Deployment is the signed and protected configuration, read and verified.
type Deployment struct {
	Config      *signed.Config
	Settings    *hostcheck.Settings
	Policy      *policy.Policy
	PolicyHash  string
	Attestation *gwbind.Attestation
}

// Layout is the state folder layout of this deployment.
func (d *Deployment) Layout() inboxd.Layout { return inboxd.Layout{State: d.Settings.StateDir} }

// ErrSetup means a file the gateway needs outside --dev is not named in the
// host settings.
var ErrSetup = errors.New("host settings are incomplete")

// Load reads gateway.json and host.json, then verifies the admin-signed
// policy and the data attestation they name. The attestation must list the
// upstream base URL exactly.
func Load(cfgPath, hostPath string, now time.Time) (*Deployment, error) {
	cb, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("gateway config %s could not be read: %w", cfgPath, err)
	}
	cfg, err := signed.ParseConfig(cb)
	if err != nil {
		return nil, err
	}
	hb, err := os.ReadFile(hostPath)
	if err != nil {
		return nil, fmt.Errorf("host settings %s could not be read: %w", hostPath, err)
	}
	s, err := hostcheck.ParseSettings(hb)
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, f := range []struct{ name, v string }{
		{"state_dir", s.StateDir}, {"policy_file", s.PolicyFile}, {"attestation_file", s.AttestationFile}, {"log.hmac_key", s.Log.HMACKey},
	} {
		if f.v == "" {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%w: %s must name %s", ErrSetup, hostPath, strings.Join(missing, ", "))
	}
	pol, hash, err := loadPolicy(s.PolicyFile, cfg, now)
	if err != nil {
		return nil, err
	}
	ab, err := os.ReadFile(s.AttestationFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	a, err := gwbind.VerifyAttestation(ab, cfg, s.Upstream.BaseURL, now)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.AttestationFile, err)
	}
	return &Deployment{Config: cfg, Settings: s, Policy: pol, PolicyHash: hash, Attestation: a}, nil
}

// LoadDir is Load on the fixed files in dir.
func LoadDir(dir string, now time.Time) (*Deployment, error) {
	return Load(filepath.Join(dir, ConfigFile), filepath.Join(dir, HostFile), now)
}

// InboxdChecks are the startup checks whose failure stops inboxd:
// it needs the users, the host-check record and the protected and secret
// files to verify and copy inbox files and to write the log. Upstream and
// container checks are printed but do not stop it.
var InboxdChecks = map[string]bool{"users": true, "host-check-record": true, "protected-paths": true, "secrets": true, "platform": true}

// Gate prints every check and returns an error naming each failed fatal
// check. With only set, other failures are printed as warnings.
func Gate(cs []gwcore.StartupCheck, only map[string]bool, errw io.Writer) error {
	var bad []string
	for _, c := range cs {
		switch {
		case !c.OK && c.Fatal && (only == nil || only[c.Name]):
			bad = append(bad, c.Name+": "+c.Message)
		case !c.OK:
			fmt.Fprintf(errw, "Warning: %s: %s\n", c.Name, c.Message)
		case c.Message != "":
			fmt.Fprintf(errw, "Warning: %s: %s\n", c.Name, c.Message)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("the gateway refused to start. Fix the following, then run fhirctl gateway doctor:\n  %s", strings.Join(bad, "\n  "))
	}
	return nil
}

// ReadHexKey reads a hex key file of at least min bytes.
func ReadHexKey(path string, min int) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("key file %s could not be read: %w", path, err)
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) < min {
		return nil, fmt.Errorf("%s is not a key of at least %d bytes in hex", path, min)
	}
	return k, nil
}

// NewUpstream builds the upstream client: https with the pinned CA or SPKI
// and nothing from the environment, or HTTP over the Unix socket for reach
// socket. The bearer token, when set, comes from credential_file.
func NewUpstream(s *hostcheck.Settings) (gwcore.Upstream, error) {
	var auth fhir.TokenSource
	if p := s.Upstream.TLS.CredentialFile; p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("upstream credential %s could not be read: %w", p, err)
		}
		tok := strings.TrimSpace(string(b))
		if tok == "" {
			return nil, fmt.Errorf("upstream credential %s is empty", p)
		}
		auth = fhir.StaticToken(tok)
	}
	if s.Upstream.Reach == "socket" {
		u, err := url.Parse(s.Upstream.BaseURL)
		if err != nil || u.Scheme != "http+unix" {
			return nil, fmt.Errorf("upstream %s is not an http+unix URL", s.Upstream.BaseURL)
		}
		sock := s.Upstream.Socket
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}}
		c := fhir.New("http://upstream"+u.Path, auth)
		c.HTTP = &http.Client{Transport: tr, CheckRedirect: noRedirect}
		return gwserve.FHIRUpstream{C: c}, nil
	}
	nc := s.NetConfig()
	if nc.CAFile == "" && len(nc.SPKIPins) == 0 {
		return nil, errors.New("the upstream has no pinned CA or SPKI; outside --dev it must be pinned")
	}
	hc, err := netcfg.NewClient(nc)
	if err != nil {
		return nil, err
	}
	hc.CheckRedirect = noRedirect
	c := fhir.New(strings.TrimRight(s.Upstream.BaseURL, "/"), auth)
	c.HTTP = hc
	return gwserve.FHIRUpstream{C: c}, nil
}

// noRedirect keeps the upstream login on the pinned server.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Gateway is a started gateway: every gate passed and every part is open.
type Gateway struct {
	D       *Deployment
	S       Seams
	HMACKey []byte
	Up      gwcore.Upstream
	Log     gwcore.LogWriter
	Shared  *gwlog.Client // limits, session records and the session cap, in inboxd
	// FreeSpace reports free bytes on the volume holding path. Tests set it.
	FreeSpace func(path string) (uint64, error)
	Heart     gwcore.Heartbeat
	Errw      io.Writer

	bindings *inboxd.BindingStore
	revokes  *inboxd.RevokeStore

	polMu    sync.Mutex
	reloadAt int64          // SeqMillis of the last reload entry applied
	pol      *policy.Policy // policy in force after a reload; nil means g.D.Policy
	polHash  string
}

// policyNow is the policy in force and its hash.
func (g *Gateway) policyNow() (*policy.Policy, string) {
	g.polMu.Lock()
	defer g.polMu.Unlock()
	if g.pol != nil {
		return g.pol, g.polHash
	}
	return g.D.Policy, g.D.PolicyHash
}

// Open runs the startup gates and opens the parts. hc is the host checker
// (hostcheck.Checker in release builds). Any fatal check refuses to start.
// A missing or stale inboxd heartbeat refuses too: without inboxd no revoke
// is applied and no record can be logged.
func Open(ctx context.Context, d *Deployment, s Seams, hc gwcore.HostChecker, errw io.Writer) (*Gateway, error) {
	if hc == nil {
		return nil, errors.New("no host checker")
	}
	if err := Gate(hc.Check(ctx), nil, errw); err != nil {
		return nil, err
	}
	if err := OneLoginPerAgent(d.Policy); err != nil {
		return nil, err
	}
	if t := d.Settings.Log.Syslog; t != "" {
		if _, _, err := gwlog.ParseSyslogTarget(t); err != nil {
			return nil, err
		}
	}
	key, err := ReadHexKey(d.Settings.Log.HMACKey, 32)
	if err != nil {
		return nil, err
	}
	up, err := NewUpstream(d.Settings)
	if err != nil {
		return nil, err
	}
	l := d.Layout()
	g := &Gateway{D: d, S: s, HMACKey: key, Up: up, Errw: errw, FreeSpace: FreeSpace,
		Log: &gwlog.Client{Socket: gwlog.SocketPath(l.State)},
		// Short: the counters answer from memory. A frozen inboxd must not
		// push a refusal past 2 seconds (session start plus one call).
		Shared:   &gwlog.Client{Socket: gwlog.SocketPath(l.State), Timeout: SharedTimeout},
		Heart:    &inboxd.HeartbeatFile{OS: s.Inbox, Layout: l},
		bindings: &inboxd.BindingStore{OS: s.Inbox, Layout: l, Config: d.Config, Policy: d.Policy},
		revokes:  &inboxd.RevokeStore{OS: s.Inbox, Layout: l, Config: d.Config, Policy: d.Policy, ReadOnly: true},
	}
	if err := inboxd.Fresh(g.Heart); err != nil {
		return nil, err
	}
	return g, nil
}

// IsAgent implements launch.Agents: the one agent OS user named in the host
// settings, which the admin-signed host-check record also records.
func (g *Gateway) IsAgent(username string) bool {
	return username != "" && username == g.D.Settings.AgentUser
}

// LauncherType implements launch.HostCheck. Open verified the record, and
// the record's launcher type must match the settings.
func (g *Gateway) LauncherType() (string, error) { return g.D.Settings.Launcher, nil }

// GatewayUID is the gateway user's ID by the host view.
func (g *Gateway) GatewayUID() (int, error) {
	u, err := g.S.Host.LookupUser(g.D.Settings.GatewayUser)
	if err != nil {
		return -1, fmt.Errorf("gateway user %s: %w", g.D.Settings.GatewayUser, err)
	}
	return u.UID, nil
}

// userBindings is the binding store as one session sees it: only bindings
// for this caller's OS user (the binding key is agent plus OS user).
type userBindings struct {
	s      *inboxd.BindingStore
	osUser string
}

func (u userBindings) Current(agent string) (gwcore.Binding, error) {
	return u.s.CurrentFor(agent, u.osUser)
}

// agentFor picks the policy agent for an OS user: the agent of its current
// binding, or, with none, the first agent by name. Without a binding every
// call is refused, so the choice then reveals nothing.
func (g *Gateway) agentFor(osUser string) string {
	pol, _ := g.policyNow()
	names := make([]string, 0, len(pol.Agents))
	for n := range pol.Agents {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if _, err := g.bindings.CurrentFor(n, osUser); err == nil {
			return n
		}
	}
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

// Session builds the tool service for one identified caller.
func (g *Gateway) Session(ctx context.Context, id gwcore.IdentitySource) (*gwserve.Service, error) {
	c, err := id.Caller(ctx)
	if err != nil {
		return nil, err
	}
	var shared gwserve.Shared
	if g.Shared != nil { // a nil *Client in the interface would not be nil
		shared = g.Shared
	}
	pol, hash := g.policyNow()
	return gwserve.New(ctx, gwserve.Config{
		Policy:       pol,
		PolicyHash:   hash,
		Agent:        g.agentFor(c.Username),
		Identity:     fixedCaller{c},
		Bindings:     userBindings{g.bindings, c.Username},
		Revoke:       g.revokes,
		Heartbeat:    g.Heart,
		Log:          g.Log,
		Upstream:     g.Up,
		UpstreamBase: g.D.Settings.Upstream.BaseURL,
		HMACKey:      g.HMACKey,
		Now:          g.S.Now,
		Shared:       shared,
		Current:      g.current,
	})
}

// SharedTimeout is how long a session waits for inboxd's counters.
const SharedTimeout = 600 * time.Millisecond

// ErrSessionCap is the agent's concurrent-session cap reached.
var ErrSessionCap = errors.New("this agent already has the most sessions it may have open at once (4 by default); close one and try again")

type fixedCaller struct{ c gwcore.Caller }

func (f fixedCaller) Caller(context.Context) (gwcore.Caller, error) { return f.c, nil }

// Version is the server version reported to clients. cmd/fhirctl sets it.
var Version = "dev"

// Serve runs one MCP session on r and w for the caller id names.
func (g *Gateway) Serve(ctx context.Context, id gwcore.IdentitySource, r io.Reader, w io.Writer) error {
	if err := g.checkFree(); err != nil {
		return err
	}
	svc, err := g.Session(ctx, id)
	if err != nil {
		return err
	}
	if g.Shared != nil {
		hold, err := g.Shared.Open(ctx, svc.Agent())
		if errors.Is(err, gwlog.ErrSessionCap) {
			return ErrSessionCap
		}
		// With inboxd unreachable the session still starts, so the agent gets
		// a plain refusal on each call: every call needs the shared counters.
		if err == nil {
			defer hold.Close()
		}
	}
	srv := &mcp.Server{Name: "fhirctl-gateway", Version: Version, H: svc}
	return srv.Serve(ctx, r, w)
}

// Handler serves MCP on each socket connection the launch server accepted.
func (g *Gateway) Handler(ctx context.Context, conn net.Conn, id gwcore.IdentitySource) {
	if err := g.Serve(ctx, id, conn, conn); err != nil && g.Errw != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(g.Errw, "A gateway session ended: %v\n", err)
	}
}

// ServeSocket accepts connections on ln until ctx ends. Each caller is
// identified by the socket's peer credentials, never by what it sends.
func (g *Gateway) ServeSocket(ctx context.Context, ln net.Listener) error {
	srv := &launch.Server{OS: g.S.Launch, Agents: g, Handler: g.Handler, Log: g.Errw}
	return srv.Serve(ctx, ln)
}

// SudoIdentity is the verified SUDO_UID caller for the sudo launcher.
func (g *Gateway) SudoIdentity() (gwcore.IdentitySource, error) {
	uid, err := g.GatewayUID()
	if err != nil {
		return nil, err
	}
	return launch.SudoIdentity{OS: g.S.Launch, HostCheck: g, Agents: g, GatewayUID: uid}, nil
}

// LogService hosts the one log writer inside inboxd. It implements
// inboxd.LogService.
type LogService struct {
	W   *gwlog.Writer
	L   net.Listener
	OS  gwlog.OS
	UID int
	// Refused is told about refused writer connections. It must not block.
	Refused func(uid int, reason string)
}

// OpenLogService opens the log writer on the deployment's log files and
// listens on <state>/log/writer.sock.
func OpenLogService(d *Deployment, o gwlog.OS) (*LogService, error) {
	ls := d.Settings.Log
	if ls.File == "" || ls.SecondStore == "" || ls.AuditKey == "" {
		return nil, fmt.Errorf("%w: the log needs log.file, log.second_store and log.audit_key", ErrSetup)
	}
	key, err := gwlog.ReadAuditKey(ls.AuditKey)
	if err != nil {
		return nil, err
	}
	id := ls.LogID
	if id == "" {
		id = "default"
	}
	var copyTo func([]byte)
	if ls.Syslog != "" {
		sl, err := gwlog.NewSyslog(ls.Syslog, ls.SyslogCA)
		if err != nil {
			return nil, err
		}
		copyTo = sl.Send
	}
	w, err := gwlog.Open(gwlog.Config{LogPath: ls.File, Store: gwlog.FileStore{Path: ls.SecondStore}, AuditKey: key,
		LogID: id, DeploymentID: d.Config.DeploymentID, AdminKeyIDs: []string{d.Config.AdminKeySHA256}, Copy: copyTo})
	if err != nil {
		return nil, err
	}
	ln, err := gwlog.Listen(o, d.Settings.StateDir, o.Getuid())
	if err != nil {
		w.Close()
		return nil, err
	}
	return &LogService{W: w, L: ln, OS: o, UID: o.Getuid()}, nil
}

// Run serves the writer socket until ctx ends, then closes the writer.
func (l *LogService) Run(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { l.L.Close() })
	defer stop()
	defer l.W.Close()
	return (&gwlog.Server{W: l.W, OS: l.OS, GatewayUID: l.UID, Refused: l.Refused, Counters: &gwlog.Counters{}}).Serve(l.L)
}

// Close stops the listener and the writer without Run.
func (l *LogService) Close() {
	l.L.Close()
	l.W.Close()
}

// ErrSharedLogin is a policy with more than one agent on a deployment that has
// one upstream login.
var ErrSharedLogin = errors.New("this deployment has one upstream login (credential_file), and the policy lists more than one agent; the FHIR server could not tell their calls apart. Run one deployment per agent")

// OneLoginPerAgent refuses a policy whose agents would share the one upstream
// login a deployment has (R-V16). The policy's single_agent mark is not yet
// read here: what it should allow is an open question in the plan.
func OneLoginPerAgent(p *policy.Policy) error {
	if p != nil && len(p.Agents) > 1 {
		return fmt.Errorf("%w (%d agents)", ErrSharedLogin, len(p.Agents))
	}
	return nil
}

// DefaultFreeFloor is the least free log space for a new session (R-V50).
const DefaultFreeFloor = 1 << 30

// ErrLowDisk is a new session refused for lack of log space.
var ErrLowDisk = errors.New("the log volume is nearly full, so no new session starts; running sessions go on. Free space or move the log")

// checkFree refuses a new session when the log volume has less free space
// than log.free_floor. Running sessions are not affected. A failed check is
// written to stderr and does not refuse: the log write itself still fails
// safe.
func (g *Gateway) checkFree() error {
	if g.FreeSpace == nil || g.D == nil || g.D.Settings == nil || g.D.Settings.Log.File == "" {
		return nil
	}
	floor := g.D.Settings.Log.FreeFloor
	if floor <= 0 {
		floor = DefaultFreeFloor
	}
	free, err := g.FreeSpace(filepath.Dir(g.D.Settings.Log.File))
	if err != nil {
		if g.Errw != nil {
			fmt.Fprintf(g.Errw, "Free space on the log volume could not be read: %v\n", err)
		}
		return nil
	}
	if free < uint64(floor) {
		if g.Errw != nil {
			fmt.Fprintf(g.Errw, "Refused a new session: %d bytes free on the log volume, below the floor of %d.\n", free, floor)
		}
		return ErrLowDisk
	}
	return nil
}

// loadPolicy reads and verifies the signed policy file.
func loadPolicy(file string, cfg *signed.Config, now time.Time) (*policy.Policy, string, error) {
	pb, err := os.ReadFile(file)
	if err != nil {
		return nil, "", fmt.Errorf("policy %s could not be read: %w", file, err)
	}
	sb, err := os.ReadFile(file + ".sig")
	if err != nil {
		return nil, "", fmt.Errorf("policy signature %s.sig could not be read: %w", file, err)
	}
	return policy.LoadSigned(pb, sb, cfg, policy.Seen{}, now)
}

// ErrAttestationExpired stops new calls once the data attestation expires.
var ErrAttestationExpired = errors.New("the data attestation has expired")

// current is the policy in force for a new call (gwserve.Config.Current). The
// policy file is read again only after a newer signed reload entry is in the
// revoke store, so editing the file alone changes nothing. A reloaded policy
// that fails its checks is not used: the old one stays, and the reason is
// written to stderr. An expired attestation refuses every call.
func (g *Gateway) current(ctx context.Context) (*policy.Policy, string, error) {
	now := time.Now()
	if g.S.Now != nil {
		now = g.S.Now()
	}
	if a := g.D.Attestation; a != nil && !a.NotAfter.IsZero() && !now.Before(a.NotAfter) {
		return nil, "", ErrAttestationExpired
	}
	entries, err := g.revokes.Entries(ctx)
	if err != nil {
		p, h := g.policyNow()
		return p, h, nil // the revoke check refuses the call itself
	}
	var latest int64
	for _, e := range entries {
		if e.Entry.Kind == gwbind.KindReload && e.Entry.SeqMillis > latest {
			latest = e.Entry.SeqMillis
		}
	}
	g.polMu.Lock()
	defer g.polMu.Unlock()
	if g.pol == nil {
		g.pol, g.polHash = g.D.Policy, g.D.PolicyHash
	}
	if latest <= g.reloadAt {
		return g.pol, g.polHash, nil
	}
	g.reloadAt = latest
	pol, hash, err := loadPolicy(g.D.Settings.PolicyFile, g.D.Config, now)
	if err == nil {
		err = OneLoginPerAgent(pol)
	}
	if err == nil {
		if rep := policy.Check(pol); len(rep.Refusals) > 0 {
			err = fmt.Errorf("policy check refuses it: %s", strings.Join(rep.Refusals, " "))
		}
	}
	if err != nil {
		if g.Errw != nil {
			fmt.Fprintf(g.Errw, "A reload was signed, but the policy file was not used: %v. The policy in force stays.\n", err)
		}
		return g.pol, g.polHash, nil
	}
	g.pol, g.polHash = pol, hash
	return pol, hash, nil
}
