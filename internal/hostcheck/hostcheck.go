// Package hostcheck runs the gateway's host checks: the ones install does as
// root, and the ones the gateway and doctor share without privilege. It
// covers R-V1 (agent's own groups and sudo rules), R-V47 (install and the
// signed host-check record), R-V46 (protected paths and secrets), R-V41 and
// R-V53 (pinned https upstream and the closed-upstream probe), the socket
// route of R-V53 and test 4 of R-V55 (Linux), R-V57 (no same-host upstream
// on macOS), R-V58 (no container runtime for the agent user) and R-V42 (data
// file modes). Every OS access goes through osview.OS.
//
// The gateway is a preview. It must not be used with PHI.
package hostcheck

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// DevWarnings are printed in --dev, where these checks are skipped (R-P16).
var DevWarnings = []string{
	"In --dev the agent user can drive the container runtime and read the upstream directly. Use only marked test data.",
	"In --dev the agent and the gateway are one OS user: the separate-user, host-check, permission, same-host and container checks are skipped, and signatures prove nothing.",
}

// Checker runs the host checks for one deployment. It implements
// gwcore.HostChecker; install uses Install.
type Checker struct {
	OS       osview.OS
	Settings *Settings
	Config   *signed.Config
	Dev      bool
	Now      func() time.Time
	Dial     DialFunc // upstream probe dialer; nil means the real network
}

var _ gwcore.HostChecker = (*Checker)(nil)

type results struct{ checks []gwcore.StartupCheck }

func (r *results) add(name string, problems []string) bool {
	if len(problems) == 0 {
		r.checks = append(r.checks, gwcore.StartupCheck{Name: name, OK: true})
		return true
	}
	r.checks = append(r.checks, gwcore.StartupCheck{Name: name, Fatal: true, Message: strings.Join(problems, "\n")})
	return false
}

func (r *results) warn(name string, msgs []string) {
	for _, m := range msgs {
		r.checks = append(r.checks, gwcore.StartupCheck{Name: name, OK: true, Message: m})
	}
}

// Failed reports whether any check failed fatally.
func Failed(cs []gwcore.StartupCheck) bool {
	for _, c := range cs {
		if !c.OK && c.Fatal {
			return true
		}
	}
	return false
}

// Check runs the checks the gateway runs at start and doctor runs, without
// privilege.
func (c *Checker) Check(ctx context.Context) []gwcore.StartupCheck {
	cs, _ := c.run(ctx, false)
	return cs
}

// Install runs the checks install runs as root. It returns the record to
// sign when every check passed, or nil.
func (c *Checker) Install(ctx context.Context) ([]gwcore.StartupCheck, *Record) {
	return c.run(ctx, true)
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Checker) newEnv(ctx context.Context) (*env, []string) {
	e := &env{ctx: ctx, o: c.OS, s: c.Settings, agentGIDs: map[int]bool{}, agentGroupNames: map[string]bool{}, uidNames: map[int]string{}}
	var probs []string
	for _, x := range []struct {
		name string
		dst  *osview.User
	}{{c.Settings.AgentUser, &e.agent}, {c.Settings.GatewayUser, &e.gateway}, {c.Settings.AdminUser, &e.admin}} {
		u, err := c.OS.LookupUser(x.name)
		if err != nil {
			probs = append(probs, fmt.Sprintf("The user %s does not exist on this host (%v). Create it, or fix the host settings.", x.name, err))
			continue
		}
		*x.dst = u
		e.uidNames[u.UID] = u.Name
	}
	if len(probs) > 0 {
		return nil, probs
	}
	gids, names, err := idGroups(ctx, c.OS, c.Settings.AgentUser)
	if err != nil {
		return nil, []string{err.Error()}
	}
	for i, g := range gids {
		e.agentGIDs[g] = true
		e.agentGroupNames[names[i]] = true
	}
	e.agentGIDList = sortedInts(e.agentGIDs)
	return e, nil
}

func (c *Checker) run(ctx context.Context, install bool) ([]gwcore.StartupCheck, *Record) {
	r := &results{}
	if c.OS.GOOS() == "windows" {
		r.add("platform", []string{"The gateway runs on Linux and macOS only. It is refused on Windows."})
		return r.checks, nil
	}
	if c.Dev {
		if install {
			r.add("dev-mode", []string{"install has no --dev form: --dev skips the checks install exists to make."})
			return r.checks, nil
		}
		r.warn("dev-mode", DevWarnings)
		p, w := urlProblems(c.OS.GOOS(), c.Settings, true)
		r.add("upstream-url", p)
		r.warn("upstream-url", w)
		return r.checks, nil
	}
	if install && c.OS.Getuid() != 0 {
		r.add("root", []string{"install must run as root, because listing another user's sudo rules needs root. Run: sudo fhirctl gateway install"})
		return r.checks, nil
	}
	e, probs := c.newEnv(ctx)
	if !r.add("users", probs) {
		return r.checks, nil
	}
	rec := &Record{DeploymentID: c.Config.DeploymentID, Time: c.now().UTC(), Launcher: c.Settings.Launcher, LauncherPath: c.Settings.LauncherPath,
		AgentUser: e.agent.Name, AgentUID: e.agent.UID, GatewayUser: e.gateway.Name, GatewayUID: e.gateway.UID,
		AdminUser: e.admin.Name, AdminUID: e.admin.UID, AgentGroups: e.agentGIDList, TrustedSudoUsers: c.Settings.TrustedSudoUsers}

	var distinct []string
	if e.agent.UID == e.gateway.UID || e.agent.UID == e.admin.UID || e.gateway.UID == e.admin.UID {
		distinct = append(distinct, "The agent, gateway and admin users must be three different users.")
	}
	for _, a := range c.Settings.ApproverUsers {
		u, err := c.OS.LookupUser(a)
		switch {
		case err != nil:
			distinct = append(distinct, fmt.Sprintf("The approver user %s does not exist.", a))
		case u.UID == e.agent.UID || u.UID == e.gateway.UID:
			distinct = append(distinct, fmt.Sprintf("The approver user %s must differ from the agent and gateway users.", a))
		default:
			if rec.ApproverUIDs == nil {
				rec.ApproverUIDs = map[string]int{}
			}
			rec.ApproverUIDs[a] = u.UID
		}
	}
	r.add("distinct-users", distinct)
	r.add("agent-groups", e.checkAgentGroups())

	if install {
		c.installOnly(e, r, rec)
	} else {
		p, w := c.verifyRecord(e, c.now())
		r.add("host-check-record", p)
		r.warn("host-check-record", w)
	}

	r.add("protected-paths", c.protectedPaths(e))
	sp, metas := c.secrets(e)
	rec.SecretFiles = metas
	r.add("secrets", sp)
	r.add("data-files", c.dataFiles(e))

	up, uw := urlProblems(c.OS.GOOS(), c.Settings, false)
	urlOK := r.add("upstream-url", up)
	r.warn("upstream-url", uw)
	if c.OS.GOOS() == "darwin" {
		p, w := e.sameHostMac()
		r.add("same-host", p)
		r.warn("same-host", w)
	}
	ls, lerr := e.listeners()
	if lerr != nil {
		r.add("container-runtime", []string{lerr.Error()})
	} else {
		p, seen := e.containerRuntime(ls)
		rec.ContainerSockets = seen
		r.add("container-runtime", p)
	}
	if urlOK {
		if c.Settings.Upstream.Reach == "socket" {
			p, w := e.socketRoute(ls)
			r.add("upstream-socket", p)
			r.warn("upstream-socket", w)
			r.add("bridge-isolation", e.bridgeRecheck())
		} else {
			if c.OS.GOOS() == "linux" {
				p, w := e.onHostKeys()
				r.add("upstream-on-host", p)
				r.warn("upstream-on-host", w)
			}
			p, w, forms := probeUpstream(ctx, c.Settings, c.OS.ReadFile, c.Dial)
			rec.ProbeForms = forms
			r.add("upstream-closed", p)
			r.warn("upstream-closed", w)
		}
	}
	if !install || Failed(r.checks) {
		return r.checks, nil
	}
	rec.Result = "pass"
	return r.checks, rec
}

// installOnly runs the checks that need root and fills the record.
func (c *Checker) installOnly(e *env, r *results, rec *Record) {
	s := c.Settings
	l, err := e.sudoList(s.AgentUser)
	if err != nil {
		r.add("sudo-rules", []string{err.Error()})
	} else {
		for _, x := range l.Rules {
			rec.SudoRules = append(rec.SudoRules, x.Raw)
		}
		r.add("sudo-rules", launcherProblems(l, s))
	}
	recorded, warns, skipped, err := e.gatewaySudoHolders()
	if err != nil {
		r.add("gateway-sudo-holders", []string{err.Error()})
	} else {
		rec.GatewaySudoHolders, rec.SkippedSystemUsers = recorded, skipped
		r.add("gateway-sudo-holders", nil)
		r.warn("gateway-sudo-holders", warns)
	}
	r.add("gateway-user", e.gatewayLocked())
	r.add("inbox-groups", e.checkInboxMembers())
	r.add("doas-polkit", e.doasPolkit())
	files, dirs, probs := e.sudoFiles()
	rec.SudoFiles, rec.SudoDirs = files, dirs
	r.add("sudo-files", probs)

	var sd []string
	gwGIDs, _, gerr := idGroups(e.ctx, e.o, s.GatewayUser)
	if gerr != nil {
		sd = append(sd, gerr.Error())
	}
	dirNames := []string{"/etc/sudoers.d"}
	for d := range dirs {
		if d != "/etc/sudoers.d" {
			dirNames = append(dirNames, d)
		}
	}
	sort.Strings(dirNames[1:])
	for _, d := range dirNames {
		ok, mode := e.gatewayCanSearch(d, gwGIDs)
		if d == "/etc/sudoers.d" {
			rec.SudoersDMode = mode
		}
		if _, err := e.o.Lstat(d); err == nil && !ok {
			sd = append(sd, fmt.Sprintf("The gateway user cannot list %s. Run `chmod 0755 %s`, then rerun install.", d, d))
		}
	}
	r.add("sudoers-dir", sd)

	id, err := e.hostID()
	rec.HostID = id
	if err != nil {
		r.add("host-id", []string{err.Error()})
	} else {
		r.add("host-id", nil)
	}
	var bin []string
	exe, err := e.o.Executable()
	if err == nil {
		rec.Binary, err = e.fileMeta(exe, true)
	}
	if err != nil {
		bin = append(bin, fmt.Sprintf("Could not read the fhirctl binary (%v).", err))
	}
	if s.Launcher == "sudo" {
		lf, err := e.fileMeta(s.LauncherPath, true)
		if err != nil {
			bin = append(bin, fmt.Sprintf("Could not read the launcher %s (%v).", s.LauncherPath, err))
		} else {
			rec.LauncherFile = &lf
		}
	}
	r.add("binaries", bin)
	if e.o.GOOS() == "darwin" {
		r.add("agent-processes", c.macGroupChange(e))
	}
}

// macGroupChange: on macOS, when the agent user's groups differ from the last
// record, or there is none, install refuses while any agent-user process
// runs, since a running process keeps the groups it started with.
func (c *Checker) macGroupChange(e *env) []string {
	if b, err := e.o.ReadFile(c.Settings.HostCheckFile); err == nil {
		if payload, _, err := signed.Verify(b, signed.Expect{Type: signed.TypeHostCheck, DeploymentID: c.Config.DeploymentID, KeyIDs: []string{c.Config.AdminKeySHA256}}); err == nil {
			var old Record
			if json.Unmarshal(payload, &old) == nil && slices.Equal(old.AgentGroups, e.agentGIDList) {
				return nil
			}
		}
	}
	r := e.o.Run(e.ctx, "/usr/bin/pgrep", "-U", c.Settings.AgentUser)
	if r.Err == nil && r.Exit == 0 {
		return []string{"Log the agent user out, or restart, after changing its groups, then rerun install."}
	}
	return nil
}

// protectedPaths is the write-protected list of R-V46 plus R-V2 for the
// fhirctl binary and the launcher.
func (c *Checker) protectedPaths(e *env) []string {
	owners := map[int]bool{e.admin.UID: true, e.gateway.UID: true}
	var probs []string
	rec := c.Settings.HostCheckFile
	if _, err := e.o.Lstat(rec); err != nil {
		rec = path.Dir(rec) // before the first install only its folder exists
	}
	paths := append([]string{rec}, c.Settings.ProtectedPaths...)
	if exe, err := e.o.Executable(); err == nil {
		paths = append(paths, exe)
	}
	if c.Settings.Launcher == "sudo" {
		paths = append(paths, c.Settings.LauncherPath)
	}
	for _, p := range paths {
		probs = append(probs, e.writeProtected(p, owners)...)
	}
	if ca := c.Settings.Upstream.TLS.CAFile; ca != "" {
		fi, err := e.o.Lstat(ca)
		if err == nil && fi.UID != 0 && fi.UID != e.admin.UID {
			probs = append(probs, fmt.Sprintf("The pinned CA file %s must be owned by root or the admin user (it is owned by user %d).", ca, fi.UID))
		}
		probs = append(probs, e.writeProtected(ca, map[int]bool{e.admin.UID: true})...)
	}
	return probs
}

// secrets is the secret list of R-V46, including the upstream mTLS key and
// certificate and the binder and revoker key files (milestone 1).
func (c *Checker) secrets(e *env) (probs, metas []string) {
	for _, v := range c.Settings.SecretEnv {
		probs = append(probs, fmt.Sprintf("The settings name the environment variable %s for a secret. Secrets are never taken from the environment; put it in a file owned by the gateway user.", v))
	}
	gw := append([]string{}, c.Settings.SecretFiles...)
	for _, p := range []string{c.Settings.Upstream.TLS.ClientKey, c.Settings.Upstream.TLS.ClientCert,
		c.Settings.Upstream.TLS.CredentialFile, c.Settings.Log.AuditKey, c.Settings.Log.HMACKey} {
		if p != "" {
			gw = append(gw, p)
		}
	}
	for _, p := range gw {
		probs = append(probs, e.secret(p, e.gateway.UID, "Secret")...)
		metas = append(metas, e.secretMeta(p))
	}
	for _, k := range c.Settings.PersonKeyFiles {
		u, err := e.o.LookupUser(k.Owner)
		if err != nil {
			probs = append(probs, fmt.Sprintf("The key file %s names the owner %s, who does not exist.", k.Path, k.Owner))
			continue
		}
		probs = append(probs, e.secret(k.Path, u.UID, "Key file")...)
		metas = append(metas, e.secretMeta(k.Path))
	}
	return probs, metas
}

// dataFiles is R-V42: each file the gateway writes that holds data is owned
// by the gateway user and open to nobody else (0600 for files, 0700 for
// folders). Whether it sits on an encrypted volume is not checked yet.
func (c *Checker) dataFiles(e *env) []string {
	var probs []string
	for _, p := range c.Settings.DataFiles {
		fi, err := e.o.Lstat(p)
		switch {
		case err != nil:
			probs = append(probs, fmt.Sprintf("The data path %s cannot be checked (%v).", p, err))
		case fi.UID != e.gateway.UID || fi.Mode.Perm()&0o077 != 0:
			probs = append(probs, fmt.Sprintf("The data path %s must be owned by the gateway user and open to nobody else (it is owner %d, mode %s). Run chmod 0600 (files) or 0700 (folders).", p, fi.UID, modeString(fi.Mode)))
		}
	}
	return probs
}
