package hostcheck

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// R-V1 check 2 and R-V47: sudo rules, read as root with sudo -l -U. The
// sudoers behaviour encoded here (only "" forbids arguments, SETENV,
// env_reset, env_keep) comes from the sudoers manual as the plan's reviewers
// know it; the setup trial confirmed the "" form and env_reset on macOS.

type sudoRule struct {
	RunAs   string
	Tags    []string
	Command string
	Raw     string
}

type sudoList struct {
	Defaults    []string            // entries that apply to every command
	CmdDefaults map[string][]string // command path -> entries from Defaults!<path>
	Rules       []sudoRule
	// RS is set when /usr/bin/sudo is sudo-rs (Ubuntu 26.04 default). sudo-rs
	// has no requiretty setting and refuses a sudoers line naming it, and it
	// never asks for a terminal, so the !requiretty line is not required.
	// Measured on the CI runner, 29 Nov 2026, sudo-rs 0.2.13.
	RS bool
}

// splitDefaults splits "a, b=\"x, y\", c" on commas outside quotes.
func splitDefaults(s string) []string {
	var out []string
	var cur strings.Builder
	q := false
	for _, r := range s {
		switch {
		case r == '"':
			q = !q
			cur.WriteRune(r)
		case r == ',' && !q:
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if t := strings.TrimSpace(cur.String()); t != "" {
		out = append(out, t)
	}
	return out
}

var tagRe = regexp.MustCompile(`^[A-Z_]+:$`)

// parseSudoList reads the output of sudo -l -U USER.
func parseSudoList(out string) sudoList {
	l := sudoList{CmdDefaults: map[string][]string{}}
	section := ""
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case t == "":
			continue
		case strings.HasPrefix(t, "Matching Defaults entries"):
			section = "defaults"
			continue
		case strings.HasPrefix(t, "Runas and Command-specific defaults"):
			section = "cmddefaults"
			continue
		case strings.HasPrefix(t, "User ") && strings.Contains(t, "may run the following commands"):
			section = "rules"
			continue
		case strings.HasPrefix(t, "User ") && strings.Contains(t, "is not allowed to run sudo"):
			section = ""
			continue
		}
		switch section {
		case "defaults":
			l.Defaults = append(l.Defaults, splitDefaults(t)...)
		case "cmddefaults":
			if rest, ok := strings.CutPrefix(t, "Defaults!"); ok {
				cmd, entries, _ := strings.Cut(rest, " ")
				l.CmdDefaults[cmd] = append(l.CmdDefaults[cmd], splitDefaults(entries)...)
			}
		case "rules":
			l.Rules = append(l.Rules, parseRuleLine(t)...)
		}
	}
	return l
}

func parseRuleLine(t string) []sudoRule {
	raw := t
	runAs := "root"
	if strings.HasPrefix(t, "(") {
		end := strings.Index(t, ")")
		if end < 0 {
			return []sudoRule{{Raw: raw, Command: t}}
		}
		runAs = strings.TrimSpace(t[1:end])
		t = strings.TrimSpace(t[end+1:])
	}
	var tags []string
	for {
		f, rest, ok := strings.Cut(t, " ")
		if !ok || !tagRe.MatchString(f) {
			break
		}
		tags = append(tags, strings.TrimSuffix(f, ":"))
		t = strings.TrimSpace(rest)
	}
	var out []sudoRule
	for _, c := range strings.Split(t, ",") {
		out = append(out, sudoRule{RunAs: runAs, Tags: tags, Command: strings.TrimSpace(c), Raw: raw})
	}
	return out
}

func (r sudoRule) runsAs(user string) bool {
	users, _, _ := strings.Cut(r.RunAs, ":")
	for _, u := range strings.Split(users, ",") {
		u = strings.TrimSpace(u)
		if u == user || u == "ALL" {
			return true
		}
	}
	return false
}

func (r sudoRule) hasTag(tag string) bool {
	for _, t := range r.Tags {
		if t == tag {
			return true
		}
	}
	return false
}

// envKeepAllowed is the fixed env_keep list of R-V1 (from the security
// reviewer's knowledge of RHEL-family defaults, not measured).
var envKeepAllowed = map[string]bool{"COLORS": true, "DISPLAY": true, "HOSTNAME": true, "HISTSIZE": true, "KDEDIR": true,
	"LS_COLORS": true, "MAIL": true, "PS1": true, "PS2": true, "QTDIR": true, "USERNAME": true, "LANG": true,
	"LANGUAGE": true, "LINGUAS": true, "LC_*": true, "XAUTHORITY": true, "XDG_SESSION_COOKIE": true, "_XKB_CHARSET": true}

// envProblems checks the Defaults that apply to the launcher.
func envProblems(entries []string) []string {
	var probs []string
	for _, d := range entries {
		switch {
		case d == "!env_reset":
			probs = append(probs, "env_reset is turned off for the launcher. Remove !env_reset.")
		case strings.HasPrefix(d, "env_keep+=") || strings.HasPrefix(d, "env_keep="):
			_, v, _ := strings.Cut(d, "=")
			for _, name := range strings.Fields(strings.Trim(v, `"`)) {
				lc := strings.HasPrefix(name, "LC_") && !strings.ContainsAny(name[3:], "*?[")
				if !envKeepAllowed[name] && !lc {
					probs = append(probs, fmt.Sprintf("env_keep keeps %s, which is not on the allowed list. Remove it for the launcher.", name))
				}
			}
		}
	}
	return probs
}

// launcherProblems is the R-V1 rule for the agent user's own sudo rules.
func launcherProblems(l sudoList, s *Settings) []string {
	if s.Launcher == "socket" {
		if len(l.Rules) == 0 {
			return nil
		}
		probs := []string{}
		for _, r := range l.Rules {
			probs = append(probs, fmt.Sprintf("The agent user holds the sudo rule %q. With the socket launcher it must hold none. Remove it with visudo.", r.Raw))
		}
		return probs
	}
	want := s.LauncherPath + ` ""`
	if len(l.Rules) != 1 {
		return []string{fmt.Sprintf("The agent user must hold exactly one sudo rule, (%s) NOPASSWD: %s; it holds %d. Fix the rules with visudo.", s.GatewayUser, want, len(l.Rules))}
	}
	r := l.Rules[0]
	var probs []string
	if strings.TrimSpace(r.RunAs) != s.GatewayUser || !r.hasTag("NOPASSWD") || r.Command != want {
		probs = append(probs, fmt.Sprintf("The agent user's sudo rule is %q; it must be exactly (%s) NOPASSWD: %s, with \"\" so no arguments pass.", r.Raw, s.GatewayUser, want))
	}
	if r.hasTag("SETENV") {
		probs = append(probs, "The launcher rule carries SETENV, which lets the caller pass environment variables. Remove it.")
	}
	probs = append(probs, envProblems(append(append([]string{}, l.Defaults...), l.CmdDefaults[s.LauncherPath]...))...)
	tty := l.RS
	for _, d := range l.CmdDefaults[s.LauncherPath] {
		tty = tty || d == "!requiretty"
	}
	if !tty {
		probs = append(probs, fmt.Sprintf("The launcher has no Defaults!%s !requiretty line, so it cannot start without a terminal. Add it with visudo.", s.LauncherPath))
	}
	return probs
}

func (e *env) sudoList(user string) (sudoList, error) {
	r := e.o.Run(e.ctx, "/usr/bin/sudo", "-n", "-l", "-U", user)
	if r.Err != nil || (r.Exit != 0 && !strings.Contains(string(r.Stdout), "is not allowed to run sudo")) {
		return sudoList{}, fmt.Errorf("could not list the sudo rules of %s with /usr/bin/sudo -l -U (exit %d). Run install as root", user, r.Exit)
	}
	l := parseSudoList(string(r.Stdout))
	v := e.o.Run(e.ctx, "/usr/bin/sudo", "--version")
	l.RS = v.Err == nil && v.Exit == 0 && isSudoRS(string(v.Stdout))
	return l, nil
}

// isSudoRS reports whether sudo --version output names sudo-rs.
func isSudoRS(version string) bool {
	return strings.HasPrefix(strings.TrimSpace(version), "sudo-rs ")
}

// localUsers lists local users with their IDs.
func (e *env) localUsers() (map[string]int, error) {
	out := map[string]int{}
	if e.o.GOOS() == "darwin" {
		r := e.o.Run(e.ctx, "/usr/bin/dscl", ".", "-list", "/Users", "UniqueID")
		if r.Err != nil || r.Exit != 0 {
			return nil, fmt.Errorf("could not list local users with dscl")
		}
		for _, line := range strings.Split(string(r.Stdout), "\n") {
			f := strings.Fields(line)
			if len(f) == 2 {
				if uid, err := strconv.Atoi(f[1]); err == nil {
					out[f[0]] = uid
				}
			}
		}
		return out, nil
	}
	r := e.o.Run(e.ctx, "/usr/bin/getent", "passwd")
	if r.Err != nil || r.Exit != 0 {
		return nil, fmt.Errorf("could not list local users with getent passwd")
	}
	for _, line := range strings.Split(string(r.Stdout), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 3 {
			if uid, err := strconv.Atoi(f[2]); err == nil {
				out[f[0]] = uid
			}
		}
	}
	return out, nil
}

// gatewaySudoHolders finds every other user holding a sudo rule that runs as
// the gateway user (R-V47, v7). It returns the users recorded and the
// warnings for users who are neither root, admin_user nor trusted.
func (e *env) gatewaySudoHolders() (recorded []string, warnings []string, skipped int, err error) {
	users, err := e.localUsers()
	if err != nil {
		return nil, nil, 0, err
	}
	trusted := map[string]bool{"root": true, e.s.AdminUser: true}
	for _, t := range e.s.TrustedSudoUsers {
		trusted[t.Value] = true
	}
	names := make([]string, 0, len(users))
	for n := range users {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if n == e.s.AgentUser {
			continue
		}
		if e.o.GOOS() == "darwin" && strings.HasPrefix(n, "_") && users[n] < 500 {
			skipped++
			continue
		}
		l, err := e.sudoList(n)
		if err != nil {
			return nil, nil, 0, err
		}
		for _, r := range l.Rules {
			if r.runsAs(e.s.GatewayUser) {
				recorded = append(recorded, n+": "+r.Raw)
				if !trusted[n] {
					warnings = append(warnings, fmt.Sprintf("The user %s holds the sudo rule %q, which can run commands as the gateway user. List it under trusted_sudo_users with a reason if that is intended.", n, r.Raw))
				}
				break
			}
		}
	}
	return recorded, warnings, skipped, nil
}

// SudoFile is the metadata of one file sudo reads, as recorded by install.
type SudoFile struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mtime_ns"`
	CTime   int64  `json:"ctime_ns"`
	Inode   uint64 `json:"inode"`
	SHA256  string `json:"sha256,omitempty"`
}

var includeRe = regexp.MustCompile(`^\s*[#@](include|includedir)\s+(\S+)`)

// sudoFiles follows sudo.conf, sudoers and every include, as root, and
// returns each file's metadata and the file list of each included folder.
// It also reports any of them writable by someone other than root.
func (e *env) sudoFiles() (files []SudoFile, dirs map[string][]string, problems []string) {
	dirs = map[string][]string{}
	seen := map[string]bool{}
	var add func(p string, mustExist bool)
	add = func(p string, mustExist bool) {
		p = path.Clean(p)
		if seen[p] {
			return
		}
		seen[p] = true
		fi, err := e.o.Lstat(p)
		if err != nil {
			if mustExist {
				problems = append(problems, fmt.Sprintf("cannot read %s (%v)", p, err))
			}
			return
		}
		if fi.UID != 0 || fi.Mode.Perm()&0o022 != 0 {
			problems = append(problems, fmt.Sprintf("%s is writable by someone other than root (owner %d, mode %v). Make it root-owned and not group or world writable.", p, fi.UID, fi.Mode.Perm()))
		}
		if fi.Mode.IsDir() {
			names, _ := e.o.ReadDirNames(p)
			dirs[p] = names
			for _, n := range names {
				// sudo skips names ending in ~ or holding a dot.
				if !strings.HasSuffix(n, "~") && !strings.Contains(n, ".") {
					add(path.Join(p, n), true)
				}
			}
			return
		}
		body, err := e.o.ReadFile(p)
		if err != nil {
			problems = append(problems, fmt.Sprintf("cannot read %s as root (%v)", p, err))
			return
		}
		h := sha256.Sum256(body)
		files = append(files, SudoFile{Path: p, Size: fi.Size, ModTime: fi.ModTime.UnixNano(), CTime: fi.CTime.UnixNano(), Inode: fi.Inode, SHA256: hex.EncodeToString(h[:])})
		if path.Base(p) == "sudo.conf" || path.Base(p) == "nsswitch.conf" {
			return
		}
		for _, line := range strings.Split(string(body), "\n") {
			m := includeRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			target := m[2]
			if !path.IsAbs(target) {
				target = path.Join(path.Dir(p), target)
			}
			add(target, true)
		}
	}
	sudoers := "/etc/sudoers"
	add("/etc/sudo.conf", false)
	if b, err := e.o.ReadFile("/etc/sudo.conf"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if i := strings.Index(line, "sudoers_file="); i >= 0 && !strings.HasPrefix(strings.TrimSpace(line), "#") {
				sudoers = strings.Fields(line[i+len("sudoers_file="):])[0]
			}
		}
	}
	add(sudoers, true)
	add("/etc/nsswitch.conf", false)
	return files, dirs, problems
}

// gatewayCanSearch reports whether the gateway user can search dir.
func (e *env) gatewayCanSearch(dir string, gwGIDs []int) (bool, uint32) {
	fi, err := e.o.Lstat(dir)
	if err != nil {
		return false, 0
	}
	m := fi.Mode.Perm()
	ok := m&0o001 != 0 || fi.UID == e.gateway.UID && m&0o100 != 0
	for _, g := range gwGIDs {
		ok = ok || g == fi.GID && m&0o010 != 0
	}
	return ok, uint32(m)
}

// gatewayLocked checks that the gateway user has no login route: a locked
// password, no login shell, and no authorized_keys file others can write.
func (e *env) gatewayLocked() []string {
	var probs []string
	gw := e.s.GatewayUser
	if e.o.GOOS() == "darwin" {
		r := e.o.Run(e.ctx, "/usr/bin/dscl", ".", "-read", "/Users/"+gw, "UserShell", "AuthenticationAuthority")
		out := string(r.Stdout)
		if r.Err != nil || r.Exit != 0 {
			return []string{fmt.Sprintf("could not read the gateway user %s with dscl", gw)}
		}
		if !regexp.MustCompile(`(?m)^UserShell:\s*/usr/bin/false\s*$`).MatchString(out) {
			probs = append(probs, fmt.Sprintf("The gateway user %s has a login shell. Set it with: dscl . -create /Users/%s UserShell /usr/bin/false", gw, gw))
		}
		if strings.Contains(out, "ShadowHash") {
			probs = append(probs, fmt.Sprintf("The gateway user %s has a password. Remove its ShadowHash authority so nobody can log in as it.", gw))
		}
	} else {
		r := e.o.Run(e.ctx, "/usr/bin/getent", "passwd", gw)
		f := strings.Split(strings.TrimSpace(string(r.Stdout)), ":")
		if r.Err != nil || r.Exit != 0 || len(f) < 7 {
			return []string{fmt.Sprintf("could not read the gateway user %s with getent passwd", gw)}
		}
		switch f[6] {
		case "/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false":
		default:
			probs = append(probs, fmt.Sprintf("The gateway user %s has the login shell %s. Run: usermod -s /usr/sbin/nologin %s", gw, f[6], gw))
		}
		p := e.o.Run(e.ctx, "/usr/bin/passwd", "-S", gw)
		pf := strings.Fields(string(p.Stdout))
		if p.Err != nil || p.Exit != 0 || len(pf) < 2 || (pf[1] != "L" && pf[1] != "LK") {
			probs = append(probs, fmt.Sprintf("The gateway user %s does not have a locked password. Run: passwd -l %s", gw, gw))
		}
	}
	ak := path.Join(e.gateway.Home, ".ssh", "authorized_keys")
	if _, err := e.o.Lstat(ak); err == nil {
		probs = append(probs, e.writeProtected(ak, map[int]bool{e.gateway.UID: true})...)
	}
	return probs
}

// doasPolkit checks /etc/doas.conf and polkit rule files for the agent user
// or its groups (a text match on the name). Other routes, such as setuid
// binaries, are not checked.
func (e *env) doasPolkit() []string {
	var probs []string
	names := []string{e.s.AgentUser}
	for g := range e.agentGroupNames {
		names = append(names, ":"+g, "unix-group:"+g)
	}
	sort.Strings(names)
	check := func(p string) {
		b, err := e.o.ReadFile(p)
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, n := range names {
				if regexp.MustCompile(`(^|[\s"'])` + regexp.QuoteMeta(n) + `($|[\s"'])`).MatchString(line) {
					probs = append(probs, fmt.Sprintf("%s names %s: %q. Remove that rule.", p, strings.TrimPrefix(strings.TrimPrefix(n, "unix-group:"), ":"), strings.TrimSpace(line)))
					return
				}
			}
		}
	}
	check("/etc/doas.conf")
	if ns, err := e.o.ReadDirNames("/etc/polkit-1/rules.d"); err == nil {
		for _, n := range ns {
			check(path.Join("/etc/polkit-1/rules.d", n))
		}
	}
	return probs
}

var ioregUUID = regexp.MustCompile(`"IOPlatformUUID" = "([^"]+)"`)

// hostID reads the machine ID (Linux) or the hardware UUID (macOS).
func (e *env) hostID() (string, error) {
	if e.o.GOOS() == "darwin" {
		r := e.o.Run(e.ctx, "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
		if m := ioregUUID.FindSubmatch(r.Stdout); m != nil {
			return string(m[1]), nil
		}
		return "", fmt.Errorf("this Mac has no readable hardware UUID (IOPlatformUUID)")
	}
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := e.o.ReadFile(p); err == nil && strings.TrimSpace(string(b)) != "" {
			return strings.TrimSpace(string(b)), nil
		}
	}
	return "", fmt.Errorf("this host has no machine ID. Run systemd-machine-id-setup, then rerun install")
}
