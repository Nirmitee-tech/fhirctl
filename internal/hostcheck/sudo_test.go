package hostcheck

import (
	"context"
	"runtime"
	"strings"
	"testing"
)

const launcher = "/usr/local/libexec/fhirctl-launch"

// sudoOut builds sudo -l -U output in the form sudo prints.
func sudoOut(defaults, cmdDefaults string, rules ...string) string {
	var b strings.Builder
	if defaults != "" {
		b.WriteString("Matching Defaults entries for fhgw-agent on mac:\n    " + defaults + "\n\n")
	}
	if cmdDefaults != "" {
		b.WriteString("Runas and Command-specific defaults for fhgw-agent:\n    " + cmdDefaults + "\n\n")
	}
	if len(rules) == 0 {
		b.WriteString("User fhgw-agent is not allowed to run sudo on mac.\n")
		return b.String()
	}
	b.WriteString("User fhgw-agent may run the following commands on mac:\n")
	for _, r := range rules {
		b.WriteString("    " + r + "\n")
	}
	return b.String()
}

// RHEL-family default env_keep, from the plan's list (knowledge, not measured).
const rhelDefaults = `!visiblepw, always_set_home, match_group_by_gid, always_query_group_plugin, env_reset, env_keep="COLORS DISPLAY HOSTNAME HISTSIZE KDEDIR LS_COLORS", env_keep+="MAIL PS1 PS2 QTDIR USERNAME LANG LC_ADDRESS LC_CTYPE", env_keep+="LC_*", env_keep+="XAUTHORITY XDG_SESSION_COOKIE _XKB_CHARSET LANGUAGE LINGUAS", secure_path=/sbin\:/bin\:/usr/sbin\:/usr/bin`

// T40 and T90a: the launcher rules.
func TestLauncherRules(t *testing.T) {
	t.Parallel()
	good := `(fhgw-gateway) NOPASSWD: ` + launcher + ` ""`
	tty := "Defaults!" + launcher + " !requiretty"
	sudoS := &Settings{Launcher: "sudo", LauncherPath: launcher, GatewayUser: "fhgw-gateway"}
	sockS := &Settings{Launcher: "socket", GatewayUser: "fhgw-gateway"}
	cases := map[string]struct {
		s    *Settings
		out  string
		want string
	}{
		"socket, no rules":         {sockS, sudoOut("env_reset", ""), ""},
		"socket, any rule":         {sockS, sudoOut("env_reset", "", "(root) /bin/ls"), "must hold none"},
		"sudo, exact rule":         {sudoS, sudoOut(rhelDefaults, tty, good), ""},
		"sudo, no rule":            {sudoS, sudoOut("env_reset", tty), "holds 0"},
		"sudo, second rule":        {sudoS, sudoOut("env_reset", tty, good, "(root) /bin/ls"), "holds 2"},
		"sudo, two on one line":    {sudoS, sudoOut("env_reset", tty, `(fhgw-gateway) NOPASSWD: `+launcher+` "", /bin/ls`), "holds 2"},
		"sudo, without requiretty": {sudoS, sudoOut("env_reset", "", good), "!requiretty"},
		"sudo, SETENV":             {sudoS, sudoOut("env_reset", tty, `(fhgw-gateway) NOPASSWD: SETENV: `+launcher+` ""`), "SETENV"},
		"sudo, no empty args":      {sudoS, sudoOut("env_reset", tty, `(fhgw-gateway) NOPASSWD: `+launcher), "must be exactly"},
		"sudo, other runas":        {sudoS, sudoOut("env_reset", tty, `(root) NOPASSWD: `+launcher+` ""`), "must be exactly"},
		"sudo, needs password":     {sudoS, sudoOut("env_reset", tty, `(fhgw-gateway) `+launcher+` ""`), "must be exactly"},
		"sudo, LD_PRELOAD kept":    {sudoS, sudoOut("env_reset", tty+", env_keep+=LD_PRELOAD", good), "keeps LD_PRELOAD"},
		"sudo, GODEBUG kept":       {sudoS, sudoOut(`env_reset, env_keep+="GODEBUG"`, tty, good), "keeps GODEBUG"},
		"sudo, env_reset off":      {sudoS, sudoOut("!env_reset", tty, good), "env_reset is turned off"},
		"sudo, bad paren":          {sudoS, sudoOut("env_reset", tty, `(fhgw-gateway NOPASSWD: x`), "must be exactly"},
	}
	for name, tc := range cases {
		p := launcherProblems(parseSudoList(tc.out), tc.s)
		if name == "sudo, without requiretty" {
			// sudo-rs has no requiretty setting, so the line is not required.
			l := parseSudoList(tc.out)
			l.RS = true
			if q := launcherProblems(l, tc.s); len(q) != 0 {
				t.Errorf("sudo-rs without requiretty: %q", q)
			}
		}
		if tc.want == "" && len(p) != 0 || tc.want != "" && !strings.Contains(strings.Join(p, "|"), tc.want) {
			t.Errorf("%s: want %q, got %q", name, tc.want, p)
		}
	}
}

func TestParseSudoListShapes(t *testing.T) {
	t.Parallel()
	l := parseSudoList(sudoOut(`env_reset, env_keep+="A, B"`, "Defaults!/x !requiretty, env_keep+=C", "(ALL : ALL) ALL", "/bin/ls"))
	if len(l.Defaults) != 2 || l.Defaults[1] != `env_keep+="A, B"` || len(l.CmdDefaults["/x"]) != 2 || len(l.Rules) != 2 {
		t.Fatalf("%+v", l)
	}
	if !l.Rules[0].runsAs("fhgw-gateway") || l.Rules[1].RunAs != "root" || l.Rules[1].runsAs("fhgw-gateway") {
		t.Fatalf("%+v", l.Rules)
	}
}

func FuzzParseSudoList(f *testing.F) {
	f.Add(sudoOut(rhelDefaults, "Defaults!/x !requiretty", "(a) NOPASSWD: SETENV: /x \"\""))
	f.Add("User x may run the following commands on h:\n (\n")
	f.Fuzz(func(t *testing.T, s string) {
		l := parseSudoList(s)
		_ = launcherProblems(l, &Settings{Launcher: "sudo", LauncherPath: "/x", GatewayUser: "a"})
		_ = launcherProblems(l, &Settings{Launcher: "socket"})
	})
}

// T40 (v7): other users who can run commands as the gateway user.
func TestGatewaySudoHolders(t *testing.T) {
	t.Parallel()
	f, s := host(t, newPKI(t, "holders"))
	f.Cmd("_mbsetupuser 248\napple 503\nbob 504\nfhgw-agent 501\nroot 0\n", 0, "/usr/bin/dscl", ".", "-list", "/Users", "UniqueID")
	f.Cmd("User bob may run the following commands on mac:\n    (ALL) ALL\n", 0, "/usr/bin/sudo", "-n", "-l", "-U", "bob")
	rec, warns, skipped, err := envOf(t, f, s).gatewaySudoHolders()
	if err != nil || len(rec) != 3 || skipped != 1 || len(warns) != 1 || !strings.Contains(warns[0], "The user bob holds") {
		t.Fatal(rec, warns, skipped, err)
	}
	s.TrustedSudoUsers = []Reasoned{{Value: "bob", Reason: "second admin"}}
	if _, warns, _, _ := envOf(t, f, s).gatewaySudoHolders(); len(warns) != 0 {
		t.Fatal(warns)
	}
	f.Cmd("boom", 1, "/usr/bin/sudo", "-n", "-l", "-U", "bob")
	if _, _, _, err := envOf(t, f, s).gatewaySudoHolders(); err == nil || !strings.Contains(err.Error(), "Run install as root") {
		t.Fatal(err)
	}
	f.Cmd("", 1, "/usr/bin/dscl", ".", "-list", "/Users", "UniqueID")
	if _, _, _, err := envOf(t, f, s).gatewaySudoHolders(); err == nil {
		t.Fatal("want error")
	}
	// Linux lists users with getent passwd.
	f, s = linuxHost(t)
	f.Cmd("root:x:0:0::/root:/bin/bash\nfhgw-gateway:x:502:502::/var/empty:/usr/sbin/nologin\nbad\n", 0, "/usr/bin/getent", "passwd")
	if rec, _, _, err := envOf(t, f, s).gatewaySudoHolders(); err != nil || len(rec) != 1 {
		t.Fatal(rec, err)
	}
	f.Cmd("", 2, "/usr/bin/getent", "passwd")
	if _, _, _, err := envOf(t, f, s).gatewaySudoHolders(); err == nil {
		t.Fatal("want error")
	}
}

// T90a: sudo files, includes and folders, and who can write them.
func TestSudoFiles(t *testing.T) {
	t.Parallel()
	f, s := host(t, newPKI(t, "files"))
	f.File("/etc/sudo.conf", 0o644, 0, 0, "Plugin sudoers_policy sudoers.so sudoers_file=/etc/sudoers.main\n# sudoers_file=/ignored\n")
	f.File("/etc/sudoers.main", 0o440, 0, 0, "@include extra\n@includedir /etc/more.d\n#include /etc/missing\n")
	f.File("/etc/extra", 0o664, 0, staffGID, "x")
	f.Dir("/etc/more.d", 0o755, 0, 0).File("/etc/more.d/a", 0o440, 0, 0, "").File("/etc/more.d/b~", 0o440, 0, 0, "").File("/etc/more.d/c.bak", 0o440, 0, 0, "")
	f.File("/etc/nsswitch.conf", 0o644, 0, 0, "#include /nope")
	f.Denied["/etc/more.d/a"] = false
	files, dirs, probs := envOf(t, f, s).sudoFiles()
	got := []string{}
	for _, x := range files {
		got = append(got, x.Path)
	}
	if strings.Join(got, ",") != "/etc/sudo.conf,/etc/sudoers.main,/etc/extra,/etc/more.d/a,/etc/nsswitch.conf" || len(dirs["/etc/more.d"]) != 3 {
		t.Fatal(got, dirs)
	}
	if len(probs) != 2 || !strings.Contains(probs[0], "/etc/extra is writable by someone other than root") || !strings.Contains(probs[1], "/etc/missing") {
		t.Fatal(probs)
	}
	// A file root cannot read.
	f.Contents["/etc/more.d/a"] = nil
	delete(f.Contents, "/etc/more.d/a")
	if _, _, probs := envOf(t, f, s).sudoFiles(); !strings.Contains(strings.Join(probs, "|"), "cannot read /etc/more.d/a as root") {
		t.Fatal(probs)
	}
}

// T90a: the gateway user's login routes.
func TestGatewayLocked(t *testing.T) {
	t.Parallel()
	f, s := host(t, newPKI(t, "lock"))
	f.Cmd("AuthenticationAuthority: ;ShadowHash;HASHLIST\nUserShell: /bin/zsh\n", 0, "/usr/bin/dscl", ".", "-read", "/Users/fhgw-gateway", "UserShell", "AuthenticationAuthority")
	if p := envOf(t, f, s).gatewayLocked(); len(p) != 2 || !strings.Contains(p[0], "login shell") || !strings.Contains(p[1], "ShadowHash") {
		t.Fatal(p)
	}
	f.Cmd("", 1, "/usr/bin/dscl", ".", "-read", "/Users/fhgw-gateway", "UserShell", "AuthenticationAuthority")
	if p := envOf(t, f, s).gatewayLocked(); len(p) != 1 {
		t.Fatal(p)
	}
	// Linux, with an authorized_keys file the agent group can write.
	f, s = linuxHost(t)
	f.Cmd("fhgw-gateway:x:502:502::/var/empty:/bin/bash", 0, "/usr/bin/getent", "passwd", "fhgw-gateway")
	f.Cmd("fhgw-gateway P 2026-01-01", 0, "/usr/bin/passwd", "-S", "fhgw-gateway")
	f.Dir("/var/empty", 0o755, 0, 0).Dir("/var/empty/.ssh", 0o775, gatewayUID, staffGID).File("/var/empty/.ssh/authorized_keys", 0o644, gatewayUID, 0, "")
	if p := envOf(t, f, s).gatewayLocked(); len(p) != 3 || !strings.Contains(p[0], "/bin/bash") || !strings.Contains(p[1], "locked password") || !strings.Contains(p[2], "authorized_keys") {
		t.Fatal(p)
	}
	f.Cmd("fhgw-gateway:x:502:502::/var/empty:/usr/sbin/nologin", 0, "/usr/bin/getent", "passwd", "fhgw-gateway")
	f.Cmd("fhgw-gateway LK 2026-01-01", 0, "/usr/bin/passwd", "-S", "fhgw-gateway")
	f.Dir("/var/empty/.ssh", 0o700, gatewayUID, gwGID)
	if p := envOf(t, f, s).gatewayLocked(); len(p) != 0 {
		t.Fatal(p)
	}
	f.Cmd("short", 0, "/usr/bin/getent", "passwd", "fhgw-gateway")
	if p := envOf(t, f, s).gatewayLocked(); len(p) != 1 || !strings.Contains(p[0], "could not read") {
		t.Fatal(p)
	}
}

// T40: a doas rule or polkit rule naming the agent user or its groups.
func TestDoasPolkit(t *testing.T) {
	t.Parallel()
	f, s := linuxHost(t)
	f.File("/etc/doas.conf", 0o644, 0, 0, "# permit fhgw-agent\npermit nopass fhgw-agent as root\n")
	f.Dir("/etc/polkit-1", 0o755, 0, 0).Dir("/etc/polkit-1/rules.d", 0o755, 0, 0).
		File("/etc/polkit-1/rules.d/10.rules", 0o644, 0, 0, `if (subject.isInGroup("x")) return "unix-group:staff";`).
		File("/etc/polkit-1/rules.d/20.rules", 0o644, 0, 0, `nothing here`)
	p := envOf(t, f, s).doasPolkit()
	if len(p) != 2 || !strings.Contains(p[0], "/etc/doas.conf names fhgw-agent") || !strings.Contains(p[1], "names staff") {
		t.Fatal(p)
	}
}

func TestHostID(t *testing.T) {
	t.Parallel()
	f, s := host(t, newPKI(t, "id"))
	e := envOf(t, f, s)
	if id, err := e.hostID(); err != nil || id != "HOST-UUID-1" {
		t.Fatal(id, err)
	}
	f.Cmd("nothing", 0, "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	if _, err := e.hostID(); err == nil {
		t.Fatal("want error")
	}
	f.Name = "linux"
	if _, err := e.hostID(); err == nil || !strings.Contains(err.Error(), "systemd-machine-id-setup") {
		t.Fatal(err)
	}
	f.File("/var/lib/dbus/machine-id", 0o444, 0, 0, "abc\n")
	if id, _ := e.hostID(); id != "abc" {
		t.Fatal(id)
	}
}

// T90a: install refuses when the gateway user cannot list /etc/sudoers.d
// (0750, the RHEL-family mode from package knowledge).
func TestInstallSudoersDirMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	p := newPKI(t, "sdmode")
	f, s := host(t, p)
	f.Dir("/etc/sudoers.d", 0o750, 0, 0)
	_, cfg := adminKey(t)
	cs, rec := checker(f, s, cfg, upstream(t, p, tls0, status(401))).Install(context.Background())
	if rec != nil || !strings.Contains(failed(cs, "sudoers-dir"), "chmod 0755 /etc/sudoers.d") {
		t.Fatal(dump(cs))
	}
	// The gateway user in the folder's group passes.
	f.Dir("/etc/sudoers.d", 0o750, 0, 701)
	cs, rec = checker(f, s, cfg, upstream(t, p, tls0, status(401))).Install(context.Background())
	if rec == nil {
		t.Fatal(dump(cs))
	}
}

// T40: install as a whole with the sudo launcher and a bad rule; and with
// the agent's sudo listing failing.
func TestInstallSudoLauncher(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	p := newPKI(t, "sudo")
	f, s := host(t, p)
	s.Launcher, s.LauncherPath = "sudo", launcher
	mkPath(f, launcher)
	f.File(launcher, 0o755, 0, 0, "launcher")
	f.Cmd(sudoOut("env_reset", "Defaults!"+launcher+" !requiretty", `(fhgw-gateway) NOPASSWD: `+launcher+` ""`), 0, "/usr/bin/sudo", "-n", "-l", "-U", "fhgw-agent")
	priv, cfg := adminKey(t)
	c := checker(f, s, cfg, upstream(t, p, tls0, status(401)))
	rec := install(t, c, priv)
	if rec.LauncherFile == nil || len(rec.SudoRules) != 1 {
		t.Fatalf("%+v", rec)
	}
	f.Cmd(sudoOut("env_reset", "", `(fhgw-gateway) NOPASSWD: `+launcher+` ""`), 0, "/usr/bin/sudo", "-n", "-l", "-U", "fhgw-agent")
	delete(f.Contents, launcher)
	f.Exe = ""
	f.Cmd("", 1, "/usr/bin/id", "-G", "fhgw-gateway")
	f.Cmd("", 1, "/usr/bin/sudo", "-n", "-l", "-U", "root")
	f.Cmd("", 1, "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	cs, rec2 := c.Install(context.Background())
	if rec2 != nil || !strings.Contains(failed(cs, "sudo-rules"), "!requiretty") || failed(cs, "binaries") == "" ||
		failed(cs, "sudoers-dir") == "" || failed(cs, "gateway-sudo-holders") == "" || failed(cs, "host-id") == "" {
		t.Fatal(dump(cs))
	}
	f.Cmd("", 1, "/usr/bin/sudo", "-n", "-l", "-U", "fhgw-agent")
	if cs, _ := c.Install(context.Background()); !strings.Contains(failed(cs, "sudo-rules"), "could not list") {
		t.Fatal(dump(cs))
	}
}

func TestIsSudoRS(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]bool{
		"sudo-rs 0.2.13-0ubuntu1.2\n": true,
		"Sudo version 1.9.15p5\n":     false,
		"":                            false,
	} {
		if isSudoRS(in) != want {
			t.Errorf("%q: want %v", in, want)
		}
	}
}
