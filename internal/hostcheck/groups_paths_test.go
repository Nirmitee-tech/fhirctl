package hostcheck

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview/osviewfake"
)

func envOf(t *testing.T, f *osviewfake.OS, s *Settings) *env {
	t.Helper()
	lsAll(f)
	_, cfg := adminKey(t)
	e, probs := (&Checker{OS: f, Settings: s, Config: cfg}).newEnv(context.Background())
	if probs != nil {
		t.Fatal(probs)
	}
	return e
}

// linuxHost turns the macOS fixture into a Linux one for group checks.
func linuxHost(t *testing.T) (*osviewfake.OS, *Settings) {
	f, s := host(t, newPKI(t, "linux"))
	f.Name = "linux"
	return f, s
}

// T37: the agent user in admin, in docker, or in an extra forbidden group
// fails; root, the admin user and _mbsetupuser in admin with the agent user
// not in it passes (the fixture's case).
func TestAgentGroupsMac(t *testing.T) {
	t.Parallel()
	for _, g := range []string{"admin", "docker", "podman", "fhirctl-binders", "lab-admins"} {
		f, s := host(t, newPKI(t, g))
		s.ExtraForbiddenGroups = []string{"lab-admins"}
		f.Cmd("no", 67, "/usr/sbin/dseditgroup", "-o", "checkmember", "-m", "fhgw-agent", "lab-admins")
		f.Cmd("yes fhgw-agent is a member of "+g, 0, "/usr/sbin/dseditgroup", "-o", "checkmember", "-m", "fhgw-agent", g)
		p := envOf(t, f, s).checkAgentGroups()
		if len(p) != 1 || !strings.Contains(p[0], "is in the group "+g) || !strings.Contains(p[0], "dseditgroup -o edit -d") {
			t.Fatal(g, p)
		}
	}
	f, s := host(t, newPKI(t, "nf"))
	f.Cmd("Group not found.", 64, "/usr/sbin/dseditgroup", "-o", "checkmember", "-m", "fhgw-agent", "lxd")
	// Measured: the real dseditgroup prints this on standard error.
	f.Cmds["/usr/sbin/dseditgroup -o checkmember -m fhgw-agent sudo"] = osview.RunResult{Stderr: []byte("Group not found.\n"), Exit: 64}
	f.Cmd("odd", 2, "/usr/sbin/dseditgroup", "-o", "checkmember", "-m", "fhgw-agent", "wheel")
	delete(f.Cmds, "/usr/sbin/dseditgroup -o checkmember -m fhgw-agent disk")
	p := envOf(t, f, s).checkAgentGroups()
	if len(p) != 2 || !strings.Contains(p[0], "exited 2") || !strings.Contains(p[1], "could not run") {
		t.Fatal(p)
	}
}

// T37 (Linux): by name, and a forbidden group that shares its ID with an
// allowed name.
func TestAgentGroupsLinux(t *testing.T) {
	t.Parallel()
	f, s := linuxHost(t)
	f.Cmd("1000 999", 0, "/usr/bin/id", "-G", "fhgw-agent").Cmd("agent docker", 0, "/usr/bin/id", "-Gn", "fhgw-agent")
	if p := envOf(t, f, s).checkAgentGroups(); len(p) != 1 || !strings.Contains(p[0], "group docker") || !strings.Contains(p[0], "gpasswd -d") {
		t.Fatal(p)
	}
	f, s = linuxHost(t)
	f.Cmd("1000 4", 0, "/usr/bin/id", "-G", "fhgw-agent").Cmd("agent logs", 0, "/usr/bin/id", "-Gn", "fhgw-agent")
	f.Cmd("adm:x:4:", 0, "/usr/bin/getent", "group", "adm").Cmd("bad", 0, "/usr/bin/getent", "group", "wheel")
	if p := envOf(t, f, s).checkAgentGroups(); len(p) != 1 || !strings.Contains(p[0], "ID of adm under another name") {
		t.Fatal(p)
	}
	// id output that does not parse fails closed.
	f, s = linuxHost(t)
	f.Cmd("x", 0, "/usr/bin/id", "-G", "fhgw-agent")
	if _, err := (&Checker{OS: f, Settings: s}).newEnv(context.Background()); err == nil {
		t.Fatal("want error")
	}
	if _, _, err := idGroups(context.Background(), f, "fhgw-agent"); err == nil {
		t.Fatal("want error")
	}
	f.Cmd("1 2", 0, "/usr/bin/id", "-G", "fhgw-agent")
	if _, _, err := idGroups(context.Background(), f, "fhgw-agent"); err == nil || !strings.Contains(err.Error(), "2 group IDs but 3 names") {
		t.Fatal(err)
	}
}

// T97: the admin user or the gateway user missing from the inbox groups.
func TestInboxMembers(t *testing.T) {
	t.Parallel()
	f, s := host(t, newPKI(t, "inbox"))
	f.Cmd("no", 67, "/usr/sbin/dseditgroup", "-o", "checkmember", "-m", "apple", "fhirctl-revokers")
	f.Cmd("x", 3, "/usr/sbin/dseditgroup", "-o", "checkmember", "-m", "fhgw-gateway", "fhirctl-binders")
	if p := envOf(t, f, s).checkInboxMembers(); len(p) != 2 || !strings.Contains(p[1], "apple is not in the group fhirctl-revokers") && !strings.Contains(p[0], "apple") {
		t.Fatal(p)
	}
	f, s = linuxHost(t)
	f.Cmd("503 701", 0, "/usr/bin/id", "-G", "apple").Cmd("staff fhirctl-binders", 0, "/usr/bin/id", "-Gn", "apple")
	f.Cmd("502", 0, "/usr/bin/id", "-G", "fhgw-gateway").Cmd("fhgw-gateway", 0, "/usr/bin/id", "-Gn", "fhgw-gateway")
	p := envOf(t, f, s).checkInboxMembers()
	if len(p) != 3 {
		t.Fatal(p)
	}
}

// T41 and T91: protected paths and secrets.
func TestWriteProtected(t *testing.T) {
	t.Parallel()
	owners := map[int]bool{adminUID: true, gatewayUID: true}
	cases := map[string]struct {
		setup func(f *osviewfake.OS)
		path  string
		want  string
	}{
		"ok":                 {func(*osviewfake.OS) {}, "/etc/fhirctl/policy.json", ""},
		"relative":           {func(*osviewfake.OS) {}, "etc/x", "not an absolute path"},
		"missing":            {func(*osviewfake.OS) {}, "/etc/fhirctl/nope", "cannot check"},
		"agent owns":         {func(f *osviewfake.OS) { f.File("/etc/fhirctl/policy.json", 0o644, agentUID, 0, "") }, "/etc/fhirctl/policy.json", "owned by user 501"},
		"agent group writes": {func(f *osviewfake.OS) { f.Dir("/etc/fhirctl", 0o775, 0, staffGID) }, "/etc/fhirctl/policy.json", "group 20, which the agent user holds"},
		"world writes":       {func(f *osviewfake.OS) { f.File("/etc/fhirctl/policy.json", 0o666, 0, 0, "") }, "/etc/fhirctl/policy.json", "anyone can write"},
		"stranger owns":      {func(f *osviewfake.OS) { f.File("/etc/fhirctl/policy.json", 0o644, 777, 0, "") }, "/etc/fhirctl/policy.json", "owned by user 777"},
		"acl write": {func(f *osviewfake.OS) {
			f.Cmd("-rw-r--r--+ 1 root wheel 0 x\n 0: user:fhgw-agent allow write,append\n", 0, "/bin/ls", "-led", "/etc/fhirctl/policy.json")
		}, "/etc/fhirctl/policy.json", "grants write"},
		"acl write stranger": {func(f *osviewfake.OS) {
			f.Cmd("-rw-r--r--+ 1 root wheel 0 x\n 0: group:somegroup allow add_file\n", 0, "/bin/ls", "-led", "/etc/fhirctl")
		}, "/etc/fhirctl/policy.json", "grants write"},
		"acl deny ignored, admin allowed": {func(f *osviewfake.OS) {
			f.Cmd("x\n 0: user:apple allow write\n 1: user:root allow write\n 2: group:everyone deny write\n", 0, "/bin/ls", "-led", "/etc/fhirctl")
		}, "/etc/fhirctl/policy.json", ""},
		"acl unreadable": {func(f *osviewfake.OS) { f.Cmd("", 1, "/bin/ls", "-led", "/etc/fhirctl") }, "/etc/fhirctl/policy.json", "could not read the ACL"},
		"root symlink to agent dir": {func(f *osviewfake.OS) {
			f.Dir("/opt", 0o755, 0, 0).Dir("/opt/agent", 0o755, agentUID, staffGID).File("/opt/agent/policy.json", 0o644, 0, 0, "")
			f.Link("/etc/fhirctl/link", "/opt/agent", 0)
		}, "/etc/fhirctl/link/policy.json", "/opt/agent is owned by user 501"},
		"root symlink ok": {func(f *osviewfake.OS) { f.Link("/etc/fhirctl/link", "policy.json", 0) }, "/etc/fhirctl/link", ""},
		"user symlink":    {func(f *osviewfake.OS) { f.Link("/etc/fhirctl/link", "policy.json", adminUID) }, "/etc/fhirctl/link", "symlink not owned by root"},
		"loop": {func(f *osviewfake.OS) {
			f.Link("/etc/fhirctl/a", "b", 0).Link("/etc/fhirctl/b", "a", 0)
		}, "/etc/fhirctl/a", "too many symlinks"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, s := host(t, newPKI(t, "wp"))
			tc.setup(f)
			p := envOf(t, f, s).writeProtected(tc.path, owners)
			if tc.want == "" && len(p) != 0 || tc.want != "" && (len(p) != 1 || !strings.Contains(p[0], tc.want)) {
				t.Fatalf("want %q, got %q", tc.want, p)
			}
		})
	}
}

func TestSecret(t *testing.T) {
	t.Parallel()
	const key = "/var/lib/fhirctl/audit.key"
	cases := map[string]struct {
		setup func(f *osviewfake.OS)
		path  string
		want  string
	}{
		"ok":       {func(*osviewfake.OS) {}, key, ""},
		"relative": {func(*osviewfake.OS) {}, "x.key", "not an absolute path"},
		"missing":  {func(*osviewfake.OS) {}, "/var/lib/fhirctl/none", "cannot check"},
		"credential 0644 in open folder": {func(f *osviewfake.OS) {
			f.Dir("/var/lib/fhirctl", 0o755, gatewayUID, gwGID).File(key, 0o644, gatewayUID, gwGID, "")
		}, key, "can be read by the agent user"},
		"0644 in closed folder passes": {func(f *osviewfake.OS) { f.File(key, 0o644, gatewayUID, gwGID, "") }, key, ""},
		"group readable by agent group": {func(f *osviewfake.OS) {
			f.Dir("/var/lib/fhirctl", 0o711, gatewayUID, gwGID).File(key, 0o640, gatewayUID, staffGID, "")
		}, key, "can be read"},
		"world readable, searchable folder": {func(f *osviewfake.OS) {
			f.Dir("/var/lib/fhirctl", 0o711, gatewayUID, gwGID).File(key, 0o604, gatewayUID, gwGID, "")
		}, key, "can be read"},
		"hard link": {func(f *osviewfake.OS) {
			fi := f.Files[key]
			fi.Nlink = 2
			f.Files[key] = fi
		}, key, "2 hard links"},
		"folder writable by agent group": {func(f *osviewfake.OS) { f.Dir("/var/lib/fhirctl", 0o770, gatewayUID, staffGID) }, key, "could swap it"},
		"symlink":                        {func(f *osviewfake.OS) { f.Link("/var/lib/fhirctl/l.key", "audit.key", 0) }, "/var/lib/fhirctl/l.key", "is a symlink"},
		"wrong owner":                    {func(f *osviewfake.OS) { f.File(key, 0o600, 0, 0, "") }, key, "owned by user 0"},
		"agent owns":                     {func(f *osviewfake.OS) { f.File(key, 0o600, agentUID, 0, "") }, key, "owned by the agent user"},
		"not a file":                     {func(f *osviewfake.OS) { f.Dir(key, 0o700, gatewayUID, 0) }, key, "not a regular file"},
		"everyone ACL read (macOS)": {func(f *osviewfake.OS) {
			f.Dir("/var/lib/fhirctl", 0o711, gatewayUID, gwGID)
			f.Cmd("-rw-------+ 1 x\n 0: group:everyone allow read\n", 0, "/bin/ls", "-led", key)
		}, key, "can be read"},
		"acl search opens folder": {func(f *osviewfake.OS) {
			f.File(key, 0o604, gatewayUID, gwGID, "")
			f.Cmd("d---------+ x\n 0: user:fhgw-agent allow search\n", 0, "/bin/ls", "-led", "/var/lib/fhirctl")
		}, key, "can be read"},
		"acl unreadable": {func(f *osviewfake.OS) { f.Cmd("", 1, "/bin/ls", "-led", key) }, key, "could not read the ACL"},
		"rule 5 hidden from both": {func(f *osviewfake.OS) {
			f.Dir("/var/lib/fhirctl/inner", 0o700, adminUID, 0).File("/var/lib/fhirctl/inner/k", 0o644, gatewayUID, 0, "")
			f.Denied["/var/lib/fhirctl/inner/k"] = true
		}, "/var/lib/fhirctl/inner/k", ""},
		"rule 5 agent can search": {func(f *osviewfake.OS) {
			f.Dir("/srv", 0o755, adminUID, 0).Dir("/srv/inner", 0o701, adminUID, 0)
			f.Denied["/srv/inner/k"] = true
		}, "/srv/inner/k", "cannot see past /srv/inner"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, s := host(t, newPKI(t, "sec"))
			tc.setup(f)
			p := envOf(t, f, s).secret(tc.path, gatewayUID, "Secret")
			if tc.want == "" && len(p) != 0 || tc.want != "" && (len(p) != 1 || !strings.Contains(p[0], tc.want)) {
				t.Fatalf("want %q, got %q", tc.want, p)
			}
		})
	}
}

func posixACL(entries ...[3]int) []byte {
	b := make([]byte, 4+8*len(entries))
	binary.LittleEndian.PutUint32(b, 2)
	for i, e := range entries {
		binary.LittleEndian.PutUint16(b[4+8*i:], uint16(e[0]))
		binary.LittleEndian.PutUint16(b[6+8*i:], uint16(e[1]))
		binary.LittleEndian.PutUint32(b[8+8*i:], uint32(e[2]))
	}
	return b
}

func TestLinuxACL(t *testing.T) {
	t.Parallel()
	f, s := linuxHost(t)
	f.Xattrs["/etc/fhirctl/policy.json\x00system.posix_acl_access"] = posixACL([3]int{1, 6, 0}, [3]int{2, 6, agentUID}, [3]int{0x20, 4, 0})
	e := envOf(t, f, s)
	if p := e.writeProtected("/etc/fhirctl/policy.json", map[int]bool{}); len(p) != 1 || !strings.Contains(p[0], "user:501") {
		t.Fatal(p)
	}
	f.Xattrs["/etc/fhirctl/policy.json\x00system.posix_acl_access"] = posixACL([3]int{8, 4, staffGID})
	if p := e.secret("/etc/fhirctl/policy.json", 0, "Secret"); len(p) != 1 || !strings.Contains(p[0], "can be read") {
		t.Fatal(p)
	}
	f.Xattrs["/etc\x00system.posix_acl_default"] = []byte{1, 2, 3}
	if p := e.writeProtected("/etc/fhirctl/policy.json", map[int]bool{}); len(p) != 1 || !strings.Contains(p[0], "unreadable POSIX ACL") {
		t.Fatal(p)
	}
	// Trusted named entries pass: root and an allowed owner.
	f.Xattrs["/etc\x00system.posix_acl_default"] = posixACL([3]int{2, 7, 0}, [3]int{2, 7, adminUID})
	f.Xattrs["/etc/fhirctl/policy.json\x00system.posix_acl_access"] = posixACL()
	if p := e.writeProtected("/etc/fhirctl/policy.json", map[int]bool{adminUID: true}); len(p) != 0 {
		t.Fatal(p)
	}
	// Other systems read no ACL.
	f.Name = "freebsd"
	if es, err := e.acl("/etc", osview.FileInfo{}); es != nil || err != nil {
		t.Fatal(es, err)
	}
}

func TestParseACLs(t *testing.T) {
	t.Parallel()
	// Measured /bin/ls -led output on macOS 26.5, 28 Nov 2026.
	out := "drwxr-xr-x+ 3 apple  wheel  96 28 Nov 19:31 acl/d\n 0: group:staff allow add_file,search,file_inherit\n 1: group:staff inherited allow write,execute\n 2: user:nobody deny read\n 3: user:x allow list\n"
	es := parseMacACL([]byte(out))
	if len(es) != 3 || !es[0].Write || !es[0].Exec || !es[0].Group || !es[1].Write || !es[2].Read || es[2].Group {
		t.Fatalf("%+v", es)
	}
	if _, err := parsePosixACL([]byte{2, 0, 0, 0, 1}); err == nil {
		t.Fatal("want error")
	}
	if _, err := parsePosixACL([]byte{3, 0, 0, 0}); err == nil {
		t.Fatal("want error")
	}
}

func FuzzParseMacACL(f *testing.F) {
	f.Add([]byte(" 0: group:everyone allow read\n"))
	f.Add([]byte("-rw-r--r--+ 1 a b\n 0: user:x inherited allow write,append\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, e := range parseMacACL(b) {
			if e.ID != -1 || e.Name == "" {
				t.Fatalf("%+v", e)
			}
		}
		_, _ = parsePosixACL(b)
	})
}
