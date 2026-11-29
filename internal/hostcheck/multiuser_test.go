//go:build multiuser

package hostcheck

// Tests that need real, separate OS users and root. They are built only with
// -tags multiuser and run in the multi-user jobs, as root, on a throwaway
// machine where these users exist:
//
//	FHIRCTL_MU_AGENT    agent user (no admin, no sudo rules)
//	FHIRCTL_MU_GATEWAY  gateway user (locked, no shell)
//	FHIRCTL_MU_ADMIN    admin user
//
// They change group membership and file modes on that machine, so never run
// them on a workstation. They have not been run yet.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

func muSettings(t *testing.T) *Settings {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("multi-user tests run as root")
	}
	a, g, ad := os.Getenv("FHIRCTL_MU_AGENT"), os.Getenv("FHIRCTL_MU_GATEWAY"), os.Getenv("FHIRCTL_MU_ADMIN")
	if a == "" || g == "" || ad == "" {
		t.Skip("set FHIRCTL_MU_AGENT, FHIRCTL_MU_GATEWAY and FHIRCTL_MU_ADMIN")
	}
	return &Settings{Format: SettingsFormat, AgentUser: a, GatewayUser: g, AdminUser: ad, Launcher: "socket",
		HostCheckFile: "/etc/fhirctl-mu/host-check.json",
		Upstream:      Upstream{Reach: "authenticated", BaseURL: "https://fhir.invalid/fhir", TLS: UpstreamTLS{SPKISHA256: []string{strings.Repeat("ab", 32)}}}}
}

func muEnv(t *testing.T, s *Settings) *env {
	t.Helper()
	e, p := (&Checker{OS: osview.Real{}, Settings: s, Config: &signed.Config{}}).newEnv(context.Background())
	if p != nil {
		t.Fatal(p)
	}
	return e
}

func sh(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v %s", name, args, err, out)
	}
}

// T37: the agent user added to admin with dseditgroup (macOS) or to wheel
// (Linux) fails; removed, it passes, while root and the admin user stay in.
func TestMultiuserAgentGroups(t *testing.T) {
	s := muSettings(t)
	group, add, del := "wheel", []string{"/usr/sbin/usermod", "-aG", "wheel", s.AgentUser}, []string{"/usr/bin/gpasswd", "-d", s.AgentUser, "wheel"}
	if runtime.GOOS == "darwin" {
		group = "admin"
		add = []string{"/usr/sbin/dseditgroup", "-o", "edit", "-a", s.AgentUser, "-t", "user", "admin"}
		del = []string{"/usr/sbin/dseditgroup", "-o", "edit", "-d", s.AgentUser, "-t", "user", "admin"}
	}
	if p := muEnv(t, s).checkAgentGroups(); len(p) != 0 {
		t.Fatalf("clean agent user failed: %v", p)
	}
	sh(t, add[0], add[1:]...)
	defer sh(t, del[0], del[1:]...)
	if p := muEnv(t, s).checkAgentGroups(); len(p) == 0 || !strings.Contains(strings.Join(p, "|"), group) {
		t.Fatalf("agent in %s passed: %v", group, p)
	}
}

// T41: a config the agent user can write fails; a secret the agent user
// can read fails; with 0600 in a closed folder both pass.
func TestMultiuserPaths(t *testing.T) {
	s := muSettings(t)
	// Not t.TempDir: /tmp is writable by everyone, so every path under it
	// fails the swap check, which is correct. Use a root-owned folder instead.
	// On macOS /var is a link to /private/var, and secret paths must not pass
	// through a link, so the test uses the real path there.
	base := "/var/lib"
	if runtime.GOOS == "darwin" {
		base = "/private/var/db"
	}
	dir, err := os.MkdirTemp(base, "fhirctl-mu-paths-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sh(t, "/bin/chmod", "0755", dir)
	cfg := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(cfg, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	sh(t, "/usr/sbin/chown", s.AgentUser, cfg)
	e := muEnv(t, s)
	if p := e.writeProtected(cfg, map[int]bool{}); len(p) == 0 {
		t.Fatal("agent-owned config passed")
	}
	sh(t, "/usr/sbin/chown", "root", cfg)
	key := filepath.Join(dir, "audit.key")
	if err := os.WriteFile(key, []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	sh(t, "/usr/sbin/chown", s.GatewayUser, key)
	if p := e.secret(key, e.gateway.UID, "Secret"); len(p) == 0 {
		t.Fatal("world-readable key passed")
	}
	sh(t, "/bin/chmod", "0600", key)
	if p := e.secret(key, e.gateway.UID, "Secret"); len(p) != 0 {
		t.Fatal(p)
	}
}

// T90a, as root: the agent user with no sudo rules passes the socket
// launcher rule.
func TestMultiuserSudoRules(t *testing.T) {
	s := muSettings(t)
	l, err := muEnv(t, s).sudoList(s.AgentUser)
	if err != nil {
		t.Fatal(err)
	}
	p := launcherProblems(l, s)
	// The CI job gives the agent a sudo launcher rule for the launch tests.
	// With the socket launcher configured, that rule must be reported; with
	// no rule, nothing is reported.
	if len(l.Rules) > 0 {
		if len(p) == 0 || !strings.Contains(strings.Join(p, "|"), "must hold none") {
			t.Fatalf("a sudo rule for the agent was not reported: %v", p)
		}
		return
	}
	if len(p) != 0 {
		t.Fatal(p)
	}
}
