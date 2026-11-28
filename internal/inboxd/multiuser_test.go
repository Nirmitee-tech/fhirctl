//go:build multiuser && (linux || darwin)

package inboxd

// Multi-user checks for T97 and T76/T83 (the parts that need real OS
// users). They run only with `-tags multiuser`, as root, on a host where the
// setup guide's users, groups and state folder exist:
//
//	FHIRCTL_MU_STATE    state folder (0711, gateway-owned, inboxes 3770)
//	FHIRCTL_MU_GATEWAY  gateway user (member of both inbox groups)
//	FHIRCTL_MU_BINDER   a member of fhirctl-binders
//	FHIRCTL_MU_BINDER2  a second member of fhirctl-binders
//	FHIRCTL_MU_AGENT    the agent user (in neither group)
//
// They have not been run yet: no multi-user job exists in CI so far.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func muEnv(t *testing.T) (Layout, map[string]string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("multi-user tests run as root")
	}
	u := map[string]string{}
	for _, k := range []string{"GATEWAY", "BINDER", "BINDER2", "AGENT"} {
		u[k] = os.Getenv("FHIRCTL_MU_" + k)
		if u[k] == "" {
			t.Skip("FHIRCTL_MU_" + k + " is not set")
		}
	}
	s := os.Getenv("FHIRCTL_MU_STATE")
	if s == "" {
		t.Skip("FHIRCTL_MU_STATE is not set")
	}
	return Layout{State: s}, u
}

// as runs a shell command as user, with umask 077 as the trial did.
func as(user, script string) (string, error) {
	out, err := exec.Command("/usr/bin/sudo", "-n", "-u", user, "/bin/sh", "-c", "umask 077; "+script).CombinedOutput()
	return string(out), err
}

func TestMultiuserInboxPermissions(t *testing.T) {
	l, u := muEnv(t)
	// sudo to the gateway user works (the harness needs it).
	if out, err := as(u["GATEWAY"], "true"); err != nil {
		t.Fatalf("sudo to the gateway user: %s", out)
	}
	// The agent cannot create a file in either inbox, or list <state>.
	for _, d := range []string{l.Bindings(), l.Revoke()} {
		if _, err := as(u["AGENT"], "echo x > "+filepath.Join(d, "agent-file")); err == nil {
			t.Errorf("agent wrote into %s", d)
		}
	}
	if _, err := as(u["BINDER"], "ls "+l.State); err == nil {
		t.Error("binder listed <state>")
	}
	// A binder writes through <state> at 0711; another binder cannot delete
	// or rename that file.
	name := filepath.Join(l.Bindings(), "mu-test.json")
	if out, err := as(u["BINDER"], "echo x > "+name+" && chmod 0640 "+name); err != nil {
		t.Fatalf("binder write: %s", out)
	}
	defer os.Remove(name)
	if _, err := as(u["BINDER2"], "rm -f "+name); err == nil {
		if _, serr := os.Lstat(name); serr != nil {
			t.Error("second binder deleted the file")
		}
	}
	if _, err := as(u["BINDER2"], "mv "+name+" "+name+".moved"); err == nil {
		t.Error("second binder renamed the file")
	}
	// Measured on macOS 28 Nov 2026: a member can hard-link another member's
	// 0640 file. On Linux with fs.protected_hardlinks=1 this is refused.
	out, err := as(u["BINDER2"], "ln "+name+" "+name+".link")
	t.Logf("hard link by second binder: err=%v out=%s", err, strings.TrimSpace(out))
	os.Remove(name + ".link")
	// The gateway user, as a member, reads the 0640 file.
	if out, err := as(u["GATEWAY"], "cat "+name); err != nil {
		t.Errorf("gateway could not read a 0640 pending file: %s", out)
	}
}
