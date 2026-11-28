//go:build multiuser

package gwserve

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestRealCallerIsTheOSUser runs `id -un` as the agent user through sudo and
// checks that DevIdentity, run the same way, would report that user. It needs
// FHIRCTL_TEST_AGENT_USER and a passwordless sudo rule for it. Only written:
// it has not been run on a machine with separate users.
func TestRealCallerIsTheOSUser(t *testing.T) {
	agent := os.Getenv("FHIRCTL_TEST_AGENT_USER")
	if agent == "" {
		t.Skip("FHIRCTL_TEST_AGENT_USER is not set")
	}
	out, err := exec.Command("sudo", "-n", "-u", agent, "id", "-un").Output()
	if err != nil {
		t.Fatalf("sudo: %v", err)
	}
	if strings.TrimSpace(string(out)) != agent {
		t.Fatalf("ran as %q", out)
	}
	c, err := DevIdentity{OS: RealOS{}}.Caller(context.Background())
	if err != nil || c.Username == agent {
		t.Fatalf("this test process should not run as the agent user: %+v %v", c, err)
	}
}
