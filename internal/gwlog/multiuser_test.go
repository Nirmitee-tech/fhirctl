//go:build multiuser && !windows

package gwlog

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// T106 with real OS users: the agent user cannot connect to the log writer
// socket (the 0700 log folder stops it), and if the folder were opened, the
// peer check would refuse it. Run as the gateway user with FHIRCTL_MU_AGENT
// naming an agent user this process may run commands as through sudo -n.
// Written but not yet run on any machine.
func TestMultiuserAgentCannotWriteLog(t *testing.T) {
	agent := os.Getenv("FHIRCTL_MU_AGENT")
	if agent == "" {
		t.Skip("set FHIRCTL_MU_AGENT to an agent user reachable with sudo -n")
	}
	r := newRig(t)
	r.open(t, nil)
	sock, _ := serve(t, r, RealOS{}, os.Getuid())
	out, err := exec.Command("sudo", "-n", "-u", agent, "/bin/sh", "-c",
		`printf '{"op":"append","record":{"Tool":"t","Decision":"allowed"}}\n' | nc -U `+sock).CombinedOutput()
	if err == nil && strings.Contains(string(out), `"ok":true`) {
		t.Fatalf("agent wrote the log: %s", out)
	}
	if _, err := os.Stat(r.logPath); !os.IsNotExist(err) {
		t.Fatal("the agent's record reached the log")
	}
	// Open the folder and the socket to everyone: the peer check still refuses.
	// Every folder up to the test root must open too, or the file mode
	// stops the agent before the peer check runs (seen on Linux CI).
	for d := filepath.Dir(sock); d != "/" && d != os.TempDir() && d != filepath.Dir(os.TempDir()); d = filepath.Dir(d) {
		os.Chmod(d, 0o755)
	}
	os.Chmod(sock, 0o777)
	// Keep the connection open for a second after the request, so nc reads
	// the server's refusal before it exits.
	out, _ = exec.Command("sudo", "-n", "-u", agent, "/bin/sh", "-c",
		`{ printf '{"op":"append","record":{"Tool":"t","Decision":"allowed"}}\n'; sleep 1; } | nc -U `+sock).CombinedOutput()
	if !strings.Contains(string(out), "may not write the gateway log") {
		t.Fatalf("peer check: %s", out)
	}
}
