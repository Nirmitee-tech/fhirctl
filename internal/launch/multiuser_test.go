//go:build multiuser && (linux || darwin)

package launch

// Tests with real, separate OS users. They need the users and sudo rules that
// .github/workflows/multiuser.yml creates, and the test binary built into a
// folder every user can read:
//
//	go test -c -tags multiuser -o /tmp/mu/launch.test ./internal/launch
//	/tmp/mu/launch.test -test.v -test.run Multiuser
//
// Users: FHIRCTL_MU_AGENT (default fhgw-agent, mapped to an agent),
// FHIRCTL_MU_OTHER (default fhgw-other, not mapped) and FHIRCTL_MU_GW
// (default fhgw-gw, the gateway user for the sudo launcher). The sudo rules
// let the agent and other users run the test binary as the gateway user.

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
)

func muUser(env, def string) string {
	if v := os.Getenv(env); v != "" {
		return v
	}
	return def
}

func muUID(t *testing.T, name string) int {
	t.Helper()
	u, err := user.Lookup(name)
	if err != nil {
		t.Skipf("user %s does not exist: %v", name, err)
	}
	n, _ := strconv.Atoi(u.Uid)
	return n
}

func muExe(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

// TestMUBridgeChild runs only as a child: it is the bridge for one user.
func TestMUBridgeChild(t *testing.T) {
	if flag.NArg() != 2 || flag.Arg(0) != "bridge-child" {
		t.Skip("child only")
	}
	if err := Bridge(nil, RealOS(), flag.Arg(1), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// TestMUSudoChild runs only as a child, as the gateway user under sudo.
func TestMUSudoChild(t *testing.T) {
	if flag.NArg() != 3 || flag.Arg(0) != "sudo-child" {
		t.Skip("child only")
	}
	gw, err := user.Lookup(flag.Arg(2))
	if err != nil {
		t.Fatal(err)
	}
	gwID, _ := strconv.Atoi(gw.Uid)
	c, err := SudoIdentity{OS: RealOS(), HostCheck: hostCheck{lt: LauncherSudo}, Agents: agentSet{flag.Arg(1): true}, GatewayUID: gwID}.Caller(context.Background())
	if err != nil {
		fmt.Printf("REFUSED %v\n", err)
		return
	}
	fmt.Printf("CALLER %d %s %s\n", c.UID, c.Username, c.Launcher)
}

// T53 and T10 with real users: the socket server reads the real peer
// credentials of a bridge run as another OS user, accepts the mapped agent,
// and refuses an unmapped user and its own user.
func TestMultiuserSocketPeerCredentials(t *testing.T) {
	agent := muUser("FHIRCTL_MU_AGENT", "fhgw-agent")
	other := muUser("FHIRCTL_MU_OTHER", "fhgw-other")
	agentID := muUID(t, agent)
	muUID(t, other)
	exe := muExe(t)

	d, err := os.MkdirTemp("/tmp", "mu")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	os.Chmod(d, 0o755)
	sock := filepath.Join(d, "g.sock")
	ln, err := RealOS().Listen(sock, 0o666)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan gwcore.Caller, 4)
	log := &syncBuf{}
	srv := &Server{OS: RealOS(), Agents: agentSet{agent: true}, Log: log, Handler: func(ctx context.Context, c net.Conn, id gwcore.IdentitySource) {
		caller, _ := id.Caller(ctx)
		got <- caller
		io.ReadAll(c)
		c.Write([]byte("pong\n"))
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	defer func() { cancel(); <-done }()

	run := func(asUser string) string {
		var args []string
		if asUser != "" {
			args = []string{"-n", "-u", asUser}
		}
		args = append(args, exe, "-test.run=^TestMUBridgeChild$", "bridge-child", sock)
		name := "sudo"
		if asUser == "" {
			name, args = args[0], args[1:]
		}
		cmd := exec.Command(name, args...)
		cmd.Stdin = strings.NewReader("ping\n")
		var o, e bytes.Buffer
		cmd.Stdout, cmd.Stderr = &o, &e
		if err := cmd.Run(); err != nil {
			// A refused caller may see the server's close as a reset (seen on
			// Linux CI). That is a refusal, not a failure. The checks below
			// still require no "pong" and the logged reason.
			if !strings.Contains(e.String(), "connection to the gateway broke") {
				t.Fatalf("%s: %v %s", asUser, err, e.String())
			}
		}
		return o.String()
	}

	if out := run(agent); !strings.HasPrefix(out, "pong\n") {
		t.Fatalf("agent: %q", out)
	}
	c := <-got
	if c.UID != agentID || c.Username != agent || c.Launcher != LauncherSocket {
		t.Fatalf("agent caller %+v", c)
	}
	// The child test binary prints its own "PASS" line after what it read,
	// so the refusal must be the first line, not the whole output.
	if out := run(other); !strings.HasPrefix(out, string(refusalLine)) || strings.Contains(out, "pong") || !strings.Contains(log.String(), "not mapped") {
		t.Fatalf("other: %q log %q", out, log.String())
	}
	if out := run(""); strings.Contains(out, "pong") || !strings.Contains(log.String(), "gateway's own user") {
		t.Fatalf("self: %q log %q", out, log.String())
	}
}

// T53 with real users: under the sudo launcher the gateway user trusts the
// SUDO_UID set by sudo for a mapped agent, refuses an unmapped user, and
// refuses a SUDO_UID set by hand outside the gateway user.
func TestMultiuserSudoIdentity(t *testing.T) {
	agent := muUser("FHIRCTL_MU_AGENT", "fhgw-agent")
	other := muUser("FHIRCTL_MU_OTHER", "fhgw-other")
	gw := muUser("FHIRCTL_MU_GW", "fhgw-gw")
	agentID := muUID(t, agent)
	muUID(t, other)
	muUID(t, gw)
	exe := muExe(t)
	child := func(env []string, args ...string) string {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
		return string(out)
	}
	tail := []string{exe, "-test.run=^TestMUSudoChild$", "sudo-child", agent, gw}
	out := child(nil, append([]string{"sudo", "-n", "-u", agent, "sudo", "-n", "-u", gw}, tail...)...)
	if !strings.Contains(out, fmt.Sprintf("CALLER %d %s sudo", agentID, agent)) {
		t.Fatalf("agent through sudo: %s", out)
	}
	out = child(nil, append([]string{"sudo", "-n", "-u", other, "sudo", "-n", "-u", gw}, tail...)...)
	if !strings.Contains(out, "REFUSED") || !strings.Contains(out, "not mapped") {
		t.Fatalf("other through sudo: %s", out)
	}
	out = child([]string{"SUDO_UID=" + strconv.Itoa(agentID)}, tail...)
	if !strings.Contains(out, "REFUSED") || !strings.Contains(out, "must run as the gateway user") {
		t.Fatalf("hand-set SUDO_UID: %s", out)
	}
}
