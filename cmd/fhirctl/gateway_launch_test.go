package main

import (
	"bytes"
	"errors"
	"flag"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/launch"
)

// T60 (logic, every platform): the Windows refusal prints the R-P2 message
// and exits 2; init and keygen are not refused.
func TestRefuseGatewayOnWindows(t *testing.T) {
	t.Parallel()
	for _, sub := range []string{"--stdio", "--dev", "doctor", "install", "bridge"} {
		var errw bytes.Buffer
		if err := refuseGatewayOn("windows", sub, &errw); !errors.Is(err, flag.ErrHelp) || !strings.Contains(errw.String(), launch.WindowsRefusal) {
			t.Fatalf("%s: %v %q", sub, err, errw.String())
		}
	}
	for _, sub := range []string{"init", "keygen"} {
		if err := refuseGatewayOn("windows", sub, &bytes.Buffer{}); err != nil {
			t.Fatalf("%s refused", sub)
		}
	}
	if err := refuseGatewayOn("linux", "bridge", &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
}

// T39a (in-process): the bridge with any argument exits 2 and writes nothing
// to stdout.
func TestGatewayBridgeArgs(t *testing.T) {
	t.Parallel()
	code, out, errw := runCmd("", "gateway", "bridge", "--patient", "Patient/1")
	if runtime.GOOS == "windows" {
		if code != 2 || out != "" || !strings.Contains(errw, "not supported on Windows") {
			t.Fatalf("%d %q %q", code, out, errw)
		}
		return
	}
	if code != 2 || out != "" || !strings.Contains(errw, "takes no arguments") {
		t.Fatalf("%d %q %q", code, out, errw)
	}
}

// Binary tests: the real fhirctl. On Windows every gateway mode exits 2 with
// the R-P2 message and other commands still run (T60). Elsewhere the bridge
// refuses arguments (T39a) and, with no service at the fixed socket path,
// exits 1 with a plain reason on stderr and nothing on stdout.
func TestBinaryGatewayLaunch(t *testing.T) {
	t.Parallel()
	runBin := func(args ...string) (int, string, string) {
		cmd := exec.Command(bin, args...)
		cmd.Stdin = strings.NewReader("{}\n")
		var o, e bytes.Buffer
		cmd.Stdout, cmd.Stderr = &o, &e
		err := cmd.Run()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return code, o.String(), e.String()
	}
	if runtime.GOOS == "windows" {
		for _, a := range [][]string{{"gateway", "--stdio"}, {"gateway", "--dev"}, {"gateway", "doctor"}, {"gateway", "install"}, {"gateway", "bridge"}} {
			code, out, errw := runBin(a...)
			if code != 2 || out != "" || !strings.Contains(errw, launch.WindowsRefusal) {
				t.Fatalf("%v: %d %q %q", a, code, out, errw)
			}
		}
		if code, out, _ := runBin("version"); code != 0 || !strings.Contains(out, "fhirctl") {
			t.Fatalf("version: %d %q", code, out)
		}
		return
	}
	code, out, errw := runBin("gateway", "bridge", "--dev")
	if code != 2 || out != "" || !strings.Contains(errw, "takes no arguments") {
		t.Fatalf("args: %d %q %q", code, out, errw)
	}
	code, out, errw = runBin("gateway", "bridge")
	if code != 1 || out != "" || !strings.Contains(errw, "cannot reach the gateway service at "+launch.SocketPath) {
		t.Fatalf("no service: %d %q %q", code, out, errw)
	}
}
