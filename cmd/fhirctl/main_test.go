package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/audit"
)

// Unit-level: call run() directly. Fast.
func TestRunUnknownCommand(t *testing.T) {
	t.Parallel()
	var out, errw bytes.Buffer
	if code := run([]string{"nope"}, nil, &out, &errw); code != 2 || !strings.Contains(errw.String(), "Unknown command") {
		t.Fatalf("code=%d err=%s", code, errw.String())
	}
}

func TestRunMask(t *testing.T) {
	t.Parallel()
	in := strings.NewReader(`{"resourceType":"Patient","name":[{"family":"Rivera"}]}` + "\nbad\n")
	var out, errw bytes.Buffer
	if code := run([]string{"mask"}, in, &out, &errw); code != 0 {
		t.Fatalf("code=%d %s", code, errw.String())
	}
	if strings.Contains(out.String(), "Rivera") || !strings.Contains(errw.String(), "Masked 1 resources, skipped 1") {
		t.Fatalf("out=%s err=%s", out.String(), errw.String())
	}
}

func TestRunVersionDefaults(t *testing.T) {
	t.Parallel()
	var out, errw bytes.Buffer
	if code := run([]string{"version"}, nil, &out, &errw); code != 0 {
		t.Fatalf("code=%d", code)
	}
	if got := out.String(); got != "fhirctl 0.0.0-dev (commit none, built unknown)\n" {
		t.Fatalf("got %q", got)
	}
}

// Integration: build the real binary once and drive it like a user.
var bin string

// noCoverNoise drops the line the Go coverage runtime prints when several
// instrumented copies of one binary start at once and race on its metadata
// file (seen under make cover only). It is not fhirctl output.
func noCoverNoise(s string) string {
	var keep []string
	skipBlank := false
	for _, l := range strings.SplitAfter(s, "\n") {
		switch {
		case strings.HasPrefix(l, "error: coverage meta-data emit failed"):
			skipBlank = true // the runtime ends its message with a blank line
		case skipBlank && l == "\n":
			skipBlank = false
		default:
			skipBlank = false
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "")
}

// prebuild, when set, starts building another test binary in the
// background while the serial tests run.
var prebuild func()

// postrun, when set, runs after the tests to clean up what prebuild made.
var postrun func()

func TestMain(m *testing.M) {
	dir, _ := os.MkdirTemp("", "fhirctl-bin")
	bin = filepath.Join(dir, "fhirctl")
	if runtime.GOOS == "windows" {
		bin += ".exe" // Windows runs only files with an executable extension
	}
	// When FHIRCTL_COVERDIR is set, build an instrumented binary so the process
	// tests count toward coverage (see `make cover`).
	args := []string{"build", "-o", bin}
	if os.Getenv("FHIRCTL_COVERDIR") != "" {
		args = append(args, "-cover", "-coverpkg=github.com/Nirmitee-tech/fhirctl/...")
		os.Setenv("GOCOVERDIR", os.Getenv("FHIRCTL_COVERDIR"))
	}
	if out, err := exec.Command("go", append(args, ".")...).CombinedOutput(); err != nil {
		os.Stderr.Write(out)
		os.Exit(1)
	}
	// Run the new binary once before the parallel tests start. On macOS the
	// first run of a new executable waits for the system to check it; in one
	// run on 28 Nov 2026 a plain `fhirctl version` took 9.5 s inside the
	// parallel tests. The other test binaries are built in the background
	// meanwhile.
	_ = exec.Command(bin, "version").Run()
	go ldOnce.Do(buildLdBin)
	if prebuild != nil {
		prebuild()
	}
	code := m.Run()
	if postrun != nil {
		postrun()
	}
	ldOnce.Do(buildLdBin) // waits for a build still running
	if ldBin != "" {
		os.RemoveAll(filepath.Dir(ldBin))
	}
	os.RemoveAll(dir)
	os.Exit(code)
}

func TestBinaryVersion(t *testing.T) {
	t.Parallel()
	out, err := exec.Command(bin, "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != "fhirctl 0.0.0-dev (commit none, built unknown)" {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

// The release build sets these with -ldflags -X; check that the injected values reach the output.
// ldBin is one binary built with every -X value the tests check: the
// version stamps and the gateway socket path the bridge test listens on. It
// is shared, so the suite links one extra binary instead of two.
var (
	ldOnce        sync.Once
	ldBin, ldSock string
	ldErr         error
)

func buildLdBin() {
	base := "/tmp" // Unix socket paths must stay short
	if runtime.GOOS == "windows" {
		base = ""
	}
	d, err := os.MkdirTemp(base, "fld")
	if err != nil {
		ldErr = err
		return
	}
	ldSock, ldBin = filepath.Join(d, "g.sock"), filepath.Join(d, "fhirctl-ld")
	if runtime.GOOS == "windows" {
		ldBin += ".exe"
	}
	ld := "-X main.version=1.2.3 -X main.commit=abc1234 -X main.date=2026-11-28T00:00:00Z -X github.com/Nirmitee-tech/fhirctl/internal/launch.SocketPath=" + ldSock
	if out, err := exec.Command("go", "build", "-ldflags", ld, "-o", ldBin, ".").CombinedOutput(); err != nil {
		ldErr = fmt.Errorf("build: %v %s", err, out)
		return
	}
	_ = exec.Command(ldBin, "version").Run()
}

// ldflagsBin returns the shared binary and its socket path.
func ldflagsBin(t *testing.T) (string, string) {
	t.Helper()
	ldOnce.Do(buildLdBin)
	if ldErr != nil {
		t.Fatal(ldErr)
	}
	return ldBin, ldSock
}

func TestBinaryVersionLdflags(t *testing.T) {
	t.Parallel()
	b, _ := ldflagsBin(t)
	out, err := exec.Command(b, "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != "fhirctl 1.2.3 (commit abc1234, built 2026-11-28T00:00:00Z)" {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

func TestBinaryAuditRoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	base := filepath.Join(dir, "k")
	if out, err := exec.Command(bin, "audit", "keygen", base).CombinedOutput(); err != nil {
		t.Fatalf("%s %v", out, err)
	}
	keyHex, _ := os.ReadFile(base + ".key")
	key, _ := hex.DecodeString(string(keyHex))
	var log bytes.Buffer
	w := audit.NewWriter(&log, ed25519.PrivateKey(key))
	for i := 0; i < 3; i++ {
		_, _ = w.Append("user:test", "copy", nil)
	}
	logPath := filepath.Join(dir, "run.log")
	_ = os.WriteFile(logPath, log.Bytes(), 0o600)

	out, err := exec.Command(bin, "audit", "verify", logPath, base+".pub").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "OK: 3 records verified") {
		t.Fatalf("good log: %s %v", out, err)
	}
	_ = os.WriteFile(logPath, bytes.Replace(log.Bytes(), []byte("copy"), []byte("cop2"), 1), 0o600)
	out, err = exec.Command(bin, "audit", "verify", logPath, base+".pub").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "failed verification") {
		t.Fatalf("tampered log passed: %s", out)
	}
}

func TestBinaryMaskFile(t *testing.T) {
	t.Parallel()
	cmd := exec.Command(bin, "mask")
	cmd.Stdin = strings.NewReader(`{"resourceType":"Patient","birthDate":"1980-02-03","gender":"male"}` + "\n")
	out, err := cmd.Output()
	if err != nil || strings.Contains(string(out), "1980") || !strings.Contains(string(out), "male") {
		t.Fatalf("out=%s err=%v", out, err)
	}
}
