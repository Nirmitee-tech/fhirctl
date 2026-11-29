package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview/osviewfake"
)

func writeHost(t *testing.T, m map[string]any) string {
	t.Helper()
	b, _ := json.Marshal(m)
	p := filepath.Join(t.TempDir(), "host.json")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func hostSettings(agent, gw, admin, record, base string) map[string]any {
	return map[string]any{"format": hostcheck.SettingsFormat, "agent_user": agent, "gateway_user": gw, "admin_user": admin,
		"launcher": "socket", "host_check_file": record,
		"upstream": map[string]any{"reach": "authenticated", "base_url": base,
			"tls": map[string]any{"spki_sha256": []string{strings.Repeat("ab", 32)}}}}
}

// Binary tests: the real fhirctl against this machine's real OS, as the
// user running the tests. They use the existing accounts nobody and daemon
// as the agent and gateway users; no account is created or changed.

func skipNonUnix(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("the gateway runs on Linux and macOS only")
	}
}

func TestBinaryGatewayInstallNeedsRoot(t *testing.T) {
	t.Parallel()
	skipNonUnix(t)
	if os.Getuid() == 0 {
		t.Skip("running as root")
	}
	a, _ := deploymentDirs(t)
	h := writeHost(t, hostSettings("nobody", "daemon", "root", "/nonexistent/host-check.json", "https://fhir.example.org/fhir"))
	out, code := runBin(t, nil, "gateway", "install", "--config", filepath.Join(a, "gateway.json"), "--host", h, "--key", filepath.Join(a, "admin.key"))
	if code != 1 || !strings.Contains(out, "install must run as root") || !strings.Contains(out, "Do not use it with PHI") || !strings.Contains(out, "install refused") {
		t.Fatalf("%d\n%s", code, out)
	}
}

// T95 and T104 with the real OS calls: outside --dev a plain http upstream
// fails before any request, and on macOS an https upstream at localhost
// fails the same-host rule. There is no host-check record, so that fails too.
func TestBinaryGatewayDoctorRealHost(t *testing.T) {
	t.Parallel()
	skipNonUnix(t)
	a, _ := deploymentDirs(t)
	cfg := filepath.Join(a, "gateway.json")
	h := writeHost(t, hostSettings("nobody", "daemon", "root", "/nonexistent/host-check.json", "http://127.0.0.1:1/fhir"))
	out, code := runBin(t, nil, "gateway", "doctor", "--config", cfg, "--host", h)
	if code != 1 || !strings.Contains(out, "FAIL  upstream-url: The upstream http://127.0.0.1:1/fhir uses plain http") || !strings.Contains(out, "FAIL  host-check-record") || !strings.Contains(out, "OK    agent-groups") {
		t.Fatalf("%d\n%s", code, out)
	}
	if runtime.GOOS == "darwin" {
		h = writeHost(t, hostSettings("nobody", "daemon", "root", "/nonexistent/host-check.json", "https://localhost:1/fhir"))
		out, code = runBin(t, nil, "gateway", "doctor", "--config", cfg, "--host", h)
		if code != 1 || !strings.Contains(out, "FAIL  same-host:") || !strings.Contains(out, "name rule") {
			t.Fatalf("%d\n%s", code, out)
		}
	}
	// --dev: the http upstream is allowed with the warnings.
	h = writeHost(t, hostSettings("nobody", "daemon", "root", "/nonexistent/host-check.json", "http://127.0.0.1:1/fhir"))
	out, code = runBin(t, nil, "gateway", "doctor", "--config", cfg, "--host", h, "--dev")
	if code != 0 || !strings.Contains(out, "WARN  dev-mode: In --dev the agent user can drive the container runtime") || !strings.Contains(out, "All host checks passed") {
		t.Fatalf("%d\n%s", code, out)
	}
}

func TestBinaryGatewayHostUsage(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	a, _ := deploymentDirs(t)
	cfg := filepath.Join(a, "gateway.json")
	if out, code := runBin(t, nil, "gateway", "install", "--config", cfg); code != 2 || !strings.Contains(out, "gateway install") {
		t.Fatalf("%d %s", code, out)
	}
	if out, code := runBin(t, nil, "gateway", "doctor", "extra"); code != 2 || !strings.Contains(out, "gateway doctor") {
		t.Fatalf("%d %s", code, out)
	}
	if out, code := runBin(t, nil, "gateway", "doctor", "--config", filepath.Join(a, "none.json")); code != 1 {
		t.Fatalf("%d %s", code, out)
	}
	bad := writeHost(t, map[string]any{"format": "x"})
	if out, code := runBin(t, nil, "gateway", "doctor", "--config", cfg, "--host", bad); code != 1 || !strings.Contains(out, "host settings") {
		t.Fatalf("%d %s", code, out)
	}
	if out, code := runBin(t, nil, "gateway", "doctor", "--config", cfg, "--host", filepath.Join(a, "none.json")); code != 1 {
		t.Fatalf("%d %s", code, out)
	}
	if out, code := runBin(t, nil, "gateway", "doctor", "--config", bad, "--host", bad); code != 1 || !strings.Contains(out, "gateway config") {
		t.Fatalf("%d %s", code, out)
	}
	if out, code := runBin(t, nil, "gateway", "doctor", "--bogus"); code != 1 {
		t.Fatalf("%d %s", code, out)
	}
	if out, code := runBin(t, nil, "gateway", "install", "--bogus"); code != 1 {
		t.Fatalf("%d %s", code, out)
	}
	if out, code := runBin(t, nil, "gateway", "install", "--config", filepath.Join(a, "none.json"), "--key", "k"); code != 1 {
		t.Fatalf("%d %s", code, out)
	}
}

// In-process: install on a fake Linux host (fake root, fake users), signed
// with the real admin key, then doctor on the same fake host passes. This
// proves the command wiring and the record round trip, not the OS calls.
func fakeLinux(record string) *osviewfake.OS {
	f := osviewfake.New()
	f.Name = "linux"
	f.User("fhgw-agent", 501, 20, "/home/a").User("fhgw-gateway", 502, 502, "/var/empty").User("admin", 503, 20, "/home/admin")
	for _, d := range []string{"/", "/etc", "/usr", "/usr/local", "/usr/local/bin", "/var", "/var/lib", "/proc", "/proc/net"} {
		f.Dir(d, 0o755, 0, 0)
	}
	for _, c := range components(path.Dir(record)) {
		f.Dir(c, 0o755, 0, 0)
	}
	f.File("/usr/local/bin/fhirctl", 0o755, 0, 0, "bin").File("/etc/sudoers", 0o440, 0, 0, "root ALL=(ALL) ALL\n").
		File("/etc/machine-id", 0o444, 0, 0, "mid\n").File("/proc/net/tcp", 0o444, 0, 0, "sl\n").File("/proc/net/tcp6", 0o444, 0, 0, "sl\n").
		Dir("/var/lib/fhirctl", 0o700, 502, 502).Dir("/var/lib/fhirctl/upstream", 0o700, 502, 502)
	f.Files["/var/lib/fhirctl/upstream/fhir.sock"] = osview.FileInfo{Mode: fs.ModeSocket | 0o600, UID: 502, GID: 502, Nlink: 1}
	f.Cmd("1000", 0, "/usr/bin/id", "-G", "fhgw-agent").Cmd("agent", 0, "/usr/bin/id", "-Gn", "fhgw-agent")
	for _, u := range []string{"admin", "fhgw-gateway"} {
		f.Cmd("503 701 702", 0, "/usr/bin/id", "-G", u).Cmd("x fhirctl-binders fhirctl-revokers", 0, "/usr/bin/id", "-Gn", u)
	}
	f.Cmd("User fhgw-agent is not allowed to run sudo on h.\n", 1, "/usr/bin/sudo", "-n", "-l", "-U", "fhgw-agent").
		Cmd("root:x:0:0::/root:/bin/sh\n", 0, "/usr/bin/getent", "passwd").
		Cmd("User root may run the following commands on h:\n    (ALL) ALL\n", 0, "/usr/bin/sudo", "-n", "-l", "-U", "root").
		Cmd("fhgw-gateway:x:502:502::/var/empty:/usr/sbin/nologin", 0, "/usr/bin/getent", "passwd", "fhgw-gateway").
		Cmd("fhgw-gateway L", 0, "/usr/bin/passwd", "-S", "fhgw-gateway")
	return f
}

func components(p string) []string {
	out := []string{"/"}
	cur := ""
	for _, part := range strings.Split(strings.Trim(p, "/"), "/") {
		if part != "" {
			cur += "/" + part
			out = append(out, cur)
		}
	}
	return out
}

func TestGatewayInstallThenDoctorFake(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	a, _ := deploymentDirs(t)
	cfg := filepath.Join(a, "gateway.json")
	record := filepath.Join(t.TempDir(), "host-check.json")
	m := hostSettings("fhgw-agent", "fhgw-gateway", "admin", record, "")
	m["upstream"] = map[string]any{"reach": "socket", "socket": "/var/lib/fhirctl/upstream/fhir.sock", "base_url": "http+unix://upstream/fhir", "tls": map[string]any{}}
	h := writeHost(t, m)
	f := fakeLinux(record)
	var out, errw bytes.Buffer
	err := gatewayInstallWith(f, nil, []string{"--config", cfg, "--host", h, "--key", filepath.Join(a, "admin.key"), "--passphrase-fd", "0"}, strings.NewReader(testPass), &out, &errw)
	if err != nil || !strings.Contains(out.String(), "Wrote the signed host-check record") {
		t.Fatalf("%v\n%s%s", err, out.String(), errw.String())
	}
	fi, err := os.Stat(record)
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatal(fi, err)
	}
	body, _ := os.ReadFile(record)
	f.File(record, 0o644, 0, 0, string(body))
	out.Reset()
	if err := gatewayDoctorWith(f, nil, []string{"--config", cfg, "--host", h}, &out, &errw); err != nil || !strings.Contains(out.String(), "OK    host-check-record") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	// A wrong passphrase and a key that is not the admin key both stop install.
	if err := gatewayInstallWith(f, nil, []string{"--config", cfg, "--host", h, "--key", filepath.Join(a, "admin.key"), "--passphrase-fd", "0"}, strings.NewReader("wrong passphrase here\n"), &out, &errw); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	_, b := deploymentDirs(t)
	if err := gatewayInstallWith(f, nil, []string{"--config", cfg, "--host", h, "--key", filepath.Join(b, "admin.key"), "--passphrase-fd", "0"}, strings.NewReader(testPass), &out, &errw); err == nil || !strings.Contains(err.Error(), "not the admin key") {
		t.Fatal(err)
	}
	if err := gatewayInstallWith(f, nil, []string{"--config", cfg, "--host", h, "--key", filepath.Join(a, "none.key")}, nil, &out, &errw); err == nil {
		t.Fatal("missing key accepted")
	}
	// Writing into a folder that does not exist fails.
	m["host_check_file"] = "/nonexistent-dir/host-check.json"
	f2 := fakeLinux("/nonexistent-dir/host-check.json")
	if err := gatewayInstallWith(f2, nil, []string{"--config", cfg, "--host", writeHost(t, m), "--key", filepath.Join(a, "admin.key"), "--passphrase-fd", "0"}, strings.NewReader(testPass), &out, &errw); err == nil {
		t.Fatal("write into a missing folder succeeded")
	}
}

func TestLogSpaceLine(t *testing.T) {
	t.Parallel()
	s := &hostcheck.Settings{}
	if l := logSpaceLine(s, nil); !strings.Contains(l, "no log file") {
		t.Fatal(l)
	}
	s.Log.File = "/var/lib/fhirctl/log/gateway.log"
	s.Log.FreeFloor = 100 << 20
	if l := logSpaceLine(s, func(string) (uint64, error) { return 50 << 20, nil }); !strings.Contains(l, "50 MiB free, below the floor of 100 MiB") {
		t.Fatal(l)
	}
	if l := logSpaceLine(s, func(string) (uint64, error) { return 200 << 20, nil }); l != "Log space: 200 MiB free (floor 100 MiB)." {
		t.Fatal(l)
	}
	if l := logSpaceLine(s, func(string) (uint64, error) { return 0, errors.New("x") }); !strings.Contains(l, "could not be read") {
		t.Fatal(l)
	}
}
