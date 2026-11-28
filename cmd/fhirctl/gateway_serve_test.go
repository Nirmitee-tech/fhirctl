package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/fhirtest"
	"github.com/Nirmitee-tech/fhirctl/internal/gwserve"
)

const servePolicy = `{
  "format": "fhirctl.policy.v1", "serial": 1, "not_after": "2099-01-01T00:00:00Z",
  "dev_marker": {"system": "urn:test", "code": "synthetic"},
  "dev_servers": ["URL"],
  "persons": {"clin": {}, "other": {}},
  "agents": {"agent-1": {
    "transport": "stdio", "persons": ["clin", "other"], "bindable_patients": ["A"],
    "read": {"Observation": {"fields": ["status", "subject"], "search": ["patient"], "patient_params": ["patient"]}},
    "limits": {"max_per_call": 5}
  }}
}`

func serveFixture(t *testing.T) (dir, url string) {
	t.Helper()
	s := fhirtest.New()
	t.Cleanup(s.Close)
	mk := `"meta":{"tag":[{"system":"urn:test","code":"synthetic"}]}`
	s.Seed(
		`{"resourceType":"Observation","id":"o1",`+mk+`,"status":"final","note":[{"text":"x"}],"subject":{"reference":"Patient/A"}}`,
		`{"resourceType":"Observation","id":"o2",`+mk+`,"status":"final","subject":{"reference":"Patient/B"}}`,
		`{"resourceType":"Observation","id":"o3","status":"final","subject":{"reference":"Patient/A"}}`,
	)
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "policy.json"), []byte(strings.Replace(servePolicy, "URL", s.URL, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, s.URL
}

func serveArgs(dir, url string) []string {
	return []string{"gateway", "serve", "--stdio", "--dev", "--policy", filepath.Join(dir, "policy.json"),
		"--agent", "agent-1", "--upstream", url, "--patient", "A", "--log", filepath.Join(dir, "gw.log")}
}

// Binary test: the real fhirctl serves a legacy and a modern client.
func TestBinaryGatewayServe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	dir, url := serveFixture(t)
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fhir_search","arguments":{"resourceType":"Observation","query":"patient=A"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fhir_search","arguments":{"resourceType":"Observation","query":""}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"nope"}}`,
		`{"jsonrpc":"2.0","id":6,"method":"subscriptions/listen"}`,
	}, "\n") + "\n"
	cmd := exec.Command(bin, serveArgs(dir, url)...)
	cmd.Stdin = strings.NewReader(in)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v: %s", err, errb.String())
	}
	if !strings.HasPrefix(noCoverNoise(errb.String()), "fhirctl gateway: --dev mode. Signatures prove nothing") {
		t.Fatalf("stderr %q", errb.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("%d lines: %s", len(lines), out.String())
	}
	var search struct {
		Result struct {
			IsError           bool `json:"isError"`
			StructuredContent struct {
				Resources []map[string]any `json:"resources"`
				Total     int              `json:"total"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &search); err != nil {
		t.Fatal(err)
	}
	sc := search.Result.StructuredContent
	// o2 is another patient's, o3 lacks the dev marker: only o1 comes back.
	if search.Result.IsError || sc.Total != 1 || sc.Resources[0]["id"] != "o1" || sc.Resources[0]["note"] != nil {
		t.Fatalf("%s", lines[2])
	}
	if !strings.Contains(lines[3], `"isError":true`) || !strings.Contains(lines[3], "bound patient") {
		t.Fatalf("%s", lines[3])
	}
	if !strings.Contains(lines[4], "-32602") || !strings.Contains(lines[5], "-32601") {
		t.Fatalf("%s\n%s", lines[4], lines[5])
	}
	logb, _ := os.ReadFile(filepath.Join(dir, "gw.log"))
	if n := strings.Count(string(logb), "\n"); n != 2 || strings.Contains(string(logb), "Patient/A") {
		t.Fatalf("log %s", logb)
	}
	if strings.Contains(errb.String(), "Patient") {
		t.Fatal("stderr carries data")
	}

	// A modern client.
	cmd = exec.Command(bin, serveArgs(dir, url)...)
	cmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2024-11-05"}}}` + "\n")
	b, err := cmd.Output()
	if err != nil || !strings.Contains(string(b), `"resultType":"complete"`) || !strings.Contains(string(b), `"requested":"2024-11-05"`) {
		t.Fatalf("%v %s", err, b)
	}
}

func TestGatewayServeRefusals(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	dir, url := serveFixture(t)
	base := serveArgs(dir, url)[2:]
	with := func(flagName, val string) []string {
		out := append([]string(nil), base...)
		for i := range out {
			if out[i] == flagName {
				out[i+1] = val
			}
		}
		return out
	}
	cases := map[string]struct {
		args []string
		want string
	}{
		"no stdio":      {[]string{"--dev"}, "exactly one of --stdio and --socket"},
		"both":          {[]string{"--stdio", "--socket"}, "exactly one of --stdio and --socket"},
		"socket dev":    {[]string{"--socket", "--dev"}, "no --dev form"},
		"dev flags":     {[]string{"--socket", "--policy", "p.json"}, "are --dev flags"},
		"stdio config":  {[]string{"--stdio", "--config", "x"}, "never accepted with --stdio"},
		"socket files":  {[]string{"--socket", "--config", filepath.Join(dir, "none.json"), "--host", filepath.Join(dir, "none.json")}, "could not be read"},
		"bad flag":      {[]string{"--nope"}, ""},
		"extra arg":     {append(append([]string(nil), base...), "x"), "unexpected argument"},
		"missing flags": {[]string{"--stdio", "--dev"}, ""},
		"no policy":     {with("--policy", filepath.Join(dir, "none.json")), "could not be read"},
		"bad agent":     {with("--agent", "zz"), "not named"},
		"unbindable":    {with("--patient", "B"), "bindable_patients"},
		"empty patient": {with("--patient", ","), "names no patient"},
		"bad log":       {with("--log", filepath.Join(dir, "no", "x.log")), "could not be opened"},
		"off list":      {with("--upstream", "http://elsewhere.example"), "dev_servers"},
	}
	for name, tc := range cases {
		var out, errw bytes.Buffer
		err := gatewayServe(tc.args, strings.NewReader(""), &out, &errw)
		if err == nil || (tc.want != "" && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v", name, err)
		}
		if out.Len() != 0 {
			t.Errorf("%s: stdout %q", name, out.String())
		}
	}
	// A service that fails a start check exits so its unit does not restart
	// it in a loop: 78 on Linux, 0 on macOS.
	var ee *exitError
	if err := gatewayServe([]string{"--socket", "--config", filepath.Join(dir, "none.json")}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); !errors.As(err, &ee) || ee.ExitCode() != refusedCode() {
		t.Errorf("socket start refusal: %v", err)
	}
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"format":"x"}`), 0o600)
	if err := gatewayServe(with("--policy", bad), strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Error("bad policy accepted")
	}
	args := append(append([]string(nil), base...), "--person", "nobody")
	if err := gatewayServe(args, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("person: %v", err)
	}
	args = append(append([]string(nil), base...), "--person", "other")
	if err := gatewayServe(args, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Errorf("other person: %v", err)
	}
}

// refusedCode is the exit code of a service whose start check failed.
func refusedCode() int {
	switch runtime.GOOS {
	case "linux":
		return 78
	case "darwin":
		return 0
	}
	return 1
}

type winOS struct{ gwserve.RealOS }

func (winOS) GOOS() string { return "windows" }

// T60 with a fake OS: not parallel, since it swaps the package OS.
func TestGatewayServeWindows(t *testing.T) {
	old := gatewayOS
	gatewayOS = winOS{}
	defer func() { gatewayOS = old }()
	var errw bytes.Buffer
	err := gatewayServe([]string{"--stdio", "--dev"}, strings.NewReader(""), &bytes.Buffer{}, &errw)
	if !errors.Is(err, flag.ErrHelp) || !strings.Contains(errw.String(), "not supported on Windows") {
		t.Fatalf("%v %q", err, errw.String())
	}
	if code := run([]string{"gateway", "serve", "--stdio", "--dev"}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); code != 2 {
		t.Fatalf("exit %d", code)
	}
}
