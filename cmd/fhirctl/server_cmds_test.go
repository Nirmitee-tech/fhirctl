package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/fhirtest"
)

func runBin(t *testing.T, env []string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), env...)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return buf.String(), code
}

func seeded() *fhirtest.Server {
	s := fhirtest.New()
	for i := 0; i < 9; i++ {
		s.Seed(fmt.Sprintf(`{"resourceType":"Patient","id":"p%d","gender":"female"}`, i))
		s.Seed(fmt.Sprintf(`{"resourceType":"Observation","id":"o%d","status":"final","code":{"text":"HR"},"subject":{"reference":"Patient/p%d"}}`, i, i))
	}
	return s
}

// The full user journey: export, check, import elsewhere, export again, diff.
func TestBinaryJourney(t *testing.T) {
	t.Parallel()
	a, b := seeded(), fhirtest.New()
	defer a.Close()
	defer b.Close()
	dir := t.TempDir()
	out1, out2 := filepath.Join(dir, "a"), filepath.Join(dir, "b")

	if out, code := runBin(t, nil, "export", "--from", a.URL, "--types", "Patient,Observation", "--out", out1); code != 0 || !strings.Contains(out, "Exported") {
		t.Fatalf("export %d: %s", code, out)
	}
	if out, code := runBin(t, nil, "validate", out1); code != 0 || !strings.Contains(out, "Checked 18 resources, 0 with problems") {
		t.Fatalf("validate %d: %s", code, out)
	}
	if out, code := runBin(t, nil, "import", "--to", b.URL, "--workers", "4", out1); code != 0 || !strings.Contains(out, "Written 18") {
		t.Fatalf("import %d: %s", code, out)
	}
	if out, code := runBin(t, nil, "import", "--to", b.URL, out1); code != 0 || !strings.Contains(out, "Written 0, skipped 18") {
		t.Fatalf("re-import %d: %s", code, out)
	}
	if _, code := runBin(t, nil, "export", "--from", b.URL, "--types", "Patient,Observation", "--out", out2); code != 0 {
		t.Fatal("export b")
	}
	if out, code := runBin(t, nil, "diff", out1, out2); code != 0 || !strings.Contains(out, "Same: 18") {
		t.Fatalf("diff %d: %s", code, out)
	}
}

func TestBinaryCopyWithAuditAndToken(t *testing.T) {
	t.Parallel()
	a, b := seeded(), fhirtest.New()
	defer a.Close()
	defer b.Close()
	a.Token.Store("src-secret")
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	runBin(t, nil, "audit", "keygen", key)
	log := filepath.Join(dir, "run.log")
	out, code := runBin(t, []string{"FHIRCTL_FROM_TOKEN=src-secret"},
		"copy", "--from", a.URL, "--to", b.URL, "--types", "Patient", "--audit-log", log, "--audit-key", key+".key")
	if code != 0 || b.Count("Patient") != 9 {
		t.Fatalf("copy %d: %s", code, out)
	}
	if out, code := runBin(t, nil, "audit", "verify", log, key+".pub"); code != 0 || !strings.Contains(out, "OK: 1 records") {
		t.Fatalf("verify %d: %s", code, out)
	}
	if strings.Contains(out, "src-secret") {
		t.Fatal("token printed")
	}
	// The same log file cannot be reused, so one run keeps one chain.
	if out, code := runBin(t, nil, "export", "--from", b.URL, "--types", "Patient", "--out", filepath.Join(dir, "x"), "--audit-log", log, "--audit-key", key+".key"); code != 1 || !strings.Contains(out, "Use a new file") {
		t.Fatalf("reuse %d: %s", code, out)
	}
}

func TestBinaryWrongTokenFailsClearly(t *testing.T) {
	t.Parallel()
	a := seeded()
	defer a.Close()
	a.Token.Store("right")
	out, code := runBin(t, []string{"FHIRCTL_FROM_TOKEN=wrong"}, "export", "--from", a.URL, "--types", "Patient", "--out", t.TempDir())
	if code != 1 || !strings.Contains(out, "status 401") {
		t.Fatalf("%d: %s", code, out)
	}
}

func TestBinaryDiffAndValidateFindProblems(t *testing.T) {
	t.Parallel()
	a, b := t.TempDir(), t.TempDir()
	_ = os.WriteFile(filepath.Join(a, "P.ndjson"), []byte(`{"resourceType":"Patient","id":"1"}`+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(b, "P.ndjson"), []byte(`{"resourceType":"Observation","id":"x","code":{}}`+"\n"), 0o600)
	if out, code := runBin(t, nil, "diff", a, b); code != 1 || !strings.Contains(out, "Missing from B: 1") {
		t.Fatalf("diff %d: %s", code, out)
	}
	if out, code := runBin(t, nil, "validate", b); code != 1 || !strings.Contains(out, "Observation.status") || !strings.Contains(out, "does not apply US Core") {
		t.Fatalf("validate %d: %s", code, out)
	}
}

func TestBinaryUsageErrors(t *testing.T) {
	t.Parallel()
	cases := [][]string{
		{"export", "--types", "Patient", "--out", "x"},
		{"export", "--from", "http://x"},
		{"import", "--to", "http://x"},
		{"copy", "--from", "http://x", "--to", "http://y"},
		{"diff", "onlyone"},
		{"validate"},
		{"export", "--from", "http://x", "--types", "P", "--out", "x", "--audit-log", "l"},
	}
	for _, c := range cases {
		if out, code := runBin(t, nil, c...); code == 0 || !strings.Contains(out, "Error:") {
			t.Errorf("%v: code %d out %s", c, code, out)
		}
	}
}

func TestBinaryOAuthEnvNeedsAllParts(t *testing.T) {
	t.Parallel()
	out, code := runBin(t, []string{"FHIRCTL_TO_CLIENT_ID=abc"}, "import", "--to", "http://x", t.TempDir())
	if code != 1 || !strings.Contains(out, "FHIRCTL_TO_TOKEN_URL") {
		t.Fatalf("%d: %s", code, out)
	}
}
