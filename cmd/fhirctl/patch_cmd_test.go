package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const pcPatient = `{"resourceType":"Patient","id":"p1","gender":"female","telecom":[{"system":"phone","value":"555-0100"}]}`

func pcPatch(path, value string) string {
	return `{"resourceType":"Parameters","parameter":[{"name":"operation","part":[` +
		`{"name":"type","valueCode":"replace"},{"name":"path","valueString":"` + path + `"},` +
		`{"name":"value","valueString":"` + value + `"}]}]}`
}

func pcFiles(t *testing.T, patchJSON string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	r, p := filepath.Join(dir, "r.json"), filepath.Join(dir, "p.json")
	if err := os.WriteFile(r, []byte(pcPatient), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(patchJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	return r, p
}

// T51 through the real binary: a listed path passes, an unlisted path and a
// where() path are refused with exit code 1.
func TestBinaryPatchCheck(t *testing.T) {
	t.Parallel()
	r, ok := pcFiles(t, pcPatch("Patient.telecom[0].value", "555-0199"))
	out, code := runBin(t, nil, "patch-check", "--resource", r, "--patch", ok, "--allow", "Patient.telecom")
	if code != 0 || !strings.Contains(out, "Patient.telecom.value") || !strings.Contains(out, "Allowed") {
		t.Fatalf("listed path: %d %s", code, out)
	}
	_, bad := pcFiles(t, pcPatch("Patient.gender", "male"))
	out, code = runBin(t, nil, "patch-check", "--resource", r, "--patch", bad, "--allow", "Patient.telecom")
	if code != 1 || !strings.Contains(out, "not allowed: Patient.gender") {
		t.Fatalf("unlisted path: %d %s", code, out)
	}
	_, where := pcFiles(t, pcPatch("Patient.telecom.where(system='phone').value", "1"))
	out, code = runBin(t, nil, "patch-check", "--resource", r, "--patch", where, "--allow", "Patient.telecom")
	if code != 1 || !strings.Contains(out, "where()") {
		t.Fatalf("where path: %d %s", code, out)
	}
	out, code = runBin(t, nil, "patch-check")
	if code != 1 || !strings.Contains(out, "needs --resource") {
		t.Fatalf("no args: %d %s", code, out)
	}
}

func TestPatchCheckCmd(t *testing.T) {
	t.Parallel()
	r, p := pcFiles(t, pcPatch("Patient.gender", "male"))
	var out bytes.Buffer
	if err := cmdPatchCheck([]string{"--resource", r, "--patch", p}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Changes 1 element path(s):\n  Patient.gender\n") || strings.Contains(out.String(), "Allowed") {
		t.Fatalf("got %q", out.String())
	}
	out.Reset()
	if err := cmdPatchCheck([]string{"--resource", r, "--patch", p, "--allow", " Patient.gender , "}, &out); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	missing := filepath.Join(dir, "none.json")
	_, badPatch := pcFiles(t, `{"resourceType":"Bundle"}`)
	_, notApply := pcFiles(t, pcPatch("Observation.status", "final"))
	for name, args := range map[string][]string{
		"bad flag":         {"--nope"},
		"extra arg":        {"--resource", r, "--patch", p, "x"},
		"missing resource": {"--resource", missing, "--patch", p},
		"missing patch":    {"--resource", r, "--patch", missing},
		"bad patch":        {"--resource", r, "--patch", badPatch},
		"does not apply":   {"--resource", r, "--patch", notApply},
	} {
		if err := cmdPatchCheck(args, &bytes.Buffer{}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	var o, e bytes.Buffer
	if code := run([]string{"patch-check", "--resource", r, "--patch", p}, nil, &o, &e); code != 0 {
		t.Fatalf("run: %d %s", code, e.String())
	}
}
