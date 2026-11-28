package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/fhirtest"
	"github.com/Nirmitee-tech/fhirctl/internal/runsummary"
	"github.com/Nirmitee-tech/fhirctl/internal/transfer"
)

// keyPair writes name.key and name.pub in a new folder and returns their paths.
func keyPair(t *testing.T) (string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	k, p := filepath.Join(d, "team.key"), filepath.Join(d, "team.pub")
	_ = os.WriteFile(k, []byte(hex.EncodeToString(priv)), 0o600)
	_ = os.WriteFile(p, []byte(hex.EncodeToString(pub)), 0o600)
	return k, p
}

// Unit level: write and verify through run(), no server.
func TestRunVerifySummaryDirect(t *testing.T) {
	t.Parallel()
	key, pub := keyPair(t)
	d := t.TempDir()
	_ = os.WriteFile(filepath.Join(d, "Patient.ndjson"), []byte("{}\n"), 0o600)
	var out bytes.Buffer
	ri := runInfo{command: "export", dir: d, file: runsummaryFile, from: "https://u:p@h/fhir?q=1", keyPath: key,
		start: time.Now(), counts: map[string]int{"Patient": 1}, result: transfer.ImportResult{Failed: 2}}
	if err := writeRunSummary(&out, ri); err != nil || !strings.Contains(out.String(), "Run summary (signed)") {
		t.Fatalf("%v %s", err, out.String())
	}
	s, err := runsummary.Read(filepath.Join(d, runsummaryFile))
	if err != nil || s.Source != "https://h/fhir" || s.Counts["Patient"] != 1 || s.Rejected != 2 || s.ToolVersion != version {
		t.Fatalf("%v %+v", err, s)
	}
	var o, e bytes.Buffer
	// DIR may also be the summary file itself.
	if code := run([]string{"verify-summary", filepath.Join(d, runsummaryFile), pub}, nil, &o, &e); code != 0 {
		t.Fatalf("%d %s %s", code, o.String(), e.String())
	}
	for _, args := range [][]string{
		{"verify-summary", d},
		{"verify-summary", d, filepath.Join(d, "none.pub")},
		{"verify-summary", t.TempDir(), pub},
	} {
		if code := run(args, nil, &o, &e); code == 0 {
			t.Errorf("%v passed", args)
		}
	}
	if err := writeRunSummary(&out, runInfo{dir: filepath.Join(d, "none"), file: runsummaryFile}); err == nil {
		t.Fatal("missing folder accepted")
	}
	if err := writeRunSummary(&out, runInfo{dir: d, file: runsummaryFile, keyPath: pub}); err == nil {
		t.Fatal("public key accepted as signing key")
	}
	if err := writeRunSummary(&out, runInfo{dir: d, file: filepath.Join("none", "x.json")}); err == nil {
		t.Fatal("write into missing folder succeeded")
	}
	if checkSummaryKey("") != nil || checkSummaryKey(pub) == nil {
		t.Fatal("checkSummaryKey")
	}
}

// Binary: export with a key, verify passes; change one byte, verify fails and names the file.
func TestBinaryExportSummaryVerifyAndTamper(t *testing.T) {
	t.Parallel()
	s := seeded()
	defer s.Close()
	key, pub := keyPair(t)
	out := filepath.Join(t.TempDir(), "export")
	msg, code := runBin(t, nil, "export", "--from", s.URL, "--types", "Patient,Observation", "--out", out,
		"--audit-log", filepath.Join(t.TempDir(), "run.log"), "--audit-key", key)
	if code != 0 || !strings.Contains(msg, "Run summary (signed)") {
		t.Fatalf("export %d: %s", code, msg)
	}
	raw, _ := os.ReadFile(filepath.Join(out, "run-summary.json"))
	var sum map[string]any
	if err := json.Unmarshal(raw, &sum); err != nil || sum["command"] != "export" || sum["signature"] == "" {
		t.Fatalf("%v %s", err, raw)
	}
	if msg, code := runBin(t, nil, "verify-summary", out, pub); code != 0 || !strings.Contains(msg, "OK") {
		t.Fatalf("verify %d: %s", code, msg)
	}
	p := filepath.Join(out, "Observation.ndjson")
	b, _ := os.ReadFile(p)
	b[10] ^= 1
	_ = os.WriteFile(p, b, 0o600)
	msg, code = runBin(t, nil, "verify-summary", out, pub)
	if code != 1 || !strings.Contains(msg, "changed  Observation.ndjson") || strings.Contains(msg, "Patient.ndjson") {
		t.Fatalf("tamper %d: %s", code, msg)
	}
	// A changed count in the summary breaks the signature.
	_ = os.WriteFile(filepath.Join(out, "run-summary.json"), bytes.Replace(raw, []byte(`"Patient": 9`), []byte(`"Patient": 8`), 1), 0o600)
	if msg, code := runBin(t, nil, "verify-summary", out, pub); code != 1 || !strings.Contains(msg, "signature does not match") {
		t.Fatalf("field tamper %d: %s", code, msg)
	}
}

func TestBinaryImportAndProtectSummaries(t *testing.T) {
	t.Parallel()
	a, b := seeded(), fhirtest.New()
	defer a.Close()
	defer b.Close()
	key, pub := keyPair(t)
	dir := filepath.Join(t.TempDir(), "x")
	if msg, code := runBin(t, nil, "export", "--from", a.URL, "--types", "Patient,Observation", "--out", dir); code != 0 || !strings.Contains(msg, "Run summary (unsigned)") {
		t.Fatalf("export %d: %s", code, msg)
	}
	// An unsigned summary does not pass verify-summary.
	if msg, code := runBin(t, nil, "verify-summary", dir, pub); code != 1 || !strings.Contains(msg, "not signed") {
		t.Fatalf("unsigned %d: %s", code, msg)
	}
	msg, code := runBin(t, nil, "import", "--to", b.URL, "--audit-log", filepath.Join(t.TempDir(), "i.log"), "--audit-key", key, dir)
	if code != 0 || !strings.Contains(msg, "import-summary.json") {
		t.Fatalf("import %d: %s", code, msg)
	}
	s, err := runsummary.Read(filepath.Join(dir, "import-summary.json"))
	if err != nil || s.Written != 18 || s.Target != runsummary.CleanURL(b.URL) || len(s.Files) != 2 {
		t.Fatalf("%v %+v", err, s)
	}
	// The checkpoint and run-summary.json sit in the folder and are not "extra".
	if msg, code := runBin(t, nil, "verify-summary", filepath.Join(dir, "import-summary.json"), pub); code != 0 {
		t.Fatalf("verify import %d: %s", code, msg)
	}

	pout := filepath.Join(t.TempDir(), "p")
	if msg, code := runBin(t, nil, "protect", "--audit-key", key, dir, pout); code != 0 || !strings.Contains(msg, "Run summary (signed)") {
		t.Fatalf("protect %d: %s", code, msg)
	}
	_ = os.WriteFile(filepath.Join(pout, "Note.ndjson"), []byte("{}\n"), 0o600)
	_ = os.Remove(filepath.Join(pout, "protect-report.json"))
	msg, code = runBin(t, nil, "verify-summary", pout, pub)
	if code != 1 || !strings.Contains(msg, "missing  protect-report.json") || !strings.Contains(msg, "extra    Note.ndjson") {
		t.Fatalf("protect verify %d: %s", code, msg)
	}
	if msg, code := runBin(t, nil, "protect", "--audit-key", pub, dir, filepath.Join(t.TempDir(), "q")); code != 1 || !strings.Contains(msg, "not a fhirctl key") {
		t.Fatalf("bad key %d: %s", code, msg)
	}
}

// Copy writes nothing to disk, so it writes no summary, not even in the current folder.
func TestBinaryCopyWritesNoSummary(t *testing.T) {
	t.Parallel()
	a, b := seeded(), fhirtest.New()
	defer a.Close()
	defer b.Close()
	cwd := t.TempDir()
	cmd := exec.Command(bin, "copy", "--from", a.URL, "--to", b.URL, "--types", "Patient")
	cmd.Dir = cwd
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if ents, _ := os.ReadDir(cwd); len(ents) != 0 {
		t.Fatalf("copy wrote files: %v", ents)
	}
}
