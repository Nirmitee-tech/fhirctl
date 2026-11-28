package runsummary

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// folder makes a folder with two data files plus files the summary must skip.
func folder(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	for name, body := range map[string]string{
		"Patient.ndjson":        "{\"resourceType\":\"Patient\",\"id\":\"a\"}\n",
		"Observation.ndjson":    "{\"resourceType\":\"Observation\",\"id\":\"o\"}\n",
		"Patient.errors.ndjson": "x\n",
		CheckpointName:          "{}",
		ImportFileName:          "{}",
	} {
		if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(d, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func signed(t *testing.T, dir string, priv ed25519.PrivateKey) string {
	t.Helper()
	files, err := HashDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := &Summary{SchemaVersion: SchemaVersion, ToolVersion: "1.2.3", Command: "export",
		Started: time.Date(2026, 11, 28, 1, 2, 3, 4, time.UTC), Ended: time.Date(2026, 11, 28, 1, 3, 0, 0, time.UTC),
		Source: CleanURL("https://u:p@src/fhir?k=1"), Counts: map[string]int64{"Patient": 1, "Observation": 1}, Files: files}
	if priv != nil {
		if err := s.Sign(priv); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join(dir, FileName)
	if err := Write(p, s); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCleanURL(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"https://user:pass@host/fhir?x=1":    "https://host/fhir",
		"https://host:8443/fhir/r4#frag":     "https://host:8443/fhir/r4",
		"http://token@h/?_secret=s&code=abc": "http://h/",
		"":                                   "",
		"not a url":                          "",
		"://bad":                             "",
	} {
		if got := CleanURL(in); got != want {
			t.Errorf("CleanURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHashDirSkipsSummaryCheckpointAndErrors(t *testing.T) {
	t.Parallel()
	d := folder(t)
	_ = os.WriteFile(filepath.Join(d, FileName), []byte("{}"), 0o600)
	files, err := HashDir(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0].Name != "Observation.ndjson" || files[1].Name != "Patient.ndjson" {
		t.Fatalf("%+v", files)
	}
	// Expected hash taken from `shasum -a 256` on the same line.
	if files[1].Size != 36 || files[1].SHA256 != "c2975c7b4a58bd1eedafeb6db83f5addaf200912f53551697a953c9c89131622" {
		t.Fatalf("%+v", files[1])
	}
	if _, err := HashDir(filepath.Join(d, "nope")); err == nil {
		t.Fatal("missing folder accepted")
	}
}

func TestSignAndVerifyPass(t *testing.T) {
	t.Parallel()
	pub, priv := newKey(t)
	d := folder(t)
	p := signed(t, d, priv)
	r, err := Verify(p, pub)
	if err != nil || !r.OK() {
		t.Fatalf("%v %+v", err, r)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode().Perm())
		}
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), "pass") || strings.Contains(string(raw), "k=1") || !strings.Contains(string(raw), `"https://src/fhir"`) {
		t.Fatalf("credentials kept: %s", raw)
	}
}

func TestCanonicalIsStableAndExcludesSignature(t *testing.T) {
	t.Parallel()
	_, priv := newKey(t)
	d := folder(t)
	p := signed(t, d, priv)
	s, err := Read(p)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Canonical()
	s.Signature = "different"
	b, _ := s.Canonical()
	if string(a) != string(b) || strings.Contains(string(a), "signature") {
		t.Fatalf("canonical bytes depend on the signature: %s", a)
	}
	// Map keys come out sorted, so insertion order does not matter.
	x := &Summary{Counts: map[string]int64{"Z": 1, "A": 2}}
	y := &Summary{Counts: map[string]int64{"A": 2, "Z": 1}}
	cx, _ := x.Canonical()
	cy, _ := y.Canonical()
	if string(cx) != string(cy) || !strings.Contains(string(cx), `{"A":2,"Z":1}`) {
		t.Fatalf("%s vs %s", cx, cy)
	}
	// The round trip through the file keeps the signed bytes.
	var back Summary
	_ = json.Unmarshal(raw(t, p), &back)
	c2, _ := back.Canonical()
	if string(c2) != string(a) {
		t.Fatal("round trip changed canonical bytes")
	}
}

func raw(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTamperedFieldFails(t *testing.T) {
	t.Parallel()
	pub, priv := newKey(t)
	d := folder(t)
	p := signed(t, d, priv)
	b := strings.Replace(string(raw(t, p)), `"Patient": 1`, `"Patient": 9`, 1)
	if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(p, pub); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("tampered count accepted: %v", err)
	}
}

func TestAddedUnknownFieldFails(t *testing.T) {
	t.Parallel()
	pub, priv := newKey(t)
	p := signed(t, folder(t), priv)
	b := strings.Replace(string(raw(t, p)), "{", `{"note":"added",`, 1)
	_ = os.WriteFile(p, []byte(b), 0o600)
	if _, err := Verify(p, pub); err == nil || !strings.Contains(err.Error(), "not a fhirctl run summary") {
		t.Fatalf("unknown field accepted: %v", err)
	}
}

func TestSignatureProblems(t *testing.T) {
	t.Parallel()
	pub, priv := newKey(t)
	other, _ := newKey(t)
	d := folder(t)
	p := signed(t, d, priv)
	if _, err := Verify(p, other); err == nil || !strings.Contains(err.Error(), "different key") {
		t.Fatalf("other key: %v", err)
	}
	s, _ := Read(p)
	s.Signature = "zz"
	if err := s.CheckSignature(pub); err == nil || !strings.Contains(err.Error(), "not hex") {
		t.Fatalf("bad hex: %v", err)
	}
	s.Signature = ""
	if err := s.CheckSignature(pub); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("unsigned: %v", err)
	}
	// A fingerprint swapped to match another key still fails on the signature.
	s2, _ := Read(p)
	s2.KeyFingerprint = Fingerprint(other)
	if err := s2.CheckSignature(other); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("swapped fingerprint: %v", err)
	}
	if _, err := Verify(filepath.Join(d, "none.json"), pub); err == nil {
		t.Fatal("missing summary accepted")
	}
}

func TestTamperedMissingAndExtraFiles(t *testing.T) {
	t.Parallel()
	pub, priv := newKey(t)
	d := folder(t)
	p := signed(t, d, priv)
	b := raw(t, filepath.Join(d, "Patient.ndjson"))
	b[5] ^= 1
	_ = os.WriteFile(filepath.Join(d, "Patient.ndjson"), b, 0o600)
	_ = os.Remove(filepath.Join(d, "Observation.ndjson"))
	_ = os.WriteFile(filepath.Join(d, "Encounter.ndjson"), []byte("{}\n"), 0o600)
	// These never count as extra.
	_ = os.WriteFile(filepath.Join(d, "Encounter.errors.ndjson"), []byte("{}\n"), 0o600)
	r, err := Verify(p, pub)
	if err != nil {
		t.Fatal(err)
	}
	want := Report{Changed: []string{"Patient.ndjson"}, Missing: []string{"Observation.ndjson"}, Extra: []string{"Encounter.ndjson"}}
	if !reflect.DeepEqual(r, want) || r.OK() {
		t.Fatalf("got %+v", r)
	}
}

func TestSameSizeEditIsCaught(t *testing.T) {
	t.Parallel()
	_, priv := newKey(t)
	d := folder(t)
	p := signed(t, d, priv)
	s, _ := Read(p)
	s.Files[0].SHA256 = strings.Repeat("0", 64)
	r, err := s.CheckFiles(d)
	if err != nil || len(r.Changed) != 1 {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestPathInFileNameIsRefused(t *testing.T) {
	t.Parallel()
	d := folder(t)
	s := &Summary{Files: []File{{Name: "../Patient.ndjson"}, {Name: ".."}}}
	r, err := s.CheckFiles(d)
	if err != nil || len(r.Changed) != 2 {
		t.Fatalf("%v %+v", err, r)
	}
	if _, err := s.CheckFiles(filepath.Join(d, "nope")); err == nil {
		t.Fatal("missing folder accepted")
	}
}

func TestUnsignedSummaryRoundTrip(t *testing.T) {
	t.Parallel()
	d := folder(t)
	p := signed(t, d, nil)
	s, err := Read(p)
	if err != nil || s.Signature != "" || s.KeyFingerprint != "" || !s.Started.Equal(time.Date(2026, 11, 28, 1, 2, 3, 4, time.UTC)) {
		t.Fatalf("%v %+v", err, s)
	}
	r, err := s.CheckFiles(d)
	if err != nil || !r.OK() {
		t.Fatalf("%v %+v", err, r)
	}
	if err := Write(filepath.Join(d, "nope", "x.json"), s); err == nil {
		t.Fatal("write into a missing folder succeeded")
	}
}

func TestLoadKeys(t *testing.T) {
	t.Parallel()
	pub, priv := newKey(t)
	d := t.TempDir()
	write := func(n, s string) string {
		p := filepath.Join(d, n)
		_ = os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	if k, err := LoadPrivateKey(write("a.key", hex.EncodeToString(priv)+"\n")); err != nil || !k.Equal(priv) {
		t.Fatal(err)
	}
	if k, err := LoadPublicKey(write("a.pub", hex.EncodeToString(pub))); err != nil || !k.Equal(pub) {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(write("b.key", hex.EncodeToString(pub))); err == nil {
		t.Fatal("public key accepted as private")
	}
	if _, err := LoadPublicKey(write("b.pub", "nothex")); err == nil {
		t.Fatal("bad pub accepted")
	}
	if _, err := LoadPublicKey(filepath.Join(d, "none")); err == nil {
		t.Fatal("missing pub accepted")
	}
}
