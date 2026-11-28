package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/fhirtest"
)

func TestRunSeedOutAndErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var out, errw bytes.Buffer
	if code := run([]string{"seed", "--patients", "5", "--seed", "9", "--out", dir}, nil, &out, &errw); code != 0 {
		t.Fatalf("code %d: %s", code, errw.String())
	}
	if !strings.Contains(out.String(), "5 Patient") || !strings.Contains(out.String(), "synthetic and not clinically realistic") {
		t.Fatal(out.String())
	}
	cases := [][]string{
		{"seed"},
		{"seed", "--out", dir, "extra"},
		{"seed", "--out", dir, "--patients", "0"},
		{"seed", "--bogus"},
		{"seed", "--to", "http://127.0.0.1:1", "--patients", "1"},
		{"seed", "--out", filepath.Join(dir, "Patient.ndjson")},
	}
	for _, args := range cases {
		var o, e bytes.Buffer
		if code := run(args, nil, &o, &e); code == 0 {
			t.Errorf("%v: code 0", args)
		}
	}
}

func TestRunSeedTo(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	var out, errw bytes.Buffer
	if code := run([]string{"seed", "--patients", "4", "--to", s.URL}, nil, &out, &errw); code != 0 {
		t.Fatalf("code %d: %s %s", code, out.String(), errw.String())
	}
	if s.Count("Patient") != 4 || s.Count("Encounter") == 0 || s.Count("Observation") == 0 {
		t.Fatalf("server has %d patients: %s", s.Count("Patient"), out.String())
	}
	// A server that refuses every write: the command reports the rejections.
	bad := fhirtest.New()
	defer bad.Close()
	bad.SetFail(func(*http.Request) (int, string) { return 400, "" })
	out.Reset()
	if code := run([]string{"seed", "--patients", "2", "--to", bad.URL}, nil, &out, &errw); code != 1 || !strings.Contains(errw.String(), "rejected") {
		t.Fatalf("code %d: %s %s", code, out.String(), errw.String())
	}
}

// Binary: seed with notes, protect, and confirm the planted names and phone
// numbers are gone from every released record except the Patient resources.
func TestBinarySeedThenProtect(t *testing.T) {
	t.Parallel()
	raw, safe := t.TempDir(), t.TempDir()
	if msg, code := runBin(t, nil, "seed", "--patients", "40", "--seed", "5", "--notes", "--out", raw); code != 0 {
		t.Fatalf("seed %d: %s", code, msg)
	}
	if msg, code := runBin(t, nil, "validate", raw); code != 0 {
		t.Fatalf("validate %d: %s", code, msg)
	}
	type planted struct{ name, family, phone string }
	byRef := map[string]planted{}
	f, _ := os.Open(filepath.Join(raw, "Patient.ndjson"))
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var p struct {
			ID   string
			Name []struct {
				Family string
				Given  []string
			}
			Telecom []struct{ Value string }
		}
		_ = json.Unmarshal(sc.Bytes(), &p)
		byRef["Patient/"+p.ID] = planted{p.Name[0].Given[0] + " " + p.Name[0].Family, p.Name[0].Family, p.Telecom[0].Value}
	}
	f.Close()
	check := func(dir string, wantPresent bool) int {
		hits := 0
		for _, rt := range []string{"Condition", "AllergyIntolerance"} {
			b, _ := os.ReadFile(filepath.Join(dir, rt+".ndjson"))
			for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
				if len(line) == 0 {
					continue
				}
				var r struct {
					Subject, Patient struct{ Reference string }
					Note             []struct{ Text string }
				}
				_ = json.Unmarshal(line, &r)
				p := byRef[r.Subject.Reference+r.Patient.Reference]
				txt := r.Note[0].Text
				has := strings.Contains(txt, p.family) || strings.Contains(txt, p.phone)
				if has != wantPresent {
					t.Fatalf("%s: present=%v in %q", dir, has, txt)
				}
				hits++
			}
		}
		return hits
	}
	if n := check(raw, true); n == 0 {
		t.Fatal("no notes planted")
	}
	if msg, code := runBin(t, nil, "protect", "--allow-labels", "PSY", raw, safe); code != 0 {
		t.Fatalf("protect %d: %s", code, msg)
	}
	if n := check(safe, false); n == 0 {
		t.Fatal("no notes released")
	}
}
