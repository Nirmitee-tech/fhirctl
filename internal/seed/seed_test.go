package seed

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/validate"
)

func collect(t testing.TB, o Options) map[string][][]byte {
	t.Helper()
	got := map[string][][]byte{}
	if _, err := Generate(o, func(rt string, b []byte) error { got[rt] = append(got[rt], b); return nil }); err != nil {
		t.Fatal(err)
	}
	return got
}

var refRe = regexp.MustCompile(`"reference":"([A-Za-z]+/[^"]+)"`)

// Every record passes validate with 0 issues and every reference points to a
// record in the same output.
func TestValid500AndReferencesResolve(t *testing.T) {
	t.Parallel()
	got := collect(t, Options{Patients: 500, Seed: 7, Notes: true})
	ids := map[string]bool{}
	total := 0
	for rt, recs := range got {
		for _, b := range recs {
			var v struct{ ID string }
			_ = json.Unmarshal(b, &v)
			ids[rt+"/"+v.ID] = true
			if iss := validate.Resource(b); len(iss) != 0 {
				t.Fatalf("%s: %s", b, validate.Summary(iss))
			}
			total++
		}
	}
	if len(got["Patient"]) != 500 || total < 500*5 {
		t.Fatalf("patients %d, total %d", len(got["Patient"]), total)
	}
	for _, rt := range Types {
		if len(got[rt]) == 0 {
			t.Errorf("no %s records", rt)
		}
	}
	for _, recs := range got {
		for _, b := range recs {
			for _, m := range refRe.FindAllSubmatch(b, -1) {
				if !ids[string(m[1])] {
					t.Fatalf("dangling reference %s in %s", m[1], b)
				}
			}
		}
	}
	// An Encounter's subject is its own patient: ids share the patient number.
	for _, b := range got["Encounter"] {
		var e struct {
			ID      string
			Subject struct{ Reference string }
		}
		_ = json.Unmarshal(b, &e)
		num := strings.Split(e.ID, "-")[2]
		if e.Subject.Reference != "Patient/s7-pat-"+num {
			t.Fatalf("encounter %s points to %s", e.ID, e.Subject.Reference)
		}
	}
}

func TestDeterministic(t *testing.T) {
	t.Parallel()
	a, b := t.TempDir(), t.TempDir()
	o := Options{Patients: 60, Seed: 42, Notes: true}
	if _, err := WriteDir(o, a); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteDir(o, b); err != nil {
		t.Fatal(err)
	}
	for _, rt := range Types {
		x, _ := os.ReadFile(filepath.Join(a, rt+".ndjson"))
		y, _ := os.ReadFile(filepath.Join(b, rt+".ndjson"))
		if len(x) == 0 || !bytes.Equal(x, y) {
			t.Fatalf("%s differs between runs with the same seed", rt)
		}
	}
	other := collect(t, Options{Patients: 60, Seed: 43, Notes: true})
	x, _ := os.ReadFile(filepath.Join(a, "Patient.ndjson"))
	if bytes.Equal(x, append(bytes.Join(other["Patient"], []byte("\n")), '\n')) {
		t.Fatal("a different seed gave the same patients")
	}
}

func TestContent(t *testing.T) {
	t.Parallel()
	got := collect(t, Options{Patients: 200, Seed: 3, Notes: true})
	all := func(rt string) string { return string(bytes.Join(got[rt], []byte("\n"))) }
	for _, want := range []string{`"8867-4"`, `"85354-9"`, `"8480-6"`, `"8462-4"`, `"laboratory"`} {
		if !strings.Contains(all("Observation"), want) {
			t.Errorf("Observation lacks %s", want)
		}
	}
	if !strings.Contains(all("Condition"), SNOMED) || !strings.Contains(all("MedicationRequest"), RxNorm) {
		t.Error("missing SNOMED or RxNorm codes")
	}
	if !strings.Contains(all("Condition"), `"PSY"`) || !strings.Contains(all("MedicationRequest"), `"PSY"`) {
		t.Error("no PSY labels")
	}
	phone := regexp.MustCompile(`^\d{3}-555-01\d{2}$`)
	for _, b := range got["Patient"] {
		var p struct {
			Telecom []struct{ System, Value string }
		}
		_ = json.Unmarshal(b, &p)
		if !phone.MatchString(p.Telecom[0].Value) || !strings.HasSuffix(p.Telecom[1].Value, "@example.com") {
			t.Fatalf("telecom not fictional: %s", b)
		}
	}
	// Notes carry the patient's own name and phone.
	var c struct {
		Note []struct{ Text string }
	}
	_ = json.Unmarshal(got["Condition"][0], &c)
	var p struct {
		Name    []struct{ Family string }
		Telecom []struct{ Value string }
	}
	_ = json.Unmarshal(got["Patient"][0], &p)
	if !strings.Contains(c.Note[0].Text, p.Name[0].Family) || !strings.Contains(c.Note[0].Text, p.Telecom[0].Value) {
		t.Fatalf("note %q lacks %v", c.Note[0].Text, p)
	}
	plain := collect(t, Options{Patients: 50, Seed: 3})
	for _, rt := range Types {
		for _, b := range plain[rt] {
			if bytes.Contains(b, []byte(`"note"`)) {
				t.Fatal("note written without Notes")
			}
		}
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()
	if _, err := Generate(Options{}, nil); err == nil {
		t.Fatal("zero patients accepted")
	}
	boom := errors.New("boom")
	for _, stop := range Types {
		_, err := Generate(Options{Patients: 30, Seed: 1, Notes: true}, func(rt string, _ []byte) error {
			if rt == stop {
				return boom
			}
			return nil
		})
		if !errors.Is(err, boom) {
			t.Errorf("%s: err = %v", stop, err)
		}
	}
	// Fail on later Observations to reach the blood pressure and lab error paths.
	for k := 2; k <= 6; k++ {
		n := 0
		_, err := Generate(Options{Patients: 30, Seed: 1}, func(rt string, _ []byte) error {
			if rt == "Observation" {
				if n++; n == k {
					return boom
				}
			}
			return nil
		})
		if !errors.Is(err, boom) {
			t.Errorf("observation %d: err = %v", k, err)
		}
	}
	f := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(f, nil, 0o600)
	if _, err := WriteDir(Options{Patients: 1}, f); err == nil {
		t.Fatal("wrote into a file path")
	}
	d := t.TempDir()
	_ = os.Mkdir(filepath.Join(d, "Encounter.ndjson"), 0o700)
	if _, err := WriteDir(Options{Patients: 1}, d); err == nil {
		t.Fatal("opened a directory as a file")
	}
}

func BenchmarkGenerate(b *testing.B) {
	recs := 0
	for b.Loop() {
		n, err := Generate(Options{Patients: 100, Seed: 1, Notes: true}, func(string, []byte) error { return nil })
		if err != nil {
			b.Fatal(err)
		}
		for _, c := range n {
			recs += c
		}
	}
	b.ReportMetric(float64(recs)/b.Elapsed().Seconds(), "records/s")
}
