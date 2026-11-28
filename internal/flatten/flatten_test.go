package flatten

import (
	"bytes"
	"encoding/csv"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden CSV files")

// Golden files pin the columns and the escaping of every supported type.
func TestDirGolden(t *testing.T) {
	t.Parallel()
	out := t.TempDir()
	res, err := Dir("testdata/in", out)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"Patient": 3, "Observation": 8, "Condition": 3, "Encounter": 4, "MedicationRequest": 3}
	if !reflect.DeepEqual(res.Rows, want) {
		t.Fatalf("rows %v", res.Rows)
	}
	if !reflect.DeepEqual(res.Skipped, map[string]int{"Organization": 1}) || res.BadLines != 1 {
		t.Fatalf("skipped %v bad %d", res.Skipped, res.BadLines)
	}
	for _, typ := range Types() {
		got, err := os.ReadFile(filepath.Join(out, typ+".csv"))
		if err != nil {
			t.Fatal(err)
		}
		golden := filepath.Join("testdata", "golden", typ+".csv")
		if *update {
			if err := os.WriteFile(golden, got, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		exp, err := os.ReadFile(golden)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, exp) {
			t.Errorf("%s differs from golden:\n%s", typ, got)
		}
		// The file must read back to the same number of rows and columns.
		recs, err := csv.NewReader(bytes.NewReader(got)).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if len(recs) != want[typ]+1 || len(recs[0]) != len(Columns[typ]) {
			t.Fatalf("%s: %d records", typ, len(recs))
		}
		if bytes.Contains(got, []byte("must-not-appear")) {
			t.Fatal("errors file was read")
		}
	}
}

// Commas, quotes and newlines survive a round trip through a CSV reader.
func TestSpecialCharactersRoundTrip(t *testing.T) {
	t.Parallel()
	out := t.TempDir()
	if _, err := Dir("testdata/in", out); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(filepath.Join(out, "Patient.csv"))
	defer f.Close()
	recs, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if recs[2][3] != `O'Brien, "Jr"` || recs[2][4] != "Line1\nLine2" {
		t.Fatalf("%q", recs[2])
	}
	if !reflect.DeepEqual(recs[3], []string{"p3", "", "", "", "", ""}) {
		t.Fatalf("missing fields: %q", recs[3])
	}
}

func TestEmptyInputWritesHeaders(t *testing.T) {
	t.Parallel()
	out := t.TempDir()
	res, err := Dir(t.TempDir(), out)
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range Types() {
		b, _ := os.ReadFile(filepath.Join(out, typ+".csv"))
		if string(b) != strings.Join(Columns[typ], ",")+"\n" || res.Rows[typ] != 0 {
			t.Fatalf("%s: %q", typ, b)
		}
	}
}

func TestRowUnsupported(t *testing.T) {
	t.Parallel()
	if _, err := Row([]byte(`{"resourceType":"Device","id":"d"}`)); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	if _, err := Row([]byte(`{`)); err == nil {
		t.Fatal("bad JSON accepted")
	}
}

func TestStreamCountsWrongShapes(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	res := Result{Rows: map[string]int{}, Skipped: map[string]int{}}
	in := `[1]` + "\n" + `{"resourceType":"Patient","id":5}` + "\n" + `{"id":"x"}` + "\n"
	if err := Stream(strings.NewReader(in), map[string]*csv.Writer{"Patient": w}, &res); err != nil {
		t.Fatal(err)
	}
	if res.BadLines != 2 || res.Skipped[""] != 1 || res.Rows["Patient"] != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestDirErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file")
	os.WriteFile(blocker, []byte("x"), 0o600)
	if _, err := Dir("testdata/in", blocker); err == nil {
		t.Fatal("output under a file accepted")
	}
	// An output folder where Patient.csv is a folder cannot be written.
	out := filepath.Join(dir, "out")
	os.MkdirAll(filepath.Join(out, "Patient.csv"), 0o700)
	if _, err := Dir("testdata/in", out); err == nil {
		t.Fatal("unwritable CSV accepted")
	}
	// An input line too long for the reader stops the run with an error.
	in := filepath.Join(dir, "in")
	os.MkdirAll(in, 0o700)
	os.WriteFile(filepath.Join(in, "Patient.ndjson"), bytes.Repeat([]byte("a"), 64<<20+1), 0o600)
	if _, err := Dir(in, filepath.Join(dir, "out2")); err == nil {
		t.Fatal("over-long line accepted")
	}
	if _, err := Dir("[", filepath.Join(dir, "out3")); err == nil {
		t.Fatal("bad glob accepted")
	}
}
