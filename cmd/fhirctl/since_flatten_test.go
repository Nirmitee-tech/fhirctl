package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
	"github.com/Nirmitee-tech/fhirctl/internal/fhirtest"
)

func lines(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Count(b, []byte("\n"))
}

// A first export gets everything; a later --since last gets only new writes.
func TestBinaryExportSinceLast(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	old := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	for i := 0; i < 5; i++ {
		s.Seed(fmt.Sprintf(`{"resourceType":"Patient","id":"old%d","meta":{"lastUpdated":"%s"}}`, i, old))
	}
	dir := t.TempDir()
	out, code := runBin(t, nil, "export", "--from", s.URL, "--types", "Patient,Observation", "--out", dir, "--since", "last")
	if code != 0 || !strings.Contains(out, "Patient: no earlier export") || lines(t, filepath.Join(dir, "Patient.ndjson")) != 5 {
		t.Fatalf("first %d: %s", code, out)
	}

	b, err := os.ReadFile(filepath.Join(dir, ".fhirctl-export-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Version int
		Servers map[string]map[string]struct {
			Next, ServerTime time.Time
			Count            int
		}
	}
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	rec := st.Servers[s.URL]["Patient"]
	if st.Version != 1 || rec.Count != 5 || rec.ServerTime.Sub(rec.Next) != 5*time.Minute || time.Since(rec.ServerTime) > time.Minute {
		t.Fatalf("state: %s", b)
	}
	if _, ok := st.Servers[s.URL]["Observation"]; !ok {
		t.Fatal("empty type not recorded")
	}

	// New writes, then an import checkpoint that must be cleared.
	c := fhir.New(s.URL, nil)
	for i := 0; i < 3; i++ {
		if err := c.Put(context.Background(), fmt.Appendf(nil, `{"resourceType":"Patient","id":"new%d"}`, i)); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(dir, ".fhirctl-checkpoint.json"), []byte(`{}`), 0o600)
	out, code = runBin(t, nil, "export", "--from", s.URL, "--types", "Patient", "--out", dir, "--since", "last")
	if code != 0 || !strings.Contains(out, "Removed the old import checkpoint") || !strings.Contains(out, "Patient                3") {
		t.Fatalf("second %d: %s", code, out)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "Patient.ndjson"))
	if strings.Contains(string(got), "old") || strings.Count(string(got), "new") != 3 {
		t.Fatal(string(got))
	}
	if _, err := os.Stat(filepath.Join(dir, ".fhirctl-checkpoint.json")); !os.IsNotExist(err) {
		t.Fatal("checkpoint kept")
	}

	// An explicit time and an explicit date also filter.
	out, code = runBin(t, nil, "export", "--from", s.URL, "--types", "Patient", "--out", t.TempDir(), "--since", time.Now().Add(-10*time.Minute).UTC().Format(time.RFC3339))
	if code != 0 || !strings.Contains(out, "Patient                3") {
		t.Fatalf("time %d: %s", code, out)
	}
	out, code = runBin(t, nil, "export", "--from", s.URL, "--types", "Patient", "--out", t.TempDir(), "--since", "2000-01-01")
	// All 8 records were updated after 2000.
	if code != 0 || !strings.Contains(out, "Patient                8") {
		t.Fatalf("date %d: %s", code, out)
	}
}

func TestExportSinceBadInput(t *testing.T) {
	t.Parallel()
	var out, errw bytes.Buffer
	code := run([]string{"export", "--from", "http://127.0.0.1:1", "--types", "Patient", "--out", t.TempDir(), "--since", "last week"}, nil, &out, &errw)
	if code != 1 || !strings.Contains(errw.String(), "is not a time") {
		t.Fatalf("%d %s", code, errw.String())
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, ".fhirctl-export-state.json"), []byte("{"), 0o600)
	errw.Reset()
	code = run([]string{"export", "--from", "http://127.0.0.1:1", "--types", "Patient", "--out", dir, "--since", "last"}, nil, &out, &errw)
	if code != 1 || !strings.Contains(errw.String(), "damaged") {
		t.Fatalf("%d %s", code, errw.String())
	}
}

// exportSince unit paths: a server with no clock, a failing type, a bad folder.
func TestExportSinceEdges(t *testing.T) {
	t.Parallel()
	noClock := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Date"] = nil
		w.Write([]byte(`{"resourceType":"Bundle","entry":[{"resource":{"resourceType":"Patient","id":"a"}}]}`))
	})
	srv := httptest.NewServer(noClock)
	defer srv.Close()
	dir := t.TempDir()
	var out bytes.Buffer
	if _, err := exportSince(context.Background(), fhir.New(srv.URL, nil), []string{"Patient"}, dir, nil, "", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "the server sent no time") {
		t.Fatal(out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, ".fhirctl-export-state.json")); !os.IsNotExist(err) {
		t.Fatal("state written without a server time")
	}

	s := fhirtest.New()
	defer s.Close()
	s.SetFail(func(*http.Request) (int, string) { return 400, "" })
	if _, err := exportSince(context.Background(), fhir.New(s.URL, nil), []string{"Patient"}, dir, nil, "last", &out); err == nil {
		t.Fatal("failed export succeeded")
	}
	if _, err := os.Stat(filepath.Join(dir, ".fhirctl-export-state.json")); !os.IsNotExist(err) {
		t.Fatal("state written for a failed type")
	}

	blocker := filepath.Join(t.TempDir(), "f")
	os.WriteFile(blocker, nil, 0o600)
	if _, err := exportSince(context.Background(), fhir.New(s.URL, nil), []string{"Patient"}, blocker, nil, "last", &out); err == nil {
		t.Fatal("file accepted as folder")
	}
	cpDir := t.TempDir()
	os.MkdirAll(filepath.Join(cpDir, ".fhirctl-checkpoint.json", "x"), 0o700)
	if _, err := exportSince(context.Background(), fhir.New(s.URL, nil), []string{"Patient"}, cpDir, nil, "last", &out); err == nil {
		t.Fatal("undeletable checkpoint ignored")
	}
	if _, err := exportSince(context.Background(), fhir.New(s.URL, nil), nil, t.TempDir(), nil, "bad", &out); err == nil {
		t.Fatal("bad since accepted")
	}
}

func TestBinaryFlatten(t *testing.T) {
	t.Parallel()
	in, out := t.TempDir(), filepath.Join(t.TempDir(), "csv")
	os.WriteFile(filepath.Join(in, "Patient.ndjson"), []byte(`{"resourceType":"Patient","id":"p1","gender":"male"}`+"\n"+`{"resourceType":"Device","id":"d"}`+"\n"+`{"resourceType":"Patient","id":2}`+"\n"+`{"id":"x"}`+"\n"), 0o600)
	o, code := runBin(t, nil, "flatten", in, out, "--format", "csv")
	if code != 0 || !strings.Contains(o, "Patient                1 rows") || !strings.Contains(o, "Device 1") ||
		!strings.Contains(o, "(no resourceType) 1") || !strings.Contains(o, "Skipped 1 lines") || !strings.Contains(o, "patient data") {
		t.Fatalf("%d: %s", code, o)
	}
	b, _ := os.ReadFile(filepath.Join(out, "Patient.csv"))
	if string(b) != "id,gender,birthDate,family,given,postalCode\np1,male,,,,\n" {
		t.Fatalf("%q", b)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"flatten", in}, "input folder and an output folder"},
		{[]string{"flatten", "--format", "xlsx", in, out}, "not supported"},
		{[]string{"flatten", in, in}, "must differ"},
		{[]string{"flatten", "--nope", in, out}, "flag provided but not defined"},
	} {
		if o, code := runBin(t, nil, tc.args...); code == 0 || !strings.Contains(o, tc.want) {
			t.Fatalf("%v: %d %s", tc.args, code, o)
		}
	}
	blocker := filepath.Join(t.TempDir(), "f")
	os.WriteFile(blocker, nil, 0o600)
	if o, code := runBin(t, nil, "flatten", in, filepath.Join(blocker, "x")); code != 1 {
		t.Fatalf("%d %s", code, o)
	}
}
