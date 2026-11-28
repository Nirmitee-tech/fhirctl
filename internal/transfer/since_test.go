package transfer

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
	"github.com/Nirmitee-tech/fhirctl/internal/fhirtest"
)

func TestParseSince(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"2026-11-01":                "2026-11-01",
		"2026-11-01T08:00:00Z":      "2026-11-01T08:00:00Z",
		"2026-11-01T13:30:00+05:30": "2026-11-01T08:00:00Z",
	} {
		if got, err := ParseSince(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"yesterday", "2026-11-01T08:00:00", "01/11/2026", ""} {
		if _, err := ParseSince(bad); err == nil || !strings.Contains(err.Error(), "RFC 3339") {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
}

func TestExportStateRoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	st, err := LoadExportState(dir)
	if err != nil || len(st.Servers) != 0 {
		t.Fatal(st, err)
	}
	server := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	st.Set("https://a/fhir", "Patient", server, 3)
	if err := st.Save(dir); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(filepath.Join(dir, StateFile))
	if fi.Mode().Perm() != 0o600 && os.PathSeparator == '/' {
		t.Fatalf("mode %v", fi.Mode())
	}
	back, err := LoadExportState(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := back.Get("https://a/fhir", "Patient")
	if !ok || !rec.Next.Equal(server.Add(-5*time.Minute)) || !rec.ServerTime.Equal(server) || rec.Count != 3 {
		t.Fatalf("%+v", rec)
	}
	if _, ok := back.Get("https://b/fhir", "Patient"); ok {
		t.Fatal("other server found")
	}
	leftovers, _ := filepath.Glob(filepath.Join(dir, StateFile+".*"))
	if len(leftovers) != 0 {
		t.Fatal(leftovers)
	}
}

func TestExportStateErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, StateFile), []byte("{"), 0o600)
	if _, err := LoadExportState(dir); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, StateFile), []byte(`{"version":1}`), 0o600)
	if st, err := LoadExportState(dir); err != nil || st.Servers == nil {
		t.Fatal(err)
	}
	// A state path that is a folder cannot be read or replaced.
	d2 := t.TempDir()
	os.Mkdir(filepath.Join(d2, StateFile), 0o700)
	os.WriteFile(filepath.Join(d2, StateFile, "x"), nil, 0o600)
	if _, err := LoadExportState(d2); err == nil {
		t.Fatal("folder read as state")
	}
	st := &ExportState{Servers: map[string]map[string]ExportStateRecord{}}
	if err := st.Save(d2); err == nil {
		t.Fatal("saved over a folder")
	}
	if err := st.Save(filepath.Join(d2, "missing")); err == nil {
		t.Fatal("saved into a missing folder")
	}
}

// ExportWith passes the per-type search parameters and reports the server time.
func TestExportWithParamsAndTypeDone(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	c := fhir.New(s.URL, nil)
	ctx := context.Background()
	old := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	for _, id := range []string{"a", "b", "c"} {
		s.Seed(`{"resourceType":"Patient","id":"` + id + `","meta":{"lastUpdated":"` + old + `"}}`)
	}
	mark := time.Now().Add(-time.Second).UTC()
	for _, id := range []string{"d", "e", "f"} {
		if err := c.Put(ctx, []byte(`{"resourceType":"Patient","id":"`+id+`"}`)); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	var gotTime time.Time
	counts, err := ExportWith(ctx, c, []string{"Patient"}, dir, ExportOptions{
		Params: func(string) url.Values {
			return url.Values{"_lastUpdated": {"ge" + mark.Format(time.RFC3339Nano)}}
		},
		TypeDone: func(_ string, n int, st time.Time) error { gotTime = st; return nil },
	})
	if err != nil || counts["Patient"] != 3 {
		t.Fatal(counts, err)
	}
	if gotTime.IsZero() || time.Since(gotTime) > time.Minute {
		t.Fatalf("server time %v", gotTime)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "Patient.ndjson"))
	if strings.Contains(string(b), `"id":"a"`) || !strings.Contains(string(b), `"id":"f"`) {
		t.Fatal(string(b))
	}
	// An error from TypeDone stops the export.
	stop := errors.New("stop")
	if _, err := ExportWith(ctx, c, []string{"Patient", "Observation"}, dir, ExportOptions{
		TypeDone: func(string, int, time.Time) error { return stop },
	}); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	// A failed search never reaches TypeDone.
	s.SetFail(func(*http.Request) (int, string) { return 400, "" })
	called := false
	if _, err := ExportWith(ctx, c, []string{"Patient"}, dir, ExportOptions{
		TypeDone: func(string, int, time.Time) error { called = true; return nil },
	}); err == nil || called {
		t.Fatal("failed type was recorded")
	}
}

// The run summary skips the export state file by name. Keep the names in step.
func TestStateFileNameMatchesRunSummary(t *testing.T) {
	t.Parallel()
	if StateFile != ".fhirctl-export-state.json" {
		t.Fatalf("StateFile changed to %q; update runsummary.ExportStateName", StateFile)
	}
}
