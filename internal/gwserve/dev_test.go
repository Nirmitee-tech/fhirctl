package gwserve

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
	"github.com/Nirmitee-tech/fhirctl/internal/fhirtest"
	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
)

func newFHIRServer(t *testing.T) *fhirtest.Server {
	t.Helper()
	s := fhirtest.New()
	t.Cleanup(s.Close)
	mk := `"meta":{"tag":[{"system":"urn:test","code":"synthetic"}]}`
	s.Seed(
		`{"resourceType":"Observation","id":"o1",`+mk+`,"status":"final","subject":{"reference":"Patient/A"}}`,
		`{"resourceType":"Observation","id":"o2",`+mk+`,"status":"final","subject":{"reference":"Patient/B"}}`,
		`{"resourceType":"Observation","id":"o3",`+mk+`,"status":"final","subject":{"reference":"Patient/A"}}`,
	)
	return s
}

func TestFileLog(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "gw.log")
	l, err := OpenFileLog(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(context.Background(), gwcore.LogRecord{Tool: "fhir_read"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.Append(context.Background(), gwcore.LogRecord{}); err == nil {
		t.Fatal("append after close")
	}
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), `"Tool":"fhir_read"`) {
		t.Fatalf("%s", b)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm()&0o077 != 0 && (RealOS{}).GOOS() != "windows" {
		t.Fatalf("mode %v", fi.Mode())
	}
	if _, err := OpenFileLog(filepath.Join(t.TempDir(), "no", "such")); err == nil {
		t.Fatal("bad path accepted")
	}
}

func TestDevParts(t *testing.T) {
	t.Parallel()
	if r, err := (NeverRevoked{}).Revoked("a", "b"); r || err != nil {
		t.Fatal()
	}
	if a, err := (FreshHeartbeat{}).Age(); a != 0 || err != nil {
		t.Fatal()
	}
	b := gwcore.Binding{ID: "x"}
	if got, _ := (StaticBinding{B: b}).Current("any"); got.ID != "x" {
		t.Fatal()
	}
	srv := newFHIRServer(t)
	up := FHIRUpstream{C: newClient(srv.URL)}
	raw, err := up.Read(context.Background(), "Observation", "o1")
	if err != nil || !strings.Contains(string(raw), "o1") {
		t.Fatalf("%s %v", raw, err)
	}
	n, err := up.Search(context.Background(), "Observation", map[string][]string{"_count": {"5"}}, func([]byte) error { return nil })
	if err != nil || n != 3 {
		t.Fatalf("%d %v", n, err)
	}
}

func newClient(u string) *fhir.Client { return fhir.New(u, nil) }
