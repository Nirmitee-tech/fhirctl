package transfer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/audit"
	"github.com/Nirmitee-tech/fhirctl/internal/checkpoint"
	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
	"github.com/Nirmitee-tech/fhirctl/internal/fhirtest"
)

func cl(s *fhirtest.Server) *fhir.Client {
	c := fhir.New(s.URL, nil)
	c.Sleep = func(time.Duration) {}
	return c
}

func writeNDJSON(t *testing.T, dir, name string, n int) {
	t.Helper()
	var b strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, `{"resourceType":"Observation","id":"o%d","status":"final"}`+"\n", i)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestExportOneFilePerType(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	s.Seed(`{"resourceType":"Patient","id":"a"}`, `{"resourceType":"Patient","id":"b"}`, `{"resourceType":"Patient","id":"c"}`,
		`{"resourceType":"Observation","id":"x"}`)
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(nil)
	var log bytes.Buffer
	counts, err := Export(context.Background(), cl(s), []string{"Patient", "Observation", "Condition"}, dir, audit.NewWriter(&log, priv))
	if err != nil || counts["Patient"] != 3 || counts["Observation"] != 1 || counts["Condition"] != 0 {
		t.Fatalf("counts=%v err=%v", counts, err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "Patient.ndjson"))
	if strings.Count(string(b), "\n") != 3 {
		t.Fatalf("file=%s", b)
	}
	if n, _, err := audit.Verify(&log, pub); err != nil || n != 3 {
		t.Fatalf("audit n=%d err=%v", n, err)
	}
}

func TestImportEachRecordOnce(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	dir := t.TempDir()
	writeNDJSON(t, dir, "Observation.ndjson", 300)
	res, err := Import(context.Background(), cl(s), dir, ImportOptions{Workers: 4, Checkpoint: filepath.Join(dir, "ckpt.json")})
	if err != nil || res.Written != 300 || s.Puts.Load() != 300 || s.Count("Observation") != 300 {
		t.Fatalf("res=%+v err=%v puts=%d", res, err, s.Puts.Load())
	}
	// A second run writes nothing.
	res2, err := Import(context.Background(), cl(s), dir, ImportOptions{Workers: 4, Checkpoint: filepath.Join(dir, "ckpt.json")})
	if err != nil || res2.Written != 0 || res2.Skipped != 300 || s.Puts.Load() != 300 {
		t.Fatalf("rerun res=%+v err=%v puts=%d", res2, err, s.Puts.Load())
	}
}

func TestImportResumeZeroDuplicates(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	dir := t.TempDir()
	writeNDJSON(t, dir, "Observation.ndjson", 200)
	ck := filepath.Join(dir, "ckpt.json")

	ctx, cancel := context.WithCancel(context.Background())
	var seen atomic.Int64
	_, err := Import(ctx, cl(s), dir, ImportOptions{Workers: 6, Checkpoint: ck, SaveEvery: 7,
		Progress: func(string, int64) {
			if seen.Add(1) == 57 {
				cancel()
			}
		}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want cancel, got %v", err)
	}
	firstPuts := s.Puts.Load()
	if firstPuts >= 200 {
		t.Fatalf("stop did not stop: %d", firstPuts)
	}
	res, err := Import(context.Background(), cl(s), dir, ImportOptions{Workers: 6, Checkpoint: ck})
	if err != nil {
		t.Fatal(err)
	}
	if s.Count("Observation") != 200 {
		t.Fatalf("stored %d", s.Count("Observation"))
	}
	// Writes that finished on the server but were cut off before the client
	// recorded them are re-sent. PUT by id makes them harmless; count them.
	extra := s.Puts.Load() - 200
	if extra < 0 || extra > 6 {
		t.Fatalf("duplicate PUTs=%d (first run %d, resumed wrote %d, skipped %d)", extra, firstPuts, res.Written, res.Skipped)
	}
	st, _ := checkpoint.Load(ck)
	if st.Done["Observation.ndjson"] != 200 || len(st.Ahead["Observation.ndjson"]) != 0 {
		t.Fatalf("checkpoint=%+v", st)
	}
}

func TestImportRejectedRecordsGoToErrorsFile(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	s.SetFail(func(r *http.Request) (int, string) {
		if strings.HasSuffix(r.URL.Path, "/o3") {
			return 422, ""
		}
		return 0, ""
	})
	dir := t.TempDir()
	content := `{"resourceType":"Observation","id":"o1"}` + "\n\n" + `not json` + "\n" +
		`{"resourceType":"Observation","id":"o3"}` + "\n" + `{"resourceType":"Observation"}` + "\n"
	_ = os.WriteFile(filepath.Join(dir, "Observation.ndjson"), []byte(content), 0o600)
	ck := filepath.Join(dir, "ck.json")
	res, err := Import(context.Background(), cl(s), dir, ImportOptions{Workers: 2, Checkpoint: ck})
	if err != nil || res.Written != 1 || res.Failed != 2 || res.BadJSON != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	eb, _ := os.ReadFile(filepath.Join(dir, "Observation.errors.ndjson"))
	if strings.Count(string(eb), "\n") != 3 || !strings.Contains(string(eb), "status 422") {
		t.Fatalf("errors file=%s", eb)
	}
	st, _ := checkpoint.Load(ck)
	if st.Done["Observation.ndjson"] != 5 {
		t.Fatalf("watermark stuck at %d", st.Done["Observation.ndjson"])
	}
}

func TestImportStopsOnServerOutage(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	s.SetFail(func(*http.Request) (int, string) { return 503, "" })
	dir := t.TempDir()
	writeNDJSON(t, dir, "Observation.ndjson", 10)
	c := cl(s)
	c.MaxRetries = 1
	if _, err := Import(context.Background(), c, dir, ImportOptions{Workers: 2}); err == nil {
		t.Fatal("want error")
	}
}

func TestCopyServerToServer(t *testing.T) {
	t.Parallel()
	a, b := fhirtest.New(), fhirtest.New()
	defer a.Close()
	defer b.Close()
	for i := 0; i < 25; i++ {
		a.Seed(fmt.Sprintf(`{"resourceType":"Patient","id":"p%d"}`, i))
	}
	counts, res, err := Copy(context.Background(), cl(a), cl(b), []string{"Patient"}, ImportOptions{Workers: 4})
	if err != nil || counts["Patient"] != 25 || res.Written != 25 || b.Count("Patient") != 25 {
		t.Fatalf("counts=%v res=%+v err=%v", counts, res, err)
	}
}

func TestImportAuditRecord(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	dir := t.TempDir()
	writeNDJSON(t, dir, "Observation.ndjson", 3)
	pub, priv, _ := ed25519.GenerateKey(nil)
	var log bytes.Buffer
	if _, err := Import(context.Background(), cl(s), dir, ImportOptions{Audit: audit.NewWriter(&log, priv)}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), `"written":"3"`) {
		t.Fatalf("log=%s", log.String())
	}
	if _, _, err := audit.Verify(&log, pub); err != nil {
		t.Fatal(err)
	}
}

func TestExportCompactsPrettyJSON(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	s.Seed("{\n  \"resourceType\": \"Patient\",\n  \"id\": \"a\"\n}")
	dir := t.TempDir()
	if _, err := Export(context.Background(), cl(s), []string{"Patient"}, dir, nil); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "Patient.ndjson"))
	if string(b) != `{"resourceType":"Patient","id":"a"}`+"\n" {
		t.Fatalf("not one compact line: %q", b)
	}
}

func TestImportLoadsReferencedTypesFirst(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	var order []string
	var mu sync.Mutex
	s.SetFail(func(r *http.Request) (int, string) {
		mu.Lock()
		order = append(order, strings.Split(strings.Trim(r.URL.Path, "/"), "/")[0])
		mu.Unlock()
		return 0, ""
	})
	dir := t.TempDir()
	for _, f := range []string{"Observation", "Encounter", "Patient", "Organization"} {
		_ = os.WriteFile(filepath.Join(dir, f+".ndjson"), []byte(fmt.Sprintf(`{"resourceType":%q,"id":"1"}`+"\n", f)), 0o600)
	}
	if _, err := Import(context.Background(), cl(s), dir, ImportOptions{Workers: 1}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "Organization,Patient,Encounter,Observation" {
		t.Fatalf("order=%v", order)
	}
}

func TestRetryRejected(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	var refuse atomic.Bool
	refuse.Store(true)
	s.SetFail(func(r *http.Request) (int, string) {
		if refuse.Load() && strings.HasSuffix(r.URL.Path, "/o2") {
			return 400, ""
		}
		return 0, ""
	})
	dir := t.TempDir()
	writeNDJSON(t, dir, "Observation.ndjson", 3)
	ck := filepath.Join(dir, "ck.json")
	r1, _ := Import(context.Background(), cl(s), dir, ImportOptions{Workers: 2, Checkpoint: ck})
	if r1.Failed != 1 || r1.Written != 2 {
		t.Fatalf("r1=%+v", r1)
	}
	refuse.Store(false)
	r2, _ := Import(context.Background(), cl(s), dir, ImportOptions{Workers: 2, Checkpoint: ck})
	if r2.Written != 0 || r2.Skipped != 3 {
		t.Fatalf("plain re-run should skip rejected: %+v", r2)
	}
	r3, err := Import(context.Background(), cl(s), dir, ImportOptions{Workers: 2, Checkpoint: ck, RetryRejected: true})
	if err != nil || r3.Written != 1 || r3.Failed != 0 || s.Count("Observation") != 3 {
		t.Fatalf("retry=%+v err=%v", r3, err)
	}
	st, _ := checkpoint.Load(ck)
	if len(st.Rejected["Observation.ndjson"]) != 0 {
		t.Fatalf("rejected list not cleared: %v", st.Rejected)
	}
}

func TestCopyWritesNothingToDisk(t *testing.T) {
	// Not parallel: it points the temp folder at its own empty folder, so
	// other packages' tests running at the same time cannot show up in it.
	t.Setenv("TMPDIR", t.TempDir())
	a, b := fhirtest.New(), fhirtest.New()
	defer a.Close()
	defer b.Close()
	a.Seed(`{"resourceType":"Patient","id":"p"}`, `{"resourceType":"Observation","id":"o","subject":{"reference":"Patient/p"}}`)
	before, _ := os.ReadDir(os.TempDir())
	_, res, err := Copy(context.Background(), cl(a), cl(b), []string{"Observation", "Patient"}, ImportOptions{Workers: 2})
	if err != nil || res.Written != 2 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	after, _ := os.ReadDir(os.TempDir())
	for _, e := range after {
		if strings.HasPrefix(e.Name(), "fhirctl-") {
			found := false
			for _, x := range before {
				found = found || x.Name() == e.Name()
			}
			if !found {
				t.Fatalf("copy left %s in the temp folder", e.Name())
			}
		}
	}
}

func TestCopyRejectionsAndOutage(t *testing.T) {
	t.Parallel()
	a, b := fhirtest.New(), fhirtest.New()
	defer a.Close()
	defer b.Close()
	a.Seed(`{"resourceType":"Patient","id":"ok"}`, `{"resourceType":"Patient","id":"bad"}`)
	b.SetFail(func(r *http.Request) (int, string) {
		if strings.HasSuffix(r.URL.Path, "/bad") {
			return 422, ""
		}
		return 0, ""
	})
	_, res, err := Copy(context.Background(), cl(a), cl(b), []string{"Patient"}, ImportOptions{})
	if err != nil || res.Written != 1 || res.Failed != 1 || len(res.Rejections) != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	b.SetFail(func(*http.Request) (int, string) { return 503, "" })
	c := cl(b)
	c.MaxRetries = 0
	if _, _, err := Copy(context.Background(), cl(a), c, []string{"Patient"}, ImportOptions{}); err == nil {
		t.Fatal("want outage error")
	}
}
