//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/checkpoint"
	"github.com/Nirmitee-tech/fhirctl/internal/diff"
	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
	"github.com/Nirmitee-tech/fhirctl/internal/transfer"
)

const (
	nPatients = 200
	obsPer    = 10 // 2,000 Observations
	types     = "Patient,Observation"
)

// TestHAPI runs the scenarios in order. They share two servers, so later steps
// depend on earlier ones (copy needs the import, resume counts on top of the copy).
func TestHAPI(t *testing.T) {
	needServers(t)
	root := t.TempDir()
	src := genData(t, filepath.Join(root, "source"), "s", nPatients, obsPer, 1)
	ctx := context.Background()
	a, b := fhir.New(serverA, nil), fhir.New(serverB, nil)
	var timings []string
	record := func(what string, n int, d time.Duration) {
		line := fmt.Sprintf("%-34s %5d records in %8s = %6.0f records/s", what, n, d.Round(time.Millisecond), float64(n)/d.Seconds())
		timings = append(timings, line)
		t.Log(line)
	}
	defer func() {
		fmt.Println("\nTimings against", hapiImage)
		for _, l := range timings {
			fmt.Println("  " + l)
		}
	}()

	step(t, "1 import into A, export from A, diff against source", func(t *testing.T) {
		start := time.Now()
		out := mustRun(t, "import", "--to", serverA, src.Dir)
		record("import (binary, 8 workers) into A", src.Total(), time.Since(start))
		w := importCounts(t, out)
		if w.written != src.Total() || w.rejected != 0 || w.bad != 0 {
			t.Fatalf("want %d written and none rejected:\n%s", src.Total(), out)
		}
		wantCount(t, serverA, "Patient", src.Patients)
		wantCount(t, serverA, "Observation", src.Observations)

		expBin := filepath.Join(root, "exportA-bin")
		start = time.Now()
		mustRun(t, "export", "--from", serverA, "--types", types, "--out", expBin)
		record("export (binary) from A", src.Total(), time.Since(start))
		mustRun(t, "diff", src.Dir, expBin) // exit 0 means equal

		expLib := filepath.Join(root, "exportA")
		start = time.Now()
		counts, err := transfer.Export(ctx, a, strings.Split(types, ","), expLib, nil)
		record("export (library) from A", src.Total(), time.Since(start))
		if err != nil || counts["Patient"] != src.Patients || counts["Observation"] != src.Observations {
			t.Fatalf("library export: %v %v", counts, err)
		}
		wantEqual(t, src.Dir, expLib)
		noDuplicates(t, expLib, src.Total())
	})

	step(t, "3 re-running the import writes 0 records", func(t *testing.T) {
		out := mustRun(t, "import", "--to", serverA, src.Dir)
		w := importCounts(t, out)
		if w.written != 0 || w.skipped != src.Total() {
			t.Fatalf("want written 0, skipped %d:\n%s", src.Total(), out)
		}
		wantCount(t, serverA, "Patient", src.Patients)
		wantCount(t, serverA, "Observation", src.Observations)
	})

	step(t, "5 validate on the export finds 0 problems", func(t *testing.T) {
		out := mustRun(t, "validate", filepath.Join(root, "exportA"))
		want := fmt.Sprintf("Checked %d resources, 0 with problems.", src.Total())
		if !strings.Contains(out, want) {
			t.Fatalf("want %q in:\n%s", want, out)
		}
	})

	step(t, "2 copy A to B, export from B, diff", func(t *testing.T) {
		start := time.Now()
		out := mustRun(t, "copy", "--from", serverA, "--to", serverB, "--types", types)
		record("copy (binary) A to B", src.Total(), time.Since(start))
		if want := fmt.Sprintf("Written %d, rejected 0", src.Total()); !strings.Contains(out, want) || !strings.Contains(out, "Nothing was written to disk") {
			t.Fatalf("want %q in copy output:\n%s", want, out)
		}
		expB := filepath.Join(root, "exportB")
		if _, err := transfer.Export(ctx, b, strings.Split(types, ","), expB, nil); err != nil {
			t.Fatal(err)
		}
		wantEqual(t, src.Dir, expB)
		mustRun(t, "diff", src.Dir, expB)
		noDuplicates(t, expB, src.Total())
	})

	step(t, "4 SIGKILL the import midway, then resume", func(t *testing.T) {
		// A second data set with its own ids, on top of what B already holds.
		kill := genData(t, filepath.Join(root, "kill"), "k", nPatients, obsPer, 2)
		ckpt := filepath.Join(kill.Dir, ".fhirctl-checkpoint.json")
		cmd := exec.Command(bin, "import", "--to", serverB, "--workers", "4", kill.Dir)
		var outBuf bytes.Buffer
		cmd.Stdout, cmd.Stderr = &outBuf, &outBuf
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		var doneAtKill int64
		deadline := time.After(2 * time.Minute)
	poll:
		for {
			select {
			case err := <-exited:
				t.Fatalf("import finished (%v) before the checkpoint showed progress, so it was not stopped midway:\n%s", err, outBuf.String())
			case <-deadline:
				_ = cmd.Process.Kill()
				t.Fatal("checkpoint showed no progress within 2 minutes")
			case <-time.After(10 * time.Millisecond):
				if n := checkpointDone(ckpt); n > 0 {
					doneAtKill = n
					if err := cmd.Process.Kill(); err != nil { // SIGKILL on Unix
						t.Fatal(err)
					}
					<-exited
					break poll
				}
			}
		}
		if doneAtKill >= int64(kill.Total()) {
			t.Fatalf("checkpoint already at %d of %d when killed", doneAtKill, kill.Total())
		}
		t.Logf("killed with %d of %d lines recorded in the checkpoint", doneAtKill, kill.Total())

		ob, _ := exec.Command(bin, "import", "--to", serverB, kill.Dir).CombinedOutput()
		out := string(ob)
		w := importCounts(t, out)
		if w.rejected != 0 || w.bad != 0 || w.skipped < int(doneAtKill) || w.written+w.skipped != kill.Total() {
			// Show the server's reasons so a failure can be diagnosed from the CI log.
			errs, _ := filepath.Glob(filepath.Join(kill.Dir, "*.errors.ndjson"))
			for _, e := range errs {
				b, _ := os.ReadFile(e)
				t.Logf("%s:\n%s", filepath.Base(e), b)
			}
			t.Fatalf("resume after %d done:\n%s", doneAtKill, out)
		}
		t.Logf("resume: %s", strings.TrimSpace(out))
		wantCount(t, serverB, "Patient", src.Patients+kill.Patients)
		wantCount(t, serverB, "Observation", src.Observations+kill.Observations)

		all := filepath.Join(root, "exportB-after-resume")
		mustRun(t, "export", "--from", serverB, "--types", types, "--out", all)
		noDuplicates(t, all, src.Total()+kill.Total())
	})

	step(t, "6 a resource HAPI rejects lands in the errors file with HAPI's message", func(t *testing.T) {
		for _, via := range []string{"library", "binary"} {
			dir := filepath.Join(root, "reject-"+via)
			os.MkdirAll(dir, 0o700)
			good := fmt.Sprintf(`{"resourceType":"Observation","id":"rej-%s-ok","status":"final","code":{"text":"Heart rate"}}`, via)
			bad := fmt.Sprintf(`{"resourceType":"Observation","id":"rej-%s-bad","status":"not-a-status","code":{"text":"Heart rate"}}`, via)
			if err := os.WriteFile(filepath.Join(dir, "Observation.ndjson"), []byte(good+"\n"+bad+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if via == "library" {
				res, err := transfer.Import(ctx, b, dir, transfer.ImportOptions{Workers: 2})
				if err != nil || res.Written != 1 || res.Failed != 1 {
					t.Fatalf("library import: %+v %v", res, err)
				}
			} else {
				// A rejected record makes import exit 1 and say how to retry.
				outb, err := exec.Command(bin, "import", "--to", serverB, dir).CombinedOutput()
				out := string(outb)
				if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 || !strings.Contains(out, "--retry-rejected") {
					t.Fatalf("binary import should exit 1 with a retry hint: %v\n%s", err, out)
				}
				if w := importCounts(t, out); w.written != 1 || w.rejected != 1 {
					t.Fatalf("binary import:\n%s", out)
				}
			}
			data, err := os.ReadFile(filepath.Join(dir, "Observation.errors.ndjson"))
			if err != nil {
				t.Fatal(err)
			}
			var e struct {
				Line     int             `json:"line"`
				Error    string          `json:"error"`
				Resource json.RawMessage `json:"resource"`
			}
			if err := json.Unmarshal(bytes.TrimSpace(data), &e); err != nil {
				t.Fatalf("errors file is not one JSON line: %v\n%s", err, data)
			}
			// HAPI's own code and wording, passed through from its OperationOutcome.
			if e.Line != 2 || !strings.Contains(e.Error, "status 400") || !strings.Contains(e.Error, "HAPI-1821") ||
				!strings.Contains(e.Error, "Unknown ObservationStatus code 'not-a-status'") || !bytes.Contains(e.Resource, []byte("rej-"+via+"-bad")) {
				t.Fatalf("errors file entry: %s", data)
			}
			t.Logf("%s: %s", via, e.Error)
		}
	})
}

// step runs a subtest and stops the whole sequence if it fails.
func step(t *testing.T, name string, fn func(t *testing.T)) {
	t.Helper()
	if !t.Run(name, fn) {
		t.FailNow()
	}
}

func mustRun(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command(bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fhirctl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

type importLine struct{ written, skipped, rejected, bad int }

var importRe = regexp.MustCompile(`Written (\d+), skipped (\d+) \(done earlier\), rejected (\d+), bad lines (\d+)`)

func importCounts(t *testing.T, out string) importLine {
	t.Helper()
	m := importRe.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no import summary in:\n%s", out)
	}
	n := func(s string) int { v, _ := strconv.Atoi(s); return v }
	return importLine{n(m[1]), n(m[2]), n(m[3]), n(m[4])}
}

// wantCount asks the server for the total with _summary=count.
func wantCount(t *testing.T, base, typ string, want int) {
	t.Helper()
	resp, err := http.Get(base + "/" + typ + "?_summary=count")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var bundle struct {
		Total *int `json:"total"`
	}
	if err := json.Unmarshal(body, &bundle); err != nil || bundle.Total == nil {
		t.Fatalf("count %s: %v %s", typ, err, body)
	}
	if *bundle.Total != want {
		t.Fatalf("%s count on %s: got %d, want %d", typ, base, *bundle.Total, want)
	}
}

func wantEqual(t *testing.T, a, b string) {
	t.Helper()
	r, err := diff.Dirs(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Equal() || r.BadLines != 0 {
		t.Fatalf("diff %s %s: same %d, missing %v, extra %v, changed %v, bad %d",
			a, b, r.Same, head(r.Missing), head(r.Extra), head(r.Changed), r.BadLines)
	}
}

func head(k []diff.Key) []diff.Key {
	if len(k) > 5 {
		return k[:5]
	}
	return k
}

// noDuplicates checks that every exported line has a distinct type and id.
// diff alone would not catch a duplicate, because it keys resources by id.
func noDuplicates(t *testing.T, dir string, want int) {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(dir, "*.ndjson"))
	seen := map[string]int{}
	lines := 0
	for _, p := range files {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			var h struct{ ResourceType, ID string }
			if err := json.Unmarshal(sc.Bytes(), &h); err != nil {
				t.Fatal(err)
			}
			seen[h.ResourceType+"/"+h.ID]++
			lines++
		}
		f.Close()
	}
	if lines != want || len(seen) != want {
		t.Fatalf("%s: %d lines, %d distinct resources, want %d of each", dir, lines, len(seen), want)
	}
}

// checkpointDone sums the finished lines in a checkpoint file; 0 if none yet.
func checkpointDone(path string) int64 {
	s, err := checkpoint.Load(path)
	if err != nil {
		return 0 // not written yet
	}
	var n int64
	for _, d := range s.Done {
		n += d
	}
	for _, a := range s.Ahead {
		n += int64(len(a))
	}
	return n
}
