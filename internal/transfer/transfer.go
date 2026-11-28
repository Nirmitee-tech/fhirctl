// Package transfer exports, imports and copies FHIR data with parallel workers,
// resume after a stop, and optional signed audit records.
package transfer

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/audit"
	"github.com/Nirmitee-tech/fhirctl/internal/checkpoint"
	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
	"github.com/Nirmitee-tech/fhirctl/internal/ndjson"
)

// Progress is called after each record. It must be fast.
type Progress func(file string, done int64)

// Export writes one NDJSON file per type into dir and returns counts per type.
func Export(ctx context.Context, c *fhir.Client, types []string, dir string, log *audit.Writer) (map[string]int, error) {
	return ExportWith(ctx, c, types, dir, ExportOptions{Audit: log})
}

// ExportOptions controls ExportWith.
type ExportOptions struct {
	Audit *audit.Writer
	// Params, when set, gives extra search parameters for a type, for example
	// _lastUpdated for an incremental export. It may return nil.
	Params func(resourceType string) url.Values
	// TypeDone, when set, runs after a type was fully written and its file
	// closed without error. serverTime is the server's clock at the first page
	// (zero when the server sent none). An error stops the export.
	TypeDone func(resourceType string, count int, serverTime time.Time) error
}

// ExportWith is Export with options.
func ExportWith(ctx context.Context, c *fhir.Client, types []string, dir string, opt ExportOptions) (map[string]int, error) {
	log := opt.Audit
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, t := range types {
		path := filepath.Join(dir, t+".ndjson")
		f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return counts, err
		}
		w := bufio.NewWriterSize(f, 1<<20)
		var line bytes.Buffer
		var params url.Values
		if opt.Params != nil {
			params = opt.Params(t)
		}
		n, serverTime, err := c.SearchWithTime(ctx, t, params, func(raw json.RawMessage) error {
			// Servers may pretty-print. NDJSON needs one resource per line.
			line.Reset()
			if err := json.Compact(&line, raw); err != nil {
				return err
			}
			line.WriteByte('\n')
			_, err := w.Write(line.Bytes())
			return err
		})
		if ferr := w.Flush(); err == nil {
			err = ferr
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		counts[t] = n
		if err != nil {
			return counts, fmt.Errorf("export %s: %w", t, err)
		}
		if log != nil {
			if _, err := log.Append("cli", "export", map[string]string{"type": t, "count": fmt.Sprint(n), "server": c.Base}); err != nil {
				return counts, err
			}
		}
		if opt.TypeDone != nil {
			if err := opt.TypeDone(t, n, serverTime); err != nil {
				return counts, err
			}
		}
	}
	return counts, nil
}

// ImportOptions controls an import.
type ImportOptions struct {
	Workers    int
	Checkpoint string // path; empty disables resume
	SaveEvery  int    // records between checkpoint saves
	Audit      *audit.Writer
	Progress   Progress
	// RetryRejected sends lines that the server refused in an earlier run again,
	// for example after the referenced resources were loaded.
	RetryRejected bool
}

// ImportResult summarizes an import.
type ImportResult struct {
	Written int64
	Skipped int64 // already done in an earlier run
	Failed  int64 // rejected by the server; see the .errors.ndjson file
	BadJSON int64
	// Rejections holds the server's reasons for Copy, which has no errors file.
	// It can hold record ids, so print it only to the operator.
	Rejections []string
}

type job struct {
	line int64
	raw  []byte
}

// tracker records finished lines and keeps the contiguous watermark.
type tracker struct {
	mu    sync.Mutex
	done  int64
	ahead map[int64]bool
}

func (t *tracker) finish(line int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if line <= t.done {
		return
	}
	t.ahead[line] = true
	for t.ahead[t.done+1] {
		delete(t.ahead, t.done+1)
		t.done++
	}
}

func (t *tracker) snapshot() (int64, []int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a := make([]int64, 0, len(t.ahead))
	for l := range t.ahead {
		a = append(a, l)
	}
	sort.Slice(a, func(i, j int) bool { return a[i] < a[j] })
	return t.done, a
}

// loadOrder puts resources that others point to first, so servers that check
// references on write accept the later files. Types not listed load in the middle.
var loadOrder = map[string]int{
	"Organization": 0, "Location": 1, "Practitioner": 2, "PractitionerRole": 3,
	"Patient": 4, "RelatedPerson": 5, "Group": 6, "Device": 7, "Medication": 8,
	"Coverage": 9, "Encounter": 10, "EpisodeOfCare": 11,
	"Provenance": 90, "AuditEvent": 91,
}

func loadRank(path string) int {
	t := strings.TrimSuffix(filepath.Base(path), ".ndjson")
	if r, ok := loadOrder[t]; ok {
		return r
	}
	return 50
}

// Import loads every *.ndjson file in dir into the server, referenced types first.
func Import(ctx context.Context, c *fhir.Client, dir string, opt ImportOptions) (ImportResult, error) {
	if opt.Workers <= 0 {
		opt.Workers = 8
	}
	if opt.SaveEvery <= 0 {
		opt.SaveEvery = 500
	}
	var res ImportResult
	files, err := filepath.Glob(filepath.Join(dir, "*.ndjson"))
	if err != nil {
		return res, err
	}
	var kept []string
	for _, f := range files {
		if !strings.HasSuffix(f, ".errors.ndjson") {
			kept = append(kept, f)
		}
	}
	sort.SliceStable(kept, func(i, j int) bool {
		ri, rj := loadRank(kept[i]), loadRank(kept[j])
		if ri != rj {
			return ri < rj
		}
		return kept[i] < kept[j]
	})
	state := &checkpoint.State{Done: map[string]int64{}, Ahead: map[string][]int64{}}
	if opt.Checkpoint != "" {
		if state, err = checkpoint.Load(opt.Checkpoint); err != nil {
			return res, fmt.Errorf("checkpoint: %w", err)
		}
	}
	for _, f := range kept {
		r, err := importFile(ctx, c, f, state, opt)
		res.Written += r.Written
		res.Skipped += r.Skipped
		res.Failed += r.Failed
		res.BadJSON += r.BadJSON
		if err != nil {
			return res, err
		}
	}
	if opt.Audit != nil {
		if _, err := opt.Audit.Append("cli", "import", map[string]string{
			"server": c.Base, "written": fmt.Sprint(res.Written), "skipped": fmt.Sprint(res.Skipped),
			"failed": fmt.Sprint(res.Failed), "badJSON": fmt.Sprint(res.BadJSON),
		}); err != nil {
			return res, err
		}
	}
	return res, nil
}

func importFile(ctx context.Context, c *fhir.Client, path string, state *checkpoint.State, opt ImportOptions) (ImportResult, error) {
	var res ImportResult
	key := filepath.Base(path)
	startDone := state.Done[key] // read once; workers update state later
	tr := &tracker{done: startDone, ahead: map[int64]bool{}}
	already := map[int64]bool{}
	for _, l := range state.Ahead[key] {
		already[l] = true
	}
	retry := map[int64]bool{}
	var rejMu sync.Mutex
	rejected := map[int64]bool{}
	for _, l := range state.Rejected[key] {
		if opt.RetryRejected {
			retry[l] = true
		} else {
			rejected[l] = true
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return res, err
	}
	defer f.Close()

	var errMu sync.Mutex
	var errFile *os.File
	writeErr := func(line int64, raw []byte, msg string) error {
		errMu.Lock()
		defer errMu.Unlock()
		if errFile == nil {
			ef, err := os.OpenFile(strings.TrimSuffix(path, ".ndjson")+".errors.ndjson", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			errFile = ef
		}
		b, _ := json.Marshal(map[string]any{"line": line, "error": msg, "resource": json.RawMessage(raw)})
		_, err := errFile.Write(append(b, '\n'))
		return err
	}
	defer func() {
		if errFile != nil {
			errFile.Close()
		}
	}()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan job, opt.Workers*4)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	var sinceSave int
	var saveMu sync.Mutex
	save := func() error {
		if opt.Checkpoint == "" {
			return nil
		}
		// One save at a time: the state maps are shared by all workers.
		saveMu.Lock()
		defer saveMu.Unlock()
		d, a := tr.snapshot()
		state.Done[key], state.Ahead[key] = d, a
		rejMu.Lock()
		r := make([]int64, 0, len(rejected))
		for l := range rejected {
			r = append(r, l)
		}
		rejMu.Unlock()
		sort.Slice(r, func(i, j int) bool { return r[i] < r[j] })
		if state.Rejected == nil {
			state.Rejected = map[string][]int64{}
		}
		state.Rejected[key] = r
		return checkpoint.Save(opt.Checkpoint, state)
	}
	fail := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
		cancel()
	}
	for i := 0; i < opt.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				err := c.Put(ctx, j.raw)
				var se *fhir.StatusError
				switch {
				case err == nil:
					mu.Lock()
					res.Written++
					mu.Unlock()
				case errors.Is(err, fhir.ErrNoID) || (errors.As(err, &se) && se.Status >= 400 && se.Status < 500):
					// The server (or our own check) rejected this record. Log it and keep going.
					if werr := writeErr(j.line, j.raw, err.Error()); werr != nil {
						fail(werr)
						continue
					}
					mu.Lock()
					res.Failed++
					mu.Unlock()
					rejMu.Lock()
					rejected[j.line] = true
					rejMu.Unlock()
				case ctx.Err() != nil:
					continue // stopping; leave this line unfinished
				default:
					fail(err)
					continue
				}
				tr.finish(j.line)
				mu.Lock()
				sinceSave++
				doSave := sinceSave >= opt.SaveEvery
				if doSave {
					sinceSave = 0
				}
				mu.Unlock()
				if doSave {
					if err := save(); err != nil {
						fail(err)
					}
				}
				if opt.Progress != nil {
					d, _ := tr.snapshot()
					opt.Progress(key, d)
				}
			}
		}()
	}

	_, rerr := ndjson.Read(f, func(line int, raw []byte) error {
		l := int64(line)
		if (l <= startDone || already[l]) && !retry[l] {
			res.Skipped++
			tr.finish(l)
			return nil
		}
		cp := make([]byte, len(raw))
		copy(cp, raw)
		select {
		case jobs <- job{l, cp}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}, func(e *ndjson.LineError) {
		_ = writeErr(int64(e.Line), nil, e.Error())
		res.BadJSON++
		tr.finish(int64(e.Line))
	})
	// Blank lines are skipped by the reader. Mark them finished so the watermark can pass them.
	close(jobs)
	wg.Wait()
	if err := markBlankLines(path, tr); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := save(); err != nil && firstErr == nil {
		firstErr = err
	}
	if firstErr != nil {
		return res, firstErr
	}
	if rerr != nil && !errors.Is(rerr, context.Canceled) {
		return res, rerr
	}
	return res, ctx.Err()
}

// markBlankLines finishes blank lines so the checkpoint watermark is not stuck on them.
func markBlankLines(path string, tr *tracker) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), ndjson.MaxLine)
	var line int64
	for sc.Scan() {
		line++
		if len(strings.TrimSpace(sc.Text())) == 0 {
			tr.finish(line)
		}
	}
	return sc.Err()
}

// Copy streams resources from one server to another. Nothing is written to
// disk, so no patient data is left behind. Types load in dependency order, and
// each type finishes before the next starts. A stopped copy starts again from
// the beginning; PUT by id makes the repeat safe. For resume, use Export then Import.
// Records the target refuses are counted in Failed and listed in the returned errors.
func Copy(ctx context.Context, from, to *fhir.Client, types []string, opt ImportOptions) (map[string]int, ImportResult, error) {
	if opt.Workers <= 0 {
		opt.Workers = 8
	}
	ordered := append([]string(nil), types...)
	sort.SliceStable(ordered, func(i, j int) bool { return loadRank(ordered[i]+".ndjson") < loadRank(ordered[j]+".ndjson") })
	counts := map[string]int{}
	var res ImportResult
	var mu sync.Mutex
	for _, t := range ordered {
		cctx, cancel := context.WithCancel(ctx)
		jobs := make(chan []byte, opt.Workers*4)
		var wg sync.WaitGroup
		var firstErr error
		for i := 0; i < opt.Workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for raw := range jobs {
					err := to.Put(cctx, raw)
					var se *fhir.StatusError
					mu.Lock()
					switch {
					case err == nil:
						res.Written++
					case errors.Is(err, fhir.ErrNoID) || (errors.As(err, &se) && se.Status >= 400 && se.Status < 500):
						res.Failed++
						res.Rejections = append(res.Rejections, err.Error())
					case cctx.Err() != nil:
					default:
						if firstErr == nil {
							firstErr = err
						}
						cancel()
					}
					mu.Unlock()
				}
			}()
		}
		n, serr := from.Search(cctx, t, nil, func(raw json.RawMessage) error {
			cp := append([]byte(nil), raw...)
			select {
			case jobs <- cp:
				return nil
			case <-cctx.Done():
				return cctx.Err()
			}
		})
		close(jobs)
		wg.Wait()
		cancel()
		counts[t] = n
		if firstErr != nil {
			return counts, res, fmt.Errorf("copy %s: %w", t, firstErr)
		}
		if serr != nil {
			return counts, res, fmt.Errorf("copy %s: %w", t, serr)
		}
	}
	if opt.Audit != nil {
		if _, err := opt.Audit.Append("cli", "copy", map[string]string{
			"from": from.Base, "to": to.Base, "written": fmt.Sprint(res.Written), "failed": fmt.Sprint(res.Failed),
		}); err != nil {
			return counts, res, err
		}
	}
	return counts, res, nil
}

// Elapsed is a helper for CLI messages.
func Elapsed(start time.Time) string { return time.Since(start).Round(time.Millisecond).String() }
