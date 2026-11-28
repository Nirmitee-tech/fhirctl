package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/labels"
	"github.com/Nirmitee-tech/fhirctl/internal/mask"
	"github.com/Nirmitee-tech/fhirctl/internal/ndjson"
	"github.com/Nirmitee-tech/fhirctl/internal/scrub"
	"github.com/Nirmitee-tech/fhirctl/internal/tenant"
)

// protectReport holds counts only. It must never hold patient data.
type protectReport struct {
	Resources    int            `json:"resources"`
	Released     int            `json:"released"`
	Labels       labels.Counts  `json:"labels"`
	Removed      map[string]int `json:"removedByType"`
	NoPatient    int            `json:"resourcesWithoutPatientLink"`
	DroppedFiles int            `json:"droppedAttachments"`
	BadLines     int            `json:"badLines"`
	Notice       string         `json:"notice"`
	byType       map[string]int // released resources per type, for the run summary
}

func cmdProtect(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("protect", flag.ContinueOnError)
	allow := fs.String("allow-labels", "", "comma-separated sensitivity labels to release, for example PSY,HIV. Default: none")
	keepStructured := fs.Bool("keep-structured", false, "keep name, telecom, address, birthDate, identifier, photo, contact and narrative text unchanged (they are masked by default)")
	dates := fs.String("dates", "replace", "dates in free text: replace (write [DATE]) or shift")
	shift := fs.Int("shift-days", 0, "days to move dates by, with --dates shift")
	akey := fs.String("audit-key", "", "audit signing key file; signs run-summary.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return errors.New("protect needs an input folder and an output folder: fhirctl protect IN OUT")
	}
	in, outDir := fs.Arg(0), fs.Arg(1)
	if err := inTenant(tenant.DataDir, &in, &outDir); err != nil {
		return err
	}
	start := time.Now()
	if err := checkSummaryKey(*akey); err != nil {
		return err
	}
	if abs1, _ := filepath.Abs(in); abs1 == mustAbs(outDir) {
		return errors.New("the output folder must differ from the input folder")
	}
	var allowList []string
	for _, a := range strings.Split(*allow, ",") {
		if a = strings.TrimSpace(a); a != "" {
			allowList = append(allowList, a)
		}
	}
	pol, err := labels.NewPolicy(allowList...)
	if err != nil {
		return err
	}
	sc := &scrub.Scrubber{Known: scrub.NewKnown()}
	switch *dates {
	case "replace":
	case "shift":
		if *shift == 0 {
			return errors.New("--dates shift needs a non-zero --shift-days")
		}
		sc.Dates, sc.ShiftDays = scrub.DatesShift, *shift
	default:
		return fmt.Errorf("--dates must be replace or shift, not %q", *dates)
	}
	// Pass 1: learn each patient's own names, phones and other values.
	if f, err := os.Open(filepath.Join(in, "Patient.ndjson")); err == nil {
		_, err = ndjson.Read(f, func(_ int, raw []byte) error { return sc.Known.AddPatient(raw) }, nil)
		f.Close()
		if err != nil {
			return fmt.Errorf("reading patients: %w", err)
		}
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	files, err := filepath.Glob(filepath.Join(in, "*.ndjson"))
	if err != nil {
		return err
	}
	rep := protectReport{Removed: map[string]int{}, byType: map[string]int{},
		Notice: "Scrubbing removes known and pattern-matched identifiers. It is not HIPAA Safe Harbor de-identification. Review output before sharing."}
	var sum labels.Summary
	for _, p := range files {
		if strings.HasSuffix(p, ".errors.ndjson") {
			continue
		}
		if err := protectFile(p, filepath.Join(outDir, filepath.Base(p)), *keepStructured, pol, sc, &sum, &rep); err != nil {
			return err
		}
	}
	rep.Labels = sum.Counts()
	b, _ := json.MarshalIndent(rep, "", "  ")
	if err := os.WriteFile(filepath.Join(outDir, "protect-report.json"), b, 0o600); err != nil {
		return err
	}
	total := 0
	for _, n := range rep.Removed {
		total += n
	}
	fmt.Fprintf(out, "Checked %d resources. Released %d, withheld %d because of sensitivity labels.\n", rep.Resources, rep.Released, rep.Labels.Withheld)
	fmt.Fprintf(out, "Removed %d identifiers from free text. Report: %s\n", total, filepath.Join(outDir, "protect-report.json"))
	fmt.Fprintln(out, "This is not HIPAA Safe Harbor de-identification. Review the output before you share it.")
	return writeRunSummary(out, runInfo{command: "protect", dir: outDir, file: runsummaryFile, keyPath: *akey, start: start, counts: rep.byType})
}

func mustAbs(p string) string { a, _ := filepath.Abs(p); return a }

func protectFile(src, dst string, keepStructured bool, pol *labels.Policy, sc *scrub.Scrubber, sum *labels.Summary, rep *protectReport) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	o, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(o, 1<<20)
	_, err = ndjson.Read(f, func(_ int, raw []byte) error {
		rep.Resources++
		r := pol.Release(raw)
		sum.Add(r)
		if !r.Released {
			return nil
		}
		res := r.Resource
		if !keepStructured {
			m, err := mask.Resource(res)
			if err != nil {
				return err
			}
			res = m
		}
		clean, sr, err := sc.Resource(res)
		if err != nil {
			return err
		}
		for k, n := range sr.Counts {
			rep.Removed[k] += n
		}
		if sr.NoPatient {
			rep.NoPatient++
		}
		rep.DroppedFiles += sr.DroppedAttachments
		rep.Released++
		rep.byType[strings.TrimSuffix(filepath.Base(dst), ".ndjson")]++
		if _, err := w.Write(clean); err != nil {
			return err
		}
		return w.WriteByte('\n')
	}, func(*ndjson.LineError) { rep.BadLines++ })
	if ferr := w.Flush(); err == nil {
		err = ferr
	}
	if cerr := o.Close(); err == nil {
		err = cerr
	}
	return err
}
