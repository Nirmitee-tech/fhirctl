package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/seed"
	"github.com/Nirmitee-tech/fhirctl/internal/transfer"
)

func cmdSeed(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("seed", flag.ContinueOnError)
	n := fs.Int("patients", 100, "number of synthetic patients")
	s := fs.Uint64("seed", 1, "random seed; the same seed gives byte-identical output")
	dir := fs.String("out", "", "folder to write Patient.ndjson and the other files to")
	to := fs.String("to", "", "FHIR server base URL to load the data into")
	notes := fs.Bool("notes", false, "add free-text notes that carry each patient's own name and phone, for testing protect")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("seed takes no folder argument. Use --out DIR, got %q", fs.Arg(0))
	}
	if *dir == "" && *to == "" {
		return errors.New("seed needs --out DIR, --to URL, or both")
	}
	if *n < 1 {
		return errors.New("--patients must be at least 1")
	}
	o := seed.Options{Patients: *n, Seed: *s, Notes: *notes}
	if *dir != "" {
		counts, err := seed.WriteDir(o, *dir)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Wrote %s to %s.\n", countLine(counts), *dir)
	}
	if *to != "" {
		c, err := clientFor(*to, "TO")
		if err != nil {
			return err
		}
		tmp, err := os.MkdirTemp("", "fhirctl-seed-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		if _, err := seed.WriteDir(o, tmp); err != nil {
			return err
		}
		ctx, stop := signalContext()
		defer stop()
		start := time.Now()
		r, err := transfer.Import(ctx, c, tmp, transfer.ImportOptions{})
		printImport(out, r, start)
		if err == nil && r.Failed > 0 {
			return fmt.Errorf("the server rejected %d synthetic records", r.Failed)
		}
		if err != nil {
			return err
		}
	}
	fmt.Fprintln(out, "This data is synthetic and not clinically realistic.")
	return nil
}

func countLine(counts map[string]int) string {
	var parts []string
	for _, t := range seed.Types {
		parts = append(parts, fmt.Sprintf("%d %s", counts[t], t))
	}
	return strings.Join(parts, ", ")
}
