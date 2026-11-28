package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Nirmitee-tech/fhirctl/internal/flatten"
)

func cmdFlatten(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("flatten", flag.ContinueOnError)
	format := fs.String("format", "csv", "output format. Only csv is supported")
	// Accept flags before or after the two folders.
	var pos []string
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(pos) != 2 {
		return errors.New("flatten needs an input folder and an output folder: fhirctl flatten IN OUT --format csv")
	}
	if *format != "csv" {
		return fmt.Errorf("--format %q is not supported. Use --format csv", *format)
	}
	in, outDir := pos[0], pos[1]
	if mustAbs(in) == mustAbs(outDir) {
		return errors.New("the output folder must differ from the input folder")
	}
	res, err := flatten.Dir(in, outDir)
	for _, t := range flatten.Types() {
		fmt.Fprintf(out, "%-22s %d rows -> %s\n", t, res.Rows[t], filepath.Join(outDir, t+".csv"))
	}
	if len(res.Skipped) > 0 {
		var s []string
		for t, n := range res.Skipped {
			if t == "" {
				t = "(no resourceType)"
			}
			s = append(s, fmt.Sprintf("%s %d", t, n))
		}
		sort.Strings(s)
		fmt.Fprintf(out, "Skipped types with no CSV columns: %s.\n", strings.Join(s, ", "))
	}
	if res.BadLines > 0 {
		fmt.Fprintf(out, "Skipped %d lines that were not FHIR JSON.\n", res.BadLines)
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "The CSV files hold patient data unless the input was protected first. Keep them as safe as the NDJSON.")
	return nil
}
