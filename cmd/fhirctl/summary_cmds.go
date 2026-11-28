package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/runsummary"
	"github.com/Nirmitee-tech/fhirctl/internal/transfer"
)

// runInfo is what a command knows at the end of a run.
type runInfo struct {
	command  string // export, import or protect
	dir      string // folder the summary describes and is written into
	file     string // runsummary.FileName or runsummary.ImportFileName
	from, to string // server URLs; credentials are stripped before writing
	keyPath  string // optional audit key; when set the summary is signed
	start    time.Time
	counts   map[string]int
	result   transfer.ImportResult
}

// writeRunSummary hashes the files in ri.dir and writes the summary there.
// Copy does not call it: copy writes nothing to disk, so it has no files to
// hash, and writing into the current folder would surprise people.
func writeRunSummary(out io.Writer, ri runInfo) error {
	files, err := runsummary.HashDir(ri.dir)
	if err != nil {
		return fmt.Errorf("run summary: %w", err)
	}
	s := &runsummary.Summary{
		SchemaVersion: runsummary.SchemaVersion,
		ToolVersion:   version,
		Command:       ri.command,
		Started:       ri.start.UTC(),
		Ended:         time.Now().UTC(),
		Source:        runsummary.CleanURL(ri.from),
		Target:        runsummary.CleanURL(ri.to),
		Counts:        map[string]int64{},
		Written:       ri.result.Written,
		Skipped:       ri.result.Skipped,
		Rejected:      ri.result.Failed,
		BadLines:      ri.result.BadJSON,
		Files:         files,
	}
	for t, n := range ri.counts {
		s.Counts[t] = int64(n)
	}
	if ri.keyPath != "" {
		// Same loader as the audit log, so tenant paths and keystore:NAME work.
		key, err := loadAuditKey(getenv, ri.keyPath)
		if err != nil {
			return err
		}
		if err := s.Sign(key); err != nil {
			return err
		}
	}
	p := filepath.Join(ri.dir, ri.file)
	if err := runsummary.Write(p, s); err != nil {
		return fmt.Errorf("run summary: %w", err)
	}
	state := "unsigned"
	if s.Signature != "" {
		state = "signed"
	}
	fmt.Fprintf(out, "Run summary (%s): %s\n", state, p)
	return nil
}

// cmdVerifySummary checks a summary's signature and the files next to it.
// DIR may be the folder or the summary file itself.
func cmdVerifySummary(args []string, out io.Writer) error {
	if len(args) != 2 {
		return errors.New("verify-summary needs a folder and a .pub file: fhirctl verify-summary DIR PUB")
	}
	path := args[0]
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		path = filepath.Join(args[0], runsummary.FileName)
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			path = filepath.Join(args[0], runsummary.ImportFileName)
		}
	}
	pub, err := runsummary.LoadPublicKey(args[1])
	if err != nil {
		return err
	}
	r, err := runsummary.Verify(path, pub)
	if err != nil {
		return err
	}
	if r.OK() {
		fmt.Fprintf(out, "OK: signature valid and every file matches %s.\n", filepath.Base(path))
		return nil
	}
	fmt.Fprintf(out, "The signature is valid, but the files differ from %s:\n", filepath.Base(path))
	for _, x := range []struct {
		label string
		names []string
	}{{"changed", r.Changed}, {"missing", r.Missing}, {"extra", r.Extra}} {
		for _, n := range x.names {
			fmt.Fprintf(out, "  %-8s %s\n", x.label, n)
		}
	}
	return errFound
}

// Names of the summary files, kept here so the command files need no new import.
const (
	runsummaryFile    = runsummary.FileName
	importSummaryFile = runsummary.ImportFileName
)

// checkSummaryKey fails early on a bad key, before a long run.
func checkSummaryKey(path string) error {
	if path == "" {
		return nil
	}
	_, err := loadAuditKey(getenv, path)
	return err
}
