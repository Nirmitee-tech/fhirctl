package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/audit"
	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
	"github.com/Nirmitee-tech/fhirctl/internal/transfer"
)

// exportSince runs an export, adds _lastUpdated=ge for --since, and records the
// server time per type in the state file after each type succeeds.
// since is "", "last", or a time or date.
func exportSince(ctx context.Context, c *fhir.Client, typeList []string, dir string, log *audit.Writer, since string, out io.Writer) (map[string]int, error) {
	fixed := ""
	if since != "" && since != "last" {
		v, err := transfer.ParseSince(since)
		if err != nil {
			return nil, err
		}
		fixed = v
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	st, err := transfer.LoadExportState(dir)
	if err != nil {
		return nil, err
	}
	if since != "" {
		// The files are about to hold only changed records. An old import
		// checkpoint for this folder would skip their lines, so remove it.
		cp := filepath.Join(dir, ".fhirctl-checkpoint.json")
		if err := os.Remove(cp); err == nil {
			fmt.Fprintf(out, "Removed the old import checkpoint %s, because the files now hold new records.\n", cp)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	params := func(t string) url.Values {
		ge := fixed
		if since == "last" {
			rec, ok := st.Get(c.Base, t)
			if !ok {
				fmt.Fprintf(out, "%s: no earlier export from this server is recorded, so all records are exported.\n", t)
				return nil
			}
			ge = rec.Next.Format(time.RFC3339Nano)
		}
		if ge == "" {
			return nil
		}
		return url.Values{"_lastUpdated": {"ge" + ge}}
	}
	done := func(t string, n int, serverTime time.Time) error {
		if serverTime.IsZero() {
			fmt.Fprintf(out, "%s: the server sent no time (no Bundle meta.lastUpdated and no Date header), so this run is not recorded for --since last.\n", t)
			return nil
		}
		st.Set(c.Base, t, serverTime, n)
		return st.Save(dir)
	}
	return transfer.ExportWith(ctx, c, typeList, dir, transfer.ExportOptions{Audit: log, Params: params, TypeDone: done})
}
