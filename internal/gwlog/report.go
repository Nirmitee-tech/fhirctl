package gwlog

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

// ReportQuery is one access report request (R-V40). Exactly one of Patient,
// Session or Refusals is set.
type ReportQuery struct {
	Patient  string // a Patient id, or "Patient/<id>"
	Session  string
	Refusals bool
	From, To time.Time         // zero means open
	Keys     map[string][]byte // HMAC keys by key ID
}

// ReportRow is one matching log record.
type ReportRow struct {
	Seq       int64     `json:"seq"`
	Time      time.Time `json:"time"`
	Session   string    `json:"session,omitempty"`
	Agent     string    `json:"agent"`
	Person    string    `json:"person"`
	Signer    string    `json:"binding_signer,omitempty"`
	BindingID string    `json:"binding_id,omitempty"`
	Tool      string    `json:"tool"`
	Decision  string    `json:"decision"`
	Reason    string    `json:"reason,omitempty"`
	Type      string    `json:"resource_type,omitempty"`
	IDs       string    `json:"resource_ids,omitempty"`
	Versions  string    `json:"version_ids,omitempty"`
	Approver  string    `json:"approver,omitempty"`
	Patients  []string  `json:"patient_hmacs,omitempty"`
}

// Report is the result.
type Report struct {
	Rows           []ReportRow `json:"rows"`
	SearchedURLs   []string    `json:"searched_base_urls"`
	SearchedKeyIDs []string    `json:"searched_hmac_key_ids"`
	Patients       []string    `json:"session_patient_hmacs,omitempty"`
	Pruned         []string    `json:"pruned_ranges,omitempty"`
}

func inRange(t time.Time, q ReportQuery) bool {
	return (q.From.IsZero() || !t.Before(q.From)) && (q.To.IsZero() || t.Before(q.To))
}

func hmacValues(e Entry) []string {
	var out []string
	keys := make([]string, 0, len(e.Fields))
	for k := range e.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if strings.HasSuffix(k, "_hmac") {
			out = append(out, strings.Split(e.Fields[k], ",")...)
		}
	}
	return out
}

func rowOf(e Entry) ReportRow {
	return ReportRow{Seq: e.Seq, Time: e.Time, Session: e.Fields["session"], Agent: e.Agent, Person: e.Person,
		Signer: e.Fields["signer"], BindingID: e.BindingID, Tool: e.Tool, Decision: e.Decision, Reason: e.Reason,
		Type: e.Fields["resource_type"], IDs: e.Fields["resource_ids"], Versions: e.Fields["version_ids"],
		Approver: e.Fields["approver"], Patients: hmacValues(e)}
}

// BuildReport searches the log. For a patient it computes the HMAC of the
// patient reference under every upstream base URL and every HMAC key used
// by records in the range, and lists every record holding one of them. It
// fails if a key used in the range is missing, so a report never silently
// misses records.
func BuildReport(entries []Entry, q ReportQuery) (Report, error) {
	var rep Report
	urls, keyIDs := map[string]bool{}, map[string]bool{}
	for _, e := range entries {
		if e.Kind == KindCheckpoint {
			before, _ := time.Parse(time.RFC3339Nano, e.Fields["removed_before"])
			if q.From.IsZero() || q.From.Before(before) {
				rep.Pruned = append(rep.Pruned, fmt.Sprintf("records %s to %s were pruned (checkpoint at record %d)", e.Fields["removed_from"], e.Fields["removed_to"], e.Seq))
			}
			continue
		}
		if !inRange(e.Time, q) {
			continue
		}
		if u := e.Fields["base_url"]; u != "" {
			urls[u] = true
		}
		if us := e.Fields["base_urls"]; us != "" {
			for _, u := range strings.Split(us, ",") {
				urls[u] = true
			}
		}
		if k := e.Fields["hmac_key_id"]; k != "" {
			keyIDs[k] = true
		}
	}
	rep.SearchedURLs, rep.SearchedKeyIDs = uniq(urls), uniq(keyIDs)
	want := map[string]bool{}
	if q.Patient != "" {
		ref := q.Patient
		if !strings.Contains(ref, "/") {
			ref = "Patient/" + ref
		}
		for _, id := range rep.SearchedKeyIDs {
			key, ok := q.Keys[id]
			if !ok {
				return rep, fmt.Errorf("HMAC key %s is used by records in this range but was not given; the report would miss them", id)
			}
			for _, u := range rep.SearchedURLs {
				want[HMAC(key, u, ref)] = true
			}
		}
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if e.Kind == KindCheckpoint || !inRange(e.Time, q) {
			continue
		}
		match := false
		switch {
		case q.Patient != "":
			for _, v := range hmacValues(e) {
				match = match || want[v]
			}
			if q.Refusals {
				match = match && e.Decision == "refused"
			}
		case q.Session != "":
			match = e.Fields["session"] == q.Session
			if match {
				for _, v := range hmacValues(e) {
					seen[v] = true
				}
			}
		case q.Refusals:
			match = e.Decision == "refused"
		}
		if match {
			rep.Rows = append(rep.Rows, rowOf(e))
		}
	}
	rep.Patients = uniq(seen)
	return rep, nil
}

// WriteJSONLines writes one JSON object per row, then one summary line.
func (r Report) WriteJSONLines(w io.Writer) error {
	enc := json.NewEncoder(w)
	for _, row := range r.Rows {
		if err := enc.Encode(row); err != nil {
			return err
		}
	}
	return enc.Encode(map[string]any{"searched_base_urls": r.SearchedURLs, "searched_hmac_key_ids": r.SearchedKeyIDs,
		"session_patient_hmacs": r.Patients, "pruned_ranges": r.Pruned, "rows": len(r.Rows)})
}

// WriteTable writes the rows as a plain table with the search scope after.
func (r Report) WriteTable(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SEQ\tTIME\tSESSION\tAGENT\tPERSON\tSIGNER\tTOOL\tDECISION\tTYPE\tIDS\tVERSIONS")
	for _, x := range r.Rows {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", x.Seq, x.Time.Format(time.RFC3339), x.Session,
			x.Agent, x.Person, x.Signer, x.Tool, x.Decision, x.Type, x.IDs, x.Versions)
	}
	tw.Flush()
	fmt.Fprintf(w, "\n%d record(s). Searched base URLs: %s. Searched HMAC key IDs: %s.\n", len(r.Rows),
		strings.Join(r.SearchedURLs, ", "), strings.Join(r.SearchedKeyIDs, ", "))
	if len(r.Patients) > 0 {
		fmt.Fprintf(w, "Patients this session touched (as HMAC values): %s\n", strings.Join(r.Patients, ", "))
	}
	for _, p := range r.Pruned {
		fmt.Fprintf(w, "Note: %s. They are not in this report.\n", p)
	}
	fmt.Fprintln(w, "This report is not an accounting of disclosures.")
	return nil
}
