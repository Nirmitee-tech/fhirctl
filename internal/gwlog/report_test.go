package gwlog

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// T65: the access report for Patient A lists every access, including
// Observations found by subject (no patient= value) through the
// per-resource patient HMAC, nothing for Patient B, and accesses made under
// an old base URL; it names the URLs and key IDs searched. --session lists
// every patient touched, and a range including a pruned range says so.
func TestT65AccessReport(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	w := r.open(t, nil)
	k1 := []byte(strings.Repeat("1", 32))
	k2 := []byte(strings.Repeat("2", 32))
	id1, id2 := HMACKeyID(k1), HMACKeyID(k2)
	oldURL, newURL := "https://old.test/r4", "https://new.test/r4"
	day := func(i int) time.Time { return t0.Add(time.Duration(i) * 24 * time.Hour) }
	add := func(i int, session, tool, decision string, f map[string]string) {
		rr := rec("agent-a", tool, f)
		rr.Time, rr.Decision = day(i), decision
		rr.Fields["session"] = session
		mustAppend(t, w, rr)
	}
	add(0, "s0", "attest", "allowed", map[string]string{"base_urls": oldURL})
	add(1, "s1", "fhir_read", "allowed", map[string]string{"base_url": oldURL, "hmac_key_id": id1,
		"resource_type": "Patient", "patient_hmac": HMAC(k1, oldURL, "Patient/A")})
	// An Observation search on subject: no patient= parameter, matched only
	// through the per-resource patient HMAC.
	add(2, "s2", "fhir_search", "allowed", map[string]string{"base_url": newURL, "hmac_key_id": id2,
		"resource_type": "Observation", "resource_ids": "o1,o2", "param_names": "subject",
		"param_hmac": HMAC(k2, newURL, "Patient/A"), "resource_patient_hmac": HMAC(k2, newURL, "Patient/A")})
	add(3, "s2", "fhir_read", "allowed", map[string]string{"base_url": newURL, "hmac_key_id": id2,
		"resource_type": "Patient", "patient_hmac": HMAC(k2, newURL, "Patient/B")})
	add(4, "s3", "fhir_read", "refused", map[string]string{"base_url": newURL, "hmac_key_id": id2,
		"refusal_code": "not-bound", "patient_hmac": HMAC(k2, newURL, "Patient/A")})
	entries := r.entries(t)
	keys := map[string][]byte{id1: k1, id2: k2}

	rep, err := BuildReport(entries, ReportQuery{Patient: "A", Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	var seqs []int64
	for _, row := range rep.Rows {
		seqs = append(seqs, row.Seq)
	}
	if len(seqs) != 3 || seqs[0] != 2 || seqs[1] != 3 || seqs[2] != 5 {
		t.Fatalf("rows %v", seqs)
	}
	if len(rep.SearchedURLs) != 2 || len(rep.SearchedKeyIDs) != 2 {
		t.Fatalf("%v %v", rep.SearchedURLs, rep.SearchedKeyIDs)
	}
	if b, _ := BuildReport(entries, ReportQuery{Patient: "Patient/B", Keys: keys}); len(b.Rows) != 1 || b.Rows[0].Seq != 4 {
		t.Fatalf("B: %+v", b.Rows)
	}
	if b, _ := BuildReport(entries, ReportQuery{Patient: "C", Keys: keys}); len(b.Rows) != 0 {
		t.Fatal("C")
	}
	// Refused accesses only.
	if b, _ := BuildReport(entries, ReportQuery{Patient: "A", Refusals: true, Keys: keys}); len(b.Rows) != 1 || b.Rows[0].Seq != 5 {
		t.Fatalf("refused A: %+v", b.Rows)
	}
	if b, _ := BuildReport(entries, ReportQuery{Refusals: true}); len(b.Rows) != 1 {
		t.Fatal("refusals")
	}
	// Session s2 touched A and B (as HMACs).
	s, _ := BuildReport(entries, ReportQuery{Session: "s2"})
	if len(s.Rows) != 2 || len(s.Patients) != 2 {
		t.Fatalf("session %+v", s)
	}
	// A time range narrows the search, and its key list.
	n, _ := BuildReport(entries, ReportQuery{Patient: "A", From: day(2), To: day(3), Keys: keys})
	if len(n.Rows) != 1 || len(n.SearchedKeyIDs) != 1 {
		t.Fatalf("range %+v", n)
	}
	// A missing key fails rather than silently missing records.
	if _, err := BuildReport(entries, ReportQuery{Patient: "A", Keys: map[string][]byte{id2: k2}}); err == nil || !strings.Contains(err.Error(), id1) {
		t.Fatalf("%v", err)
	}
	var tb, jl bytes.Buffer
	rep.WriteTable(&tb)
	rep.WriteJSONLines(&jl)
	if !strings.Contains(tb.String(), "not an accounting of disclosures") || !strings.Contains(tb.String(), oldURL) ||
		strings.Count(jl.String(), "\n") != 4 {
		t.Fatalf("%s\n%s", tb.String(), jl.String())
	}
	var sb bytes.Buffer
	s.WriteTable(&sb)
	if !strings.Contains(sb.String(), "as HMAC values") {
		t.Fatal(sb.String())
	}

	// Prune the first two days; a report over all time says so, one after does not.
	good := r.adminSignN(t, entries, day(2))
	if _, err := w.PruneCommit(context.Background(), good); err != nil {
		t.Fatal(err)
	}
	after := r.entries(t)
	p, err := BuildReport(after, ReportQuery{Patient: "A", Keys: keys})
	if err != nil || len(p.Pruned) != 1 || !strings.Contains(p.Pruned[0], "records 1 to 2") {
		t.Fatalf("%+v %v", p, err)
	}
	var pb bytes.Buffer
	p.WriteTable(&pb)
	if !strings.Contains(pb.String(), "were pruned") {
		t.Fatal(pb.String())
	}
	if q, _ := BuildReport(after, ReportQuery{Patient: "A", From: day(3), Keys: keys}); len(q.Pruned) != 0 {
		t.Fatalf("%v", q.Pruned)
	}
	var fail failWriter
	if p.WriteJSONLines(&fail) == nil {
		t.Fatal("write error")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, context.Canceled }

func (r *rig) adminSignN(t *testing.T, all []Entry, before time.Time) []byte {
	t.Helper()
	d, _, err := Prepare(PrepareInput{Log: all, Export: all, Before: before, LogID: "log-1", AdminPerson: "admin",
		DeploymentID: testDep, AuditKey: r.audit, Now: t0})
	if err != nil {
		t.Fatal(err)
	}
	s, _ := SignDraft(d, testDep, r.admin)
	return s
}

func FuzzCheckRecord(f *testing.F) {
	f.Add("fhir_search", "allowed", "patient_hmac", hm("Patient/1"))
	f.Add("t", "refused", "name", "Smith")
	f.Add("t", "error", "paths", "a.b")
	f.Fuzz(func(t *testing.T, tool, decision, key, value string) {
		r := rec("a", tool, map[string]string{key: value, "hmac_key_id": "k"})
		r.Decision = decision
		if CheckRecord(r) != nil {
			return
		}
		if strings.HasSuffix(key, "_hmac") {
			for _, p := range strings.Split(value, ",") {
				if !isHMAC(p) {
					t.Fatalf("accepted non-HMAC %q", value)
				}
			}
		} else if !plainFields[key] {
			t.Fatalf("accepted field %q", key)
		}
	})
}

func FuzzVerify(f *testing.F) {
	f.Add([]byte(`{"seq":1,"prev":"genesis"}`+"\n"), []byte(`{"log_id":"log-1","seq":1}`+"\n"))
	f.Add([]byte("x"), []byte(""))
	pub := make([]byte, 32)
	f.Fuzz(func(t *testing.T, log, store []byte) {
		// Must never panic, and never pass without a valid signed record.
		if _, err := Verify(VerifyInput{Log: bytes.NewReader(log), Store: bytes.NewReader(store), LogID: "log-1", AuditPub: pub}); err == nil {
			t.Fatal("verify passed on unsigned input")
		}
	})
}
