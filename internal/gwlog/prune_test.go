package gwlog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

var t0 = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

func (r *rig) entries(t *testing.T) []Entry {
	t.Helper()
	f, err := os.Open(r.logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	e, err := ReadEntries(f)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// tenDays writes one record a day from t0, the first an attestation.
func tenDays(t *testing.T, w *Writer) {
	for i := 0; i < 10; i++ {
		r := rec("agent-a", "fhir_read", map[string]string{"policy_hash": "p1", "attestation_hash": "att1"})
		r.Time = t0.Add(time.Duration(i) * 24 * time.Hour)
		mustAppend(t, w, r)
	}
}

func (r *rig) prepare(t *testing.T, before time.Time, export []Entry) []byte {
	t.Helper()
	draft, _, err := Prepare(PrepareInput{Log: r.entries(t), Export: export, Before: before, LogID: "log-1",
		AdminPerson: "admin", DeploymentID: testDep, AuditKey: r.audit, Now: t0})
	if err != nil {
		t.Fatal(err)
	}
	return draft
}

func (r *rig) adminSign(t *testing.T, draft []byte) []byte {
	t.Helper()
	cp, err := ReadDraft(draft, testDep, r.auditPub)
	if err != nil || !strings.Contains(cp.Describe(), "removes 4 log records") {
		t.Fatalf("%v %s", err, cp.Describe())
	}
	s, err := SignDraft(draft, testDep, r.admin)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// T64: prepare, admin sign and commit; verify names the removed range and
// the remaining log still shows what was in force.
func TestT64PruneFlow(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	w := r.open(t, nil)
	tenDays(t, w)
	before := t0.Add(4 * 24 * time.Hour)
	all := r.entries(t)

	// No export: refused.
	if _, _, err := Prepare(PrepareInput{Log: all, Before: before, AuditKey: r.audit}); !errors.Is(err, ErrNoExport) {
		t.Fatalf("%v", err)
	}
	// Export that differs in one record: refused.
	bad := append([]Entry(nil), all...)
	bad[2].Hash = "x"
	if _, _, err := Prepare(PrepareInput{Log: all, Export: bad, Before: before, AuditKey: r.audit}); !errors.Is(err, ErrNoExport) {
		t.Fatalf("%v", err)
	}
	if _, _, err := Prepare(PrepareInput{Log: all, Export: all, Before: t0, AuditKey: r.audit}); !errors.Is(err, ErrNothingCut) {
		t.Fatalf("%v", err)
	}
	if _, _, err := Prepare(PrepareInput{}); !errors.Is(err, ErrNothingCut) {
		t.Fatalf("%v", err)
	}

	draft := r.prepare(t, before, all)
	// A checkpoint signed only with the audit key is refused, and removes nothing.
	if _, err := w.PruneCommit(context.Background(), draft); err == nil || !strings.Contains(err.Error(), "admin signature") {
		t.Fatalf("audit only: %v", err)
	}
	// An admin signature over a different draft (an edited count) is refused.
	other, _, _ := Prepare(PrepareInput{Log: all, Export: all, Before: before.Add(24 * time.Hour), LogID: "log-1",
		AdminPerson: "admin", DeploymentID: testDep, AuditKey: r.audit, Now: t0})
	otherSigned, _ := SignDraft(other, testDep, r.admin)
	var env signed.Envelope
	json.Unmarshal(otherSigned, &env)
	good := r.adminSign(t, draft)
	var genv signed.Envelope
	json.Unmarshal(good, &genv)
	genv.Signature = env.Signature
	mixed, _ := json.Marshal(genv)
	if _, err := w.PruneCommit(context.Background(), mixed); !errors.Is(err, signed.ErrBadSignature) {
		t.Fatalf("mixed: %v", err)
	}
	if len(r.entries(t)) != 10 {
		t.Fatal("a refused commit removed records")
	}
	// A record (a session call) between prepare and commit makes commit refuse.
	mustAppend(t, w, rec("agent-a", "fhir_read", nil))
	if _, err := w.PruneCommit(context.Background(), good); !errors.Is(err, ErrLogMoved) {
		t.Fatalf("moved: %v", err)
	}
	if _, err := r.verify(); err != nil {
		t.Fatal(err)
	}
	// Prepare again and commit.
	all = r.entries(t)
	good = r.adminSign(t, r.prepare(t, before, all))
	rg, err := w.PruneCommit(context.Background(), good)
	if err != nil || rg.From != 1 || rg.To != 4 || rg.Count != 4 {
		t.Fatalf("%+v %v", rg, err)
	}
	res, err := r.verify()
	if err != nil || res.Removed == nil || res.Removed.To != 4 || res.FirstSeq != 5 || res.Checkpoints != 1 ||
		len(res.InForce.Attestations) != 1 || res.InForce.Attestations[0] != "att1" {
		t.Fatalf("%+v %v", res, err)
	}
	// Every second-store sequence number appears once.
	b, _ := os.ReadFile(r.store)
	seen := map[int64]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var sr StoreRecord
		json.Unmarshal([]byte(line), &sr)
		if seen[sr.Seq] {
			t.Fatalf("seq %d twice", sr.Seq)
		}
		seen[sr.Seq] = true
	}
	// Writing goes on after a prune, and a reopened writer continues.
	mustAppend(t, w, rec("agent-a", "fhir_read", nil))
	w.Close()
	w = r.open(t, nil)
	mustAppend(t, w, rec("agent-a", "fhir_read", nil))
	if _, err := r.verify(); err != nil {
		t.Fatal(err)
	}
	// Deleting the checkpoint makes verify fail.
	var keep []string
	for _, e := range r.entries(t) {
		if e.Kind != KindCheckpoint {
			line, _ := json.Marshal(e)
			keep = append(keep, string(line))
		}
	}
	os.WriteFile(r.logPath, []byte(strings.Join(keep, "\n")+"\n"), 0o600)
	if _, err := r.verify(); !errors.Is(err, ErrTampered) || !strings.Contains(err.Error(), "no admin-signed checkpoint") {
		t.Fatalf("%v", err)
	}
}

func TestCommitRefusals(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	r := newRig(t)
	w := r.open(t, nil)
	tenDays(t, w)
	all := r.entries(t)
	before := t0.Add(4 * 24 * time.Hour)
	// A checkpoint for another log.
	d, _, _ := Prepare(PrepareInput{Log: all, Export: all, Before: before, LogID: "log-2", DeploymentID: testDep, AuditKey: r.audit, Now: t0})
	s, _ := SignDraft(d, testDep, r.admin)
	if _, err := w.PruneCommit(context.Background(), s); err == nil || !strings.Contains(err.Error(), "log-2") {
		t.Fatalf("%v", err)
	}
	// The audit key may never double as an admin key.
	if _, err := OpenCheckpoint(s, testDep, []string{signed.KeyID(r.auditPub)}, r.auditPub); err == nil {
		t.Fatal("audit key as admin")
	}
	// A draft from another audit key.
	_, otherAudit, _ := ed25519.GenerateKey(nil)
	d2, _, _ := Prepare(PrepareInput{Log: all, Export: all, Before: before, LogID: "log-1", DeploymentID: testDep, AuditKey: otherAudit, Now: t0})
	s2, _ := SignDraft(d2, testDep, r.admin)
	if _, err := w.PruneCommit(context.Background(), s2); err == nil || !strings.Contains(err.Error(), "checkpoint draft") {
		t.Fatalf("%v", err)
	}
	// A draft whose content is not a checkpoint.
	junk, _ := signed.Sign(r.audit, signed.TypeCheckpoint, testDep, []byte(`{"stage":"final"}`))
	if _, err := ReadDraft(junk, testDep, r.auditPub); err == nil {
		t.Fatal("junk")
	}
	junk, _ = signed.Sign(r.audit, signed.TypeCheckpoint, testDep, []byte(`{"stage":"draft"} {}`))
	if _, err := ReadDraft(junk, testDep, r.auditPub); err == nil {
		t.Fatal("trailing")
	}
	// Removal failure after the checkpoint: the checkpoint stays, verify passes.
	good := r.adminSign(t, r.prepare(t, before, all))
	os.Chmod(r.dir, 0o500)
	_, err := w.PruneCommit(context.Background(), good)
	os.Chmod(r.dir, 0o700)
	if os.Getuid() != 0 && (err == nil || !strings.Contains(err.Error(), "removing the range failed")) {
		t.Fatalf("%v", err)
	}
	if _, err := r.verify(); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyCheckpointProblems(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	w := r.open(t, nil)
	tenDays(t, w)
	all := r.entries(t)
	good := r.adminSign(t, r.prepare(t, t0.Add(4*24*time.Hour), all))
	if _, err := w.PruneCommit(context.Background(), good); err != nil {
		t.Fatal(err)
	}
	orig, _ := os.ReadFile(r.logPath)
	// A checkpoint entry whose payload is not base64.
	broken := bytes.Replace(orig, []byte(`"checkpoint":"`), []byte(`"checkpoint":"!!`), 1)
	os.WriteFile(r.logPath, broken, 0o600)
	if _, err := r.verify(); !errors.Is(err, ErrTampered) {
		t.Fatalf("%v", err)
	}
	// Verify with another admin set: the checkpoint is not trusted.
	os.WriteFile(r.logPath, orig, 0o600)
	r.adminIDs = []string{strings.Repeat("a", 64)}
	if _, err := r.verify(); !errors.Is(err, ErrTampered) {
		t.Fatalf("%v", err)
	}
}

func TestVerifyCheckpointForOtherLog(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	w := r.open(t, nil)
	tenDays(t, w)
	all := r.entries(t)
	d, _, _ := Prepare(PrepareInput{Log: all, Export: all, Before: t0.Add(48 * time.Hour), LogID: "log-9", DeploymentID: testDep, AuditKey: r.audit, Now: t0})
	s, _ := SignDraft(d, testDep, r.admin)
	// Bypass the writer's own check to plant it.
	if _, err := w.appendViaLoop(t, Entry{Kind: KindCheckpoint, Tool: "prune", Decision: "allowed", Fields: map[string]string{"checkpoint": b64(s)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.verify(); err == nil || !strings.Contains(err.Error(), "log-9") {
		t.Fatalf("%v", err)
	}
}

// appendViaLoop appends a raw entry from the test while the writer goroutine
// is idle (the test holds no other calls in flight).
func (w *Writer) appendViaLoop(t *testing.T, e Entry) (string, error) {
	t.Helper()
	return w.appendEntry(e)
}

var _ gwcore.LogWriter = (*DevWriter)(nil)
