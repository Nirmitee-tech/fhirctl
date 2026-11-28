package gwlog

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// Checkpoint is the record of one prune (R-M9). Prepare writes it signed with
// the audit key (the draft). The admin then signs the whole draft with the
// admin key in their own account. Commit and verify accept it only with
// both signatures.
type Checkpoint struct {
	Stage           string    `json:"stage"` // always "draft"
	LogID           string    `json:"log_id"`
	Before          time.Time `json:"before"`
	FirstRemoved    int64     `json:"first_removed_seq"`
	LastRemovedSeq  int64     `json:"last_removed_seq"`
	LastRemovedHash string    `json:"last_removed_hash"`
	Count           int64     `json:"count"`
	PreparedAt      time.Time `json:"prepared_at"`
	AdminPerson     string    `json:"admin_person_id"`
	// What is still in force for records after the cut.
	Attestations []string `json:"attestation_hashes"`
	PolicyHashes []string `json:"policy_hashes"`
	BindingIDs   []string `json:"binding_ids"`
	// The last log record at prepare time. Commit refuses if the log moved.
	LastLogSeq  int64  `json:"last_log_seq"`
	LastLogHash string `json:"last_log_hash"`
}

// Errors from prune.
var (
	ErrNoExport   = errors.New("no export covers the range to remove; run `fhirctl gateway export` first")
	ErrLogMoved   = errors.New("Records were added after prepare. Run prune --prepare again.")
	ErrNothingCut = errors.New("no log records are older than the date given; nothing to prune")
)

func uniq(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// PrepareInput is what prune --prepare needs.
type PrepareInput struct {
	Log          []Entry // the current log, already verified by the caller
	Export       []Entry // the export that must cover the range
	Before       time.Time
	LogID        string
	AdminPerson  string
	DeploymentID string
	AuditKey     ed25519.PrivateKey
	Now          time.Time
}

// Prepare picks the records older than Before, checks the export covers them
// with the same hashes, and returns the checkpoint draft signed with the
// audit key.
func Prepare(in PrepareInput) ([]byte, Checkpoint, error) {
	var cp Checkpoint
	if len(in.Log) == 0 {
		return nil, cp, ErrNothingCut
	}
	cut := -1
	for i, e := range in.Log {
		if !e.Time.Before(in.Before) {
			break
		}
		cut = i
	}
	if cut < 0 {
		return nil, cp, ErrNothingCut
	}
	exp := map[int64]string{}
	for _, e := range in.Export {
		exp[e.Seq] = e.Hash
	}
	for _, e := range in.Log[:cut+1] {
		if exp[e.Seq] != e.Hash {
			return nil, cp, fmt.Errorf("%w (record %d is missing from the export or differs)", ErrNoExport, e.Seq)
		}
	}
	att, pol, bind := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, e := range in.Log {
		att[e.Fields["attestation_hash"]] = true
		pol[e.Fields["policy_hash"]] = true
		bind[e.BindingID] = true
	}
	last := in.Log[len(in.Log)-1]
	cp = Checkpoint{Stage: "draft", LogID: in.LogID, Before: in.Before.UTC(),
		FirstRemoved: in.Log[0].Seq, LastRemovedSeq: in.Log[cut].Seq, LastRemovedHash: in.Log[cut].Hash,
		Count: int64(cut + 1), PreparedAt: in.Now.UTC(), AdminPerson: in.AdminPerson,
		Attestations: uniq(att), PolicyHashes: uniq(pol), BindingIDs: uniq(bind),
		LastLogSeq: last.Seq, LastLogHash: last.Hash}
	body, _ := json.Marshal(cp)
	draft, err := signed.Sign(in.AuditKey, signed.TypeCheckpoint, in.DeploymentID, body)
	return draft, cp, err
}

// ReadDraft checks a draft's audit signature and returns its content, for
// `checkpoint sign` to show in plain words before the admin signs.
func ReadDraft(draft []byte, deploymentID string, auditPub ed25519.PublicKey) (Checkpoint, error) {
	var cp Checkpoint
	body, _, err := signed.Verify(draft, signed.Expect{Type: signed.TypeCheckpoint,
		DeploymentID: deploymentID, KeyIDs: []string{signed.KeyID(auditPub)}})
	if err != nil {
		return cp, fmt.Errorf("checkpoint draft: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cp); err != nil || cp.Stage != "draft" {
		return cp, fmt.Errorf("checkpoint draft: content is not a checkpoint")
	}
	if _, err := dec.Token(); err != io.EOF {
		return cp, fmt.Errorf("checkpoint draft: extra data after the checkpoint")
	}
	return cp, nil
}

// SignDraft adds the admin signature: the admin signs the exact draft bytes.
func SignDraft(draft []byte, deploymentID string, adminKey ed25519.PrivateKey) ([]byte, error) {
	return signed.Sign(adminKey, signed.TypeCheckpoint, deploymentID, draft)
}

// OpenCheckpoint checks both signatures of a signed checkpoint: the outer
// one by a trusted admin key, the inner draft by the audit key. A draft
// signed only with the audit key is refused, because the audit key is never
// an admin key.
func OpenCheckpoint(data []byte, deploymentID string, adminKeyIDs []string, auditPub ed25519.PublicKey) (Checkpoint, error) {
	auditID := signed.KeyID(auditPub)
	for _, k := range adminKeyIDs {
		if k == auditID {
			return Checkpoint{}, errors.New("the audit key is listed as an admin key; they must differ")
		}
	}
	draft, _, err := signed.Verify(data, signed.Expect{Type: signed.TypeCheckpoint,
		DeploymentID: deploymentID, KeyIDs: adminKeyIDs})
	if err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint admin signature: %w", err)
	}
	return ReadDraft(draft, deploymentID, auditPub)
}

// Describe puts a checkpoint in plain words for the admin.
func (cp Checkpoint) Describe() string {
	return fmt.Sprintf(`This removes %d log records (numbers %d to %d), every record before %s.
Prepared %s for admin %s, on log %s.
Still in force after the cut: %d attestation(s), %d policy hash(es), %d binding(s).
The log ended at record %d when this was prepared. If any record is added
before commit, commit refuses and you prepare again.
`, cp.Count, cp.FirstRemoved, cp.LastRemovedSeq, cp.Before.Format(time.RFC3339),
		cp.PreparedAt.Format(time.RFC3339), cp.AdminPerson, cp.LogID,
		len(cp.Attestations), len(cp.PolicyHashes), len(cp.BindingIDs), cp.LastLogSeq)
}
