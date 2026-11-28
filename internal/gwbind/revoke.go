package gwbind

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/policy"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// Kinds of revoke-store entries (R-C9, R-V35).
const (
	KindRevoke = "revoke"
	KindLift   = "lift"
	KindReload = "reload"
)

// Entry is the payload of a fhirctl.revoke.v1 file: a revoke, a lift of an
// earlier entry by its content hash, or a reload trigger.
type Entry struct {
	Kind        string `json:"kind"`
	Agent       string `json:"agent,omitempty"`      // revoke: the agent, empty with All
	All         bool   `json:"all,omitempty"`        // revoke: every agent
	BindingID   string `json:"binding_id,omitempty"` // revoke: one binding only
	Lifts       string `json:"lifts,omitempty"`      // lift: content hash of the entry lifted
	ClearKey    string `json:"clear_binding_key,omitempty"`
	ClearBefore int64  `json:"clear_at_ms,omitempty"` // reload: when ClearKey was cleared
	SeqMillis   int64  `json:"seq_ms"`                // signing time, ordering only
	SeqRand     uint64 `json:"seq_rand"`              // random, so same-millisecond entries differ
	Signer      string `json:"signer_person_id"`
	SignerKeyID string `json:"signer_key_id"`
}

// RevokeRequest is what `gateway revoke`, `revoke --lift` and `reload` ask for.
type RevokeRequest struct {
	Kind      string
	Agent     string
	All       bool
	BindingID string
	Lifts     string
	ClearKey  string
}

// SignEntry makes a signed revoke-store entry. Revokes are signed by a
// listed revoker or the admin; lifts and reloads only by the admin (R-V28,
// R-V35). rnd supplies the random sequence part (nil means crypto/rand).
func SignEntry(s Signer, cfg *signed.Config, pol *policy.Policy, req RevokeRequest, now time.Time, rnd io.Reader) ([]byte, *Entry, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	var r [8]byte
	if _, err := io.ReadFull(rnd, r[:]); err != nil {
		return nil, nil, err
	}
	e := &Entry{Kind: req.Kind, Agent: req.Agent, All: req.All, BindingID: req.BindingID, Lifts: req.Lifts,
		ClearKey: req.ClearKey, SeqMillis: now.UnixMilli(), SeqRand: binary.BigEndian.Uint64(r[:]),
		Signer: s.Person, SignerKeyID: keyIDOf(s.Priv)}
	if e.Kind == KindReload && e.ClearKey != "" {
		e.ClearBefore = now.UnixMilli()
	}
	if err := checkEntry(e, cfg, pol, s.Admin); err != nil {
		return nil, nil, err
	}
	body, _ := json.Marshal(e)
	out, err := signed.Sign(s.Priv, signed.TypeRevoke, cfg.DeploymentID, body)
	return out, e, err
}

func checkEntry(e *Entry, cfg *signed.Config, pol *policy.Policy, byAdmin bool) error {
	switch e.Kind {
	case KindRevoke:
		if e.All == (e.Agent != "") {
			return fmt.Errorf("%w: a revoke names one agent or --all", ErrInvalid)
		}
		if e.Lifts != "" || e.ClearKey != "" {
			return fmt.Errorf("%w: a revoke carries no lift or reload fields", ErrInvalid)
		}
		if e.Agent != "" {
			if _, ok := pol.Agents[e.Agent]; !ok {
				return fmt.Errorf("%w: agent %q is not in the policy", ErrNotInPolicy, e.Agent)
			}
		}
		if byAdmin {
			return adminKey(e, cfg)
		}
		if signers(pol)[e.SignerKeyID] != e.Signer {
			return fmt.Errorf("%w: key %s is not listed for %q in the policy", ErrSigner, e.SignerKeyID, e.Signer)
		}
		if !isRevoker(pol, e.Signer, e.Agent) {
			return fmt.Errorf("%w: %q is not a listed revoker for this agent", ErrSigner, e.Signer)
		}
		return nil
	case KindLift, KindReload:
		if e.Agent != "" || e.All || e.BindingID != "" {
			return fmt.Errorf("%w: a %s names no agent", ErrInvalid, e.Kind)
		}
		if e.Kind == KindLift && (len(e.Lifts) != 64 || e.ClearKey != "") {
			return fmt.Errorf("%w: a lift names one entry by its 64-character content hash", ErrInvalid)
		}
		if e.Kind == KindReload && e.Lifts != "" {
			return fmt.Errorf("%w: a reload lifts nothing", ErrInvalid)
		}
		if !byAdmin {
			return fmt.Errorf("%w: only the admin key signs a %s", ErrSigner, e.Kind)
		}
		return adminKey(e, cfg)
	}
	return fmt.Errorf("%w: kind must be revoke, lift or reload", ErrInvalid)
}

func adminKey(e *Entry, cfg *signed.Config) error {
	if e.SignerKeyID != cfg.AdminKeySHA256 {
		return fmt.Errorf("%w: signer_key_id is not the admin key", ErrSigner)
	}
	return nil
}

// isRevoker reports whether person is listed under revokers for agent, or,
// for --all (agent ""), for any agent.
func isRevoker(pol *policy.Policy, person, agent string) bool {
	for name, a := range pol.Agents {
		if (agent == "" || agent == name) && contains(a.Revokers, person) {
			return true
		}
	}
	return false
}

// VerifyEntry checks a revoke-store entry: type and deployment, a trusted
// key, and the signer rights above.
func VerifyEntry(data []byte, cfg *signed.Config, pol *policy.Policy) (*Entry, error) {
	keys := []string{cfg.AdminKeySHA256}
	for k := range signers(pol) {
		keys = append(keys, k)
	}
	body, keyID, err := signed.Verify(data, signed.Expect{Type: signed.TypeRevoke, DeploymentID: cfg.DeploymentID, KeyIDs: keys})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	var e Entry
	if err := decodeStrict(body, &e); err != nil {
		return nil, err
	}
	if e.SignerKeyID != keyID {
		return nil, fmt.Errorf("%w: signer_key_id differs from the signing key", ErrSigner)
	}
	if err := checkEntry(&e, cfg, pol, keyID == cfg.AdminKeySHA256); err != nil {
		return nil, err
	}
	return &e, nil
}

// Kind of a signed file, read without verifying it, for routing only.
func Kind(data []byte) string {
	p, err := signed.Parse(data)
	if err != nil {
		return ""
	}
	return p.Type
}
