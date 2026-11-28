package gwbind

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/policy"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// MaxBindingLife is the longest a binding may last (R-V4: default and
// maximum 8 hours).
const MaxBindingLife = 8 * time.Hour

// MaxSerialAhead is how far a binding serial may be ahead of the verifier's
// clock (R-V11).
const MaxSerialAhead = 5 * time.Minute

// Binding is the payload of a fhirctl.binding.v1 file (R-V4).
type Binding struct {
	ID          string    `json:"binding_id"`
	Agent       string    `json:"agent"`   // agent name in the policy
	OSUser      string    `json:"os_user"` // agent OS user (stdio)
	Person      string    `json:"person_id"`
	Signer      string    `json:"signer_person_id"`
	SignerKeyID string    `json:"signer_key_id"`
	OnBehalf    bool      `json:"on_behalf"`
	Patients    []string  `json:"patients"`
	Serial      int64     `json:"serial"` // signing time in Unix milliseconds (R-V11)
	NotAfter    time.Time `json:"not_after"`
}

// Key is the R-V48 binding key on stdio: agent plus OS user.
func (b *Binding) Key() string { return b.Agent + "/" + b.OSUser }

// Core converts a verified binding to the shared gateway type.
func (b *Binding) Core() gwcore.Binding {
	return gwcore.Binding{ID: b.ID, Serial: uint64(b.Serial), Agent: b.Agent, Person: b.Person,
		Signer: b.Signer, PatientRefs: patientRefs(b.Patients), NotAfter: b.NotAfter}
}

func patientRefs(ids []string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = "Patient/" + id
	}
	return out
}

// BindRequest is what `gateway bind` asks for.
type BindRequest struct {
	Agent    string
	OSUser   string
	Person   string
	Patients []string
	Life     time.Duration
}

// Signer is a key and the person it belongs to. Admin is true for the
// deployment admin key.
type Signer struct {
	Priv   ed25519.PrivateKey
	Person string
	Admin  bool
}

// SignBinding makes a signed binding. It applies the same rules the
// verifier applies, so a binder learns of a refusal before writing to the
// inbox. rnd supplies the random binding ID (nil means crypto/rand).
func SignBinding(s Signer, cfg *signed.Config, pol *policy.Policy, req BindRequest, now time.Time, rnd io.Reader) ([]byte, *Binding, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	if req.Life <= 0 || req.Life > MaxBindingLife {
		return nil, nil, fmt.Errorf("%w: --expires must be between 1s and %s", ErrInvalid, MaxBindingLife)
	}
	id := make([]byte, 16)
	if _, err := io.ReadFull(rnd, id); err != nil {
		return nil, nil, err
	}
	pats := append([]string(nil), req.Patients...)
	sort.Strings(pats)
	b := &Binding{ID: hex.EncodeToString(id), Agent: req.Agent, OSUser: req.OSUser, Person: req.Person,
		Signer: s.Person, SignerKeyID: keyIDOf(s.Priv), OnBehalf: s.Admin, Patients: pats,
		Serial: now.UnixMilli(), NotAfter: now.Add(req.Life).UTC().Truncate(time.Second)}
	if err := checkBinding(b, cfg, pol, s.Admin); err != nil {
		return nil, nil, err
	}
	body, _ := json.Marshal(b)
	out, err := signed.Sign(s.Priv, signed.TypeBinding, cfg.DeploymentID, body)
	return out, b, err
}

// checkBinding holds the payload and signer rules shared by sign and verify.
func checkBinding(b *Binding, cfg *signed.Config, pol *policy.Policy, byAdmin bool) error {
	if len(b.ID) != 32 || !signed.ValidDeploymentID(b.ID) {
		return fmt.Errorf("%w: binding_id must be 32 hex characters", ErrInvalid)
	}
	if b.OSUser == "" || len(b.Patients) == 0 {
		return fmt.Errorf("%w: a binding needs an OS user and at least one patient", ErrInvalid)
	}
	for _, p := range b.Patients {
		if !validID(p) {
			return fmt.Errorf("%w: a patient id is not a FHIR id", ErrInvalid)
		}
	}
	a, ok := pol.Agents[b.Agent]
	if !ok {
		return fmt.Errorf("%w: agent %q is not in the policy", ErrNotInPolicy, b.Agent)
	}
	if a.Transport != "stdio" {
		return fmt.Errorf("%w: agent %q is not a stdio agent; HTTP bindings come in a later milestone", ErrNotInPolicy, b.Agent)
	}
	if !contains(a.Persons, b.Person) {
		return fmt.Errorf("%w: %q is not one of agent %q's persons", ErrNotInPolicy, b.Person, b.Agent)
	}
	if len(a.BindablePatients) > 0 {
		for _, p := range b.Patients {
			if !contains(a.BindablePatients, p) {
				return fmt.Errorf("%w: a patient is outside agent %q's bindable_patients", ErrNotInPolicy, b.Agent)
			}
		}
	}
	if byAdmin {
		if b.SignerKeyID != cfg.AdminKeySHA256 || !b.OnBehalf {
			return fmt.Errorf("%w: an admin-signed binding must carry the admin key and on_behalf", ErrSigner)
		}
		return nil
	}
	// A binder signs only for themselves (R-V4).
	if b.OnBehalf {
		return fmt.Errorf("%w: only the admin key signs on behalf of someone", ErrSigner)
	}
	if !contains(a.Binders, b.Signer) {
		return fmt.Errorf("%w: %q is not a binder for agent %q", ErrSigner, b.Signer, b.Agent)
	}
	if b.Person != b.Signer {
		return fmt.Errorf("%w: binder %q may bind only themselves, not %q; ask the admin to sign on behalf", ErrSigner, b.Signer, b.Person)
	}
	if signers(pol)[b.SignerKeyID] != b.Signer {
		return fmt.Errorf("%w: key %s is not listed for %q in the policy", ErrSigner, b.SignerKeyID, b.Signer)
	}
	return nil
}

// validID is the FHIR id rule: 1 to 64 of A-Z a-z 0-9 - and .
func validID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// VerifyBinding checks a binding file: type and deployment (R-V49), a key
// that is the admin key or a listed key of one of the agent's binders, the
// signer rules of R-V4, the expiry, and that the serial is not more than
// five minutes ahead of now (R-V11). The "higher than the highest seen"
// rule needs the caller's memory; see Newest.
func VerifyBinding(data []byte, cfg *signed.Config, pol *policy.Policy, now time.Time) (*Binding, error) {
	keys := []string{cfg.AdminKeySHA256}
	for k := range signers(pol) {
		keys = append(keys, k)
	}
	body, keyID, err := signed.Verify(data, signed.Expect{Type: signed.TypeBinding, DeploymentID: cfg.DeploymentID, KeyIDs: keys})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	var b Binding
	if err := decodeStrict(body, &b); err != nil {
		return nil, err
	}
	if b.SignerKeyID != keyID {
		return nil, fmt.Errorf("%w: signer_key_id differs from the signing key", ErrSigner)
	}
	byAdmin := keyID == cfg.AdminKeySHA256
	if err := checkBinding(&b, cfg, pol, byAdmin); err != nil {
		return nil, err
	}
	if !now.Before(b.NotAfter) {
		return nil, fmt.Errorf("%w: binding ended %s", ErrExpired, b.NotAfter.UTC().Format(time.RFC3339))
	}
	if time.UnixMilli(b.Serial).Sub(b.NotAfter) > 0 || b.NotAfter.Sub(time.UnixMilli(b.Serial)) > MaxBindingLife+time.Second {
		return nil, fmt.Errorf("%w: binding lasts longer than %s", ErrInvalid, MaxBindingLife)
	}
	if time.UnixMilli(b.Serial).After(now.Add(MaxSerialAhead)) {
		return nil, fmt.Errorf("%w: serial is more than %s ahead of this clock", ErrSerial, MaxSerialAhead)
	}
	return &b, nil
}

// Newest picks the active binding for one key from verified bindings: the
// one with the highest serial (R-V48). Patient sets are never merged. A
// binding whose serial is not above highestSeen is refused, so an older
// signed binding put back cannot win (R-V11). It returns nil when none
// qualifies.
func Newest(bs []*Binding, key string, highestSeen int64) *Binding {
	var best *Binding
	for _, b := range bs {
		if b.Key() != key || b.Serial < highestSeen {
			continue
		}
		if best == nil || b.Serial > best.Serial || (b.Serial == best.Serial && b.ID > best.ID) {
			best = b
		}
	}
	return best
}
