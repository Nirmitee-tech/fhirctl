package gwbind

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// Statement is the fixed sentence the admin signs in the data attestation
// (R-P1). Its SHA-256 goes into the payload, so a changed binary text would
// not verify against an old attestation.
const Statement = "This gateway is for synthetic and de-identified test data only. It must not be used with protected health information. The admin signing no-phi is stating that the data meets this definition."

// MaxAttestationLife is the longest an attestation may last (R-P1: default
// and maximum 365 days).
const MaxAttestationLife = 365 * 24 * time.Hour

// Bases the admin may state. fhirctl does not check the basis (R-P1).
var Bases = []string{"synthetic", "safe-harbor", "expert-determination"}

// Attestation is the payload of a fhirctl.attestation.v1 file.
type Attestation struct {
	Value           string    `json:"value"` // always "no-phi"
	AdminPerson     string    `json:"admin_person_id"`
	Date            time.Time `json:"date"`
	NotAfter        time.Time `json:"not_after"`
	DeploymentID    string    `json:"deployment_id"`
	Upstreams       []string  `json:"upstreams"`
	StatementSHA256 string    `json:"statement_sha256"`
	Basis           string    `json:"basis"`
	BasisRef        string    `json:"basis_ref,omitempty"`
}

// StatementHash is the hex SHA-256 of Statement.
func StatementHash() string {
	h := sha256.Sum256([]byte(Statement))
	return hex.EncodeToString(h[:])
}

// AttestRequest is what `gateway attest` asks for.
type AttestRequest struct {
	AdminPerson string
	Upstreams   []string
	Basis       string
	BasisRef    string
	Life        time.Duration
}

// SignAttestation makes a signed attestation with the admin key. A key that
// is not the deployment's admin key is refused.
func SignAttestation(s Signer, cfg *signed.Config, req AttestRequest, now time.Time) ([]byte, *Attestation, error) {
	if !s.Admin || keyIDOf(s.Priv) != cfg.AdminKeySHA256 {
		return nil, nil, fmt.Errorf("%w: only the deployment's admin key signs the attestation", ErrSigner)
	}
	if req.Life <= 0 || req.Life > MaxAttestationLife {
		return nil, nil, fmt.Errorf("%w: --expires must be between 1s and 365 days", ErrInvalid)
	}
	a := &Attestation{Value: "no-phi", AdminPerson: req.AdminPerson, Date: now.UTC().Truncate(time.Second),
		NotAfter: now.Add(req.Life).UTC().Truncate(time.Second), DeploymentID: cfg.DeploymentID,
		Upstreams: req.Upstreams, StatementSHA256: StatementHash(), Basis: req.Basis, BasisRef: req.BasisRef}
	if err := checkAttestation(a, cfg); err != nil {
		return nil, nil, err
	}
	body, _ := json.Marshal(a)
	out, err := signed.Sign(s.Priv, signed.TypeAttestation, cfg.DeploymentID, body)
	return out, a, err
}

func checkAttestation(a *Attestation, cfg *signed.Config) error {
	switch {
	case a.Value != "no-phi":
		return fmt.Errorf("%w: value must be no-phi", ErrInvalid)
	case a.AdminPerson == "":
		return fmt.Errorf("%w: admin_person_id is empty", ErrInvalid)
	case a.DeploymentID != cfg.DeploymentID:
		return fmt.Errorf("%w: deployment_id differs from the config", ErrInvalid)
	case a.StatementSHA256 != StatementHash():
		return fmt.Errorf("%w: the signed statement is not the one in this fhirctl", ErrInvalid)
	case !contains(Bases, a.Basis):
		return fmt.Errorf("%w: basis must be synthetic, safe-harbor or expert-determination", ErrInvalid)
	case a.Basis == "expert-determination" && a.BasisRef == "":
		return fmt.Errorf("%w: expert-determination needs a reference to the determination document", ErrInvalid)
	case len(a.Upstreams) == 0:
		return fmt.Errorf("%w: no upstream base URL listed", ErrInvalid)
	case a.NotAfter.Sub(a.Date) > MaxAttestationLife:
		return fmt.Errorf("%w: attestation lasts longer than 365 days", ErrInvalid)
	}
	for _, u := range a.Upstreams {
		if u == "" {
			return fmt.Errorf("%w: an upstream base URL is empty", ErrInvalid)
		}
	}
	return nil
}

// VerifyAttestation checks an attestation file against the config's admin
// key and deployment, its expiry, and that it lists upstream exactly (R-P1).
// Changing the upstream URL therefore needs a new attestation. An empty
// upstream skips that one rule; inboxd uses it, since it never calls the
// upstream, and the gateway start always passes its configured URL.
func VerifyAttestation(data []byte, cfg *signed.Config, upstream string, now time.Time) (*Attestation, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: the data attestation is missing; run fhirctl gateway attest", ErrInvalid)
	}
	body, _, err := signed.Verify(data, signed.Expect{Type: signed.TypeAttestation, DeploymentID: cfg.DeploymentID, KeyIDs: []string{cfg.AdminKeySHA256}})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	var a Attestation
	if err := decodeStrict(body, &a); err != nil {
		return nil, err
	}
	if err := checkAttestation(&a, cfg); err != nil {
		return nil, err
	}
	if !now.Before(a.NotAfter) {
		return nil, fmt.Errorf("%w: attestation ended %s; sign a new one with fhirctl gateway attest", ErrExpired, a.NotAfter.Format(time.RFC3339))
	}
	if upstream != "" && !contains(a.Upstreams, upstream) {
		return nil, fmt.Errorf("%w: %s is not listed exactly; sign a new attestation naming it", ErrUpstream, upstream)
	}
	return &a, nil
}
