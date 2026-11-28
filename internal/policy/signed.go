package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// Errors from LoadSigned.
var (
	ErrNotSigned     = errors.New("policy signature is not valid")
	ErrChanged       = errors.New("policy file changed after it was signed")
	ErrSerialTooLow  = errors.New("policy serial is lower than one already used")
	ErrSerialReused  = errors.New("policy serial was already used for a different policy")
	ErrExpired       = errors.New("policy is past its not_after date")
	ErrAdminKeyWrong = errors.New("key is not this deployment's admin key")
)

// signature is the payload of a fhirctl.policy.v1 signed file: the SHA-256
// of the exact policy bytes, and the serial and expiry read from them so a
// reader of the signature alone can see what was signed.
type signature struct {
	PolicySHA256 string    `json:"policy_sha256"`
	Serial       int64     `json:"serial"`
	NotAfter     time.Time `json:"not_after"`
}

// Hash is the hex SHA-256 of the exact policy file bytes. Log records carry it.
func Hash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Sign makes the detached signature file for a policy. It refuses a policy
// that does not parse or that policy check refuses, and a key that is not the
// deployment's admin key.
func Sign(policyBytes []byte, priv ed25519.PrivateKey, cfg *signed.Config) ([]byte, error) {
	p, err := Parse(policyBytes)
	if err != nil {
		return nil, err
	}
	if r := Check(p); !r.OK() {
		return nil, fmt.Errorf("%w: policy check refused it: %s", ErrFile, r.Refusals[0])
	}
	if signed.KeyID(priv.Public().(ed25519.PublicKey)) != cfg.AdminKeySHA256 {
		return nil, fmt.Errorf("%w: its SHA-256 is not the admin_key_sha256 in the gateway config", ErrAdminKeyWrong)
	}
	body, _ := json.Marshal(signature{PolicySHA256: Hash(policyBytes), Serial: p.Serial, NotAfter: p.NotAfter})
	return signed.Sign(priv, signed.TypePolicy, cfg.DeploymentID, body)
}

// Seen is the highest serial the gateway has accepted for a policy file, and
// the hash of the policy that carried it. The zero value means none yet.
type Seen struct {
	Serial int64
	SHA256 string
}

// LoadSigned parses a policy only when sig is a valid fhirctl.policy.v1
// signature by the deployment's admin key over these exact bytes, its serial
// is not lower than the one already seen (and, when equal, it is the same
// policy), and now is before its not_after date. It returns the policy and
// its hash.
//
// The serial check is only as good as the Seen value the caller keeps. A
// caller that forgets the last serial accepts an older signed policy.
func LoadSigned(policyBytes, sig []byte, cfg *signed.Config, seen Seen, now time.Time) (*Policy, string, error) {
	body, _, err := signed.Verify(sig, signed.Expect{
		Type: signed.TypePolicy, DeploymentID: cfg.DeploymentID, KeyIDs: []string{cfg.AdminKeySHA256},
	})
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrNotSigned, err)
	}
	var s signature
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, "", fmt.Errorf("%w: payload: %v", ErrNotSigned, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, "", fmt.Errorf("%w: extra data in payload", ErrNotSigned)
	}
	h := Hash(policyBytes)
	if s.PolicySHA256 != h {
		return nil, "", ErrChanged
	}
	p, err := Parse(policyBytes)
	if err != nil {
		return nil, "", err
	}
	if p.Serial != s.Serial || !p.NotAfter.Equal(s.NotAfter) {
		return nil, "", fmt.Errorf("%w: serial or not_after differ from the signature", ErrChanged)
	}
	if p.Serial < seen.Serial {
		return nil, "", fmt.Errorf("%w: serial %d, already used %d", ErrSerialTooLow, p.Serial, seen.Serial)
	}
	if p.Serial == seen.Serial && seen.SHA256 != "" && seen.SHA256 != h {
		return nil, "", fmt.Errorf("%w: serial %d", ErrSerialReused, p.Serial)
	}
	if !now.Before(p.NotAfter) {
		return nil, "", fmt.Errorf("%w: %s", ErrExpired, p.NotAfter.UTC().Format(time.RFC3339))
	}
	return p, h, nil
}
