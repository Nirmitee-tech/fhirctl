// Package gwbind makes and checks the signed files that steer the agent
// gateway: bindings (which person an agent acts for and which patients it may
// reach), the data attestation (the admin's signed statement that the
// upstream holds no PHI), and revoke, lift and reload entries.
//
// Every file is a signed envelope from internal/signed with a fixed type
// string and the deployment ID (R-V49). This package decides who may sign
// what (R-V4, R-C9, R-V28, R-V35) and what a valid payload holds. It reads no
// files and touches no OS state; callers pass bytes in.
package gwbind

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/Nirmitee-tech/fhirctl/internal/policy"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// MaxFile is the largest binding, attestation or revoke file accepted, in
// bytes (R-V54: 64 KiB).
const MaxFile = 64 << 10

// Errors. Callers match them with errors.Is; the wrapped text says which
// field or rule failed, never any patient identifier.
var (
	ErrInvalid     = errors.New("signed file is not valid")
	ErrSigner      = errors.New("signer may not sign this")
	ErrExpired     = errors.New("signed file has expired")
	ErrSerial      = errors.New("binding serial is refused")
	ErrNotInPolicy = errors.New("not allowed by the signed policy")
	ErrUpstream    = errors.New("attestation does not cover this upstream")
)

// ContentHash is the hex SHA-256 of a file's exact bytes. Copies in the
// binding folder and revoke store are named by it, and lifts name a revoke
// by it (R-V54 "Hash, not sequence").
func ContentHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// decodeStrict decodes one JSON object with no unknown fields and nothing
// after it.
func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: payload: %v", ErrInvalid, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: extra data in payload", ErrInvalid)
	}
	return nil
}

// signers maps every key ID the policy lists to its person ID.
func signers(p *policy.Policy) map[string]string {
	m := map[string]string{}
	for id, per := range p.Persons {
		if per == nil {
			continue
		}
		for _, k := range per.Keys {
			m[k.KeyID] = id
		}
	}
	return m
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// keyIDOf returns the key ID of a private key.
func keyIDOf(priv ed25519.PrivateKey) string {
	return signed.KeyID(priv.Public().(ed25519.PublicKey))
}
