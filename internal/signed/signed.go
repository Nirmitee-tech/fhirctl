// Package signed is the one format for every file fhirctl signs for the
// gateway: policies, bindings, approvals, raw grants, attestations, revoke
// entries, checkpoints and host checks.
//
// Each signed file is a small JSON envelope. The signature covers a fixed
// prefix, the payload type (for example "fhirctl.policy.v1"), the deployment
// ID, the key ID and the exact payload bytes. So a signature made for one kind
// of file, or for another deployment, never verifies as another kind or for
// this deployment, even when the payload bytes are the same. Keys are Ed25519.
//
// What it catches: a payload presented as the wrong kind, a payload from
// another deployment, a key that is not trusted, a key ID that does not match
// its public key, any change to the payload, and unknown or duplicate fields
// in the envelope.
//
// What it does not catch: replay of an old, validly signed file of the right
// kind. Serial numbers and expiry dates inside each payload handle that, and
// the caller must check them. It also says nothing about who holds the
// private key.
package signed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Payload types. The version is part of the type, so a new layout gets a new
// type string and old verifiers refuse it.
const (
	TypeApproval    = "fhirctl.approval.v1"
	TypeBinding     = "fhirctl.binding.v1"
	TypeRawGrant    = "fhirctl.rawgrant.v1"
	TypePolicy      = "fhirctl.policy.v1"
	TypeAttestation = "fhirctl.attestation.v1"
	TypeRevoke      = "fhirctl.revoke.v1"
	TypeCheckpoint  = "fhirctl.checkpoint.v1"
	TypeHostCheck   = "fhirctl.hostcheck.v1"
)

// Types lists every payload type this version knows.
var Types = []string{TypeApproval, TypeBinding, TypeRawGrant, TypePolicy,
	TypeAttestation, TypeRevoke, TypeCheckpoint, TypeHostCheck}

func knownType(t string) bool {
	for _, k := range Types {
		if k == t {
			return true
		}
	}
	return false
}

// MaxSize is the largest signed file accepted, in bytes.
const MaxSize = 1 << 20

// domain is the fixed prefix of every signed message. It keeps these
// signatures apart from any other Ed25519 use of the same key, such as audit
// logs.
const domain = "fhirctl signed payload\x00"

// Errors. Each wraps a plain explanation.
var (
	ErrMalformed       = errors.New("signed file could not be read")
	ErrWrongType       = errors.New("signed file is the wrong kind")
	ErrWrongDeployment = errors.New("signed file belongs to another deployment")
	ErrUnknownKey      = errors.New("signed file was signed by a key that is not trusted here")
	ErrBadSignature    = errors.New("signature does not match the file")
)

// Envelope is a signed file as stored on disk.
type Envelope struct {
	Type         string `json:"type"`
	DeploymentID string `json:"deployment_id"`
	KeyID        string `json:"key_id"`
	PublicKey    string `json:"public_key"`
	Payload      string `json:"payload"`
	Signature    string `json:"signature"`
}

// KeyID is the hex SHA-256 of a public key. The gateway config stores the
// admin key this way, and policies list approver keys this way.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])
}

// ValidDeploymentID reports whether s has the form `gateway init` makes:
// 32 lowercase hex characters.
func ValidDeploymentID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func message(typ, deployment, keyID string, payload []byte) []byte {
	var b bytes.Buffer
	b.WriteString(domain)
	for _, s := range []string{typ, deployment, keyID} {
		b.WriteString(s)
		b.WriteByte(0)
	}
	b.Write(payload)
	return b.Bytes()
}

// Sign makes a signed file of type typ for the deployment.
func Sign(priv ed25519.PrivateKey, typ, deploymentID string, payload []byte) ([]byte, error) {
	if !knownType(typ) {
		return nil, fmt.Errorf("%w: unknown type %q", ErrMalformed, typ)
	}
	if !ValidDeploymentID(deploymentID) {
		return nil, fmt.Errorf("%w: deployment ID %q is not 32 hex characters", ErrMalformed, deploymentID)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: private key has the wrong size", ErrMalformed)
	}
	pub := priv.Public().(ed25519.PublicKey)
	id := KeyID(pub)
	sig := ed25519.Sign(priv, message(typ, deploymentID, id, payload))
	env := Envelope{
		Type: typ, DeploymentID: deploymentID, KeyID: id,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(out)+1 > MaxSize {
		return nil, fmt.Errorf("%w: signed file would be over %d bytes", ErrMalformed, MaxSize)
	}
	return append(out, '\n'), nil
}

// Parsed is a parsed but not yet verified envelope.
type Parsed struct {
	Envelope
	Pub     ed25519.PublicKey
	Body    []byte
	sigByte []byte
}

// Parse reads an envelope strictly: one JSON object, no unknown or duplicate
// fields, every field present and well formed. It does not check the
// signature; use Verify for that.
func Parse(data []byte) (*Parsed, error) {
	if len(data) > MaxSize {
		return nil, fmt.Errorf("%w: over %d bytes", ErrMalformed, MaxSize)
	}
	if err := noDuplicateKeys(data); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var env Envelope
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: extra data after the signed object", ErrMalformed)
	}
	if !knownType(env.Type) {
		return nil, fmt.Errorf("%w: unknown type %q", ErrMalformed, env.Type)
	}
	if !ValidDeploymentID(env.DeploymentID) {
		return nil, fmt.Errorf("%w: deployment ID is not 32 hex characters", ErrMalformed)
	}
	p := &Parsed{Envelope: env}
	var err error
	pub, err := base64.StdEncoding.Strict().DecodeString(env.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: public key is not a base64 Ed25519 key", ErrMalformed)
	}
	p.Pub = pub
	if p.Body, err = base64.StdEncoding.Strict().DecodeString(env.Payload); err != nil {
		return nil, fmt.Errorf("%w: payload is not base64", ErrMalformed)
	}
	if p.sigByte, err = base64.StdEncoding.Strict().DecodeString(env.Signature); err != nil || len(p.sigByte) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: signature is not a base64 Ed25519 signature", ErrMalformed)
	}
	if env.KeyID != KeyID(p.Pub) {
		return nil, fmt.Errorf("%w: key ID does not match the public key", ErrMalformed)
	}
	return p, nil
}

// noDuplicateKeys refuses an object that names a field twice. Go's decoder
// keeps the last one silently, which would let two readers disagree.
func noDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("not a JSON object")
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		k, _ := tok.(string)
		if seen[k] {
			return fmt.Errorf("field %q appears twice", k)
		}
		seen[k] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return err
		}
	}
	return nil
}

// Expect says what a verifier will accept.
type Expect struct {
	Type         string   // the one payload type the caller reads
	DeploymentID string   // from the gateway config
	KeyIDs       []string // trusted key IDs (hex SHA-256 of each public key)
}

// Verify parses data, checks it is the expected kind for this deployment,
// signed by a trusted key, and returns the payload bytes and the key ID that
// signed them.
func Verify(data []byte, want Expect) (payload []byte, keyID string, err error) {
	p, err := Parse(data)
	if err != nil {
		return nil, "", err
	}
	if p.Type != want.Type {
		return nil, "", fmt.Errorf("%w: expected %s, got %s", ErrWrongType, want.Type, p.Type)
	}
	if p.DeploymentID != want.DeploymentID {
		return nil, "", fmt.Errorf("%w: file is for deployment %s, this config is %s", ErrWrongDeployment, p.DeploymentID, want.DeploymentID)
	}
	trusted := false
	for _, k := range want.KeyIDs {
		trusted = trusted || k == p.KeyID
	}
	if !trusted {
		return nil, "", fmt.Errorf("%w: key %s", ErrUnknownKey, p.KeyID)
	}
	if !ed25519.Verify(p.Pub, message(p.Type, p.DeploymentID, p.KeyID, p.Body), p.sigByte) {
		return nil, "", ErrBadSignature
	}
	return p.Body, p.KeyID, nil
}
