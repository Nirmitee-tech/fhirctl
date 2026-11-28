package gwlog

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The audit key uses the format of `fhirctl audit keygen`: the .key file
// holds the hex Ed25519 private key, the .pub file the hex public key.

// ReadAuditKey reads a hex Ed25519 private key file.
func ReadAuditKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%s is not an audit key; make one with `fhirctl audit keygen NAME`", path)
	}
	return ed25519.PrivateKey(k), nil
}

// ReadAuditPub reads a hex Ed25519 public key file.
func ReadAuditPub(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%s is not an audit public key (the .pub file from `fhirctl audit keygen`)", path)
	}
	return ed25519.PublicKey(k), nil
}

// ReadHMACKeys reads every *.key file in dir. Each holds one HMAC key in hex
// (at least 32 bytes). Keys are returned by key ID. Rotated keys stay in
// the folder as long as any record uses them.
func ReadHMACKeys(dir string) (map[string][]byte, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.key"))
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			return nil, err
		}
		k, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(k) < 32 {
			return nil, fmt.Errorf("%s is not an HMAC key (64 or more hex characters)", n)
		}
		out[HMACKeyID(k)] = k
	}
	return out, nil
}
