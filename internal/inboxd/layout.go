package inboxd

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
)

// Group names of the two inboxes (R-P8).
const (
	GroupBinders  = "fhirctl-binders"
	GroupRevokers = "fhirctl-revokers"
)

// File modes set explicitly, whatever the umask. On macOS a writer with
// umask 077 and no chmod left 0600, which the gateway could not read
// (measured 28 Nov 2026, setup trial row S3).
const (
	InboxFileMode   = 0o640 // pending inbox files (R-P10)
	OutcomeFileMode = 0o640 // outcome files, readable by the inbox group
	StoreFileMode   = 0o600 // copies in the binding folder and revoke store
	HeartbeatMode   = 0o600 // R-V56
)

// Layout names every path under the state folder (R-V54, R-V56).
type Layout struct{ State string }

// Inbox is the folder above both inboxes.
func (l Layout) Inbox() string { return filepath.Join(l.State, "inbox") }

// Bindings is the binding inbox (group fhirctl-binders, 3770).
func (l Layout) Bindings() string { return filepath.Join(l.State, "inbox", "bindings") }

// Revoke is the revoke inbox (group fhirctl-revokers, 3770).
func (l Layout) Revoke() string { return filepath.Join(l.State, "inbox", "revoke") }

// Rejected holds refused entries (gateway user, 0700).
func (l Layout) Rejected() string { return filepath.Join(l.State, "inbox", "rejected") }

// Outcome is the outcome folder for an inbox (0750).
func (l Layout) Outcome(revoke bool) string {
	if revoke {
		return filepath.Join(l.State, "inbox", "outcome-revoke")
	}
	return filepath.Join(l.State, "inbox", "outcome-bindings")
}

// Lock is the inboxd lock file.
func (l Layout) Lock() string { return filepath.Join(l.State, "inbox", ".lock") }

// BindingStore is the protected binding folder.
func (l Layout) BindingStore() string { return filepath.Join(l.State, "bindings") }

// RevokeStore is the protected revoke store.
func (l Layout) RevokeStore() string { return filepath.Join(l.State, "revoke-store") }

// Seen is the revoke seen set (R-C9).
func (l Layout) Seen() string { return filepath.Join(l.State, "revoke-seen") }

// Heartbeat is the inboxd heartbeat file.
func (l Layout) Heartbeat() string { return filepath.Join(l.State, "inboxd.heartbeat") }

// NameHash is the hex SHA-256 of an inbox entry name. Logs and outcome files
// carry it, never the name (R-V54).
func NameHash(name string) string {
	h := sha256.Sum256([]byte(name))
	return hex.EncodeToString(h[:])
}
