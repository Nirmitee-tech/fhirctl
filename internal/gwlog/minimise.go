package gwlog

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
)

// Minimising rules (R-V38). The writer refuses any record that could carry a
// plain patient identifier or parameter value, so a mistake in a session
// fails loudly instead of leaking into the log.
//
// What this check catches: a field that is not on the plain list, a "_hmac"
// field whose value is not an HMAC, and long or multi-line text. What it
// cannot catch: a value on the plain list that a caller filled with the
// wrong thing, for example a patient id put in resource_ids. The callers'
// tests carry that part (T59).

// HMACPrefix starts every HMAC value in the log.
const HMACPrefix = "hm:"

// plainFields may hold plain values. Everything else must end in "_hmac".
var plainFields = map[string]bool{
	"base_url":           true, // upstream base URL of the call
	"base_urls":          true, // base URLs named by an attestation
	"resource_type":      true,
	"param_names":        true, // names only, comma separated
	"resource_ids":       true, // ids of resources other than Patient, RelatedPerson, Person
	"version_ids":        true,
	"version_before":     true,
	"version_after":      true,
	"paths":              true, // changed element paths of a write
	"refusal_code":       true,
	"policy_hash":        true,
	"attestation_hash":   true,
	"approval_id":        true,
	"approver":           true,
	"signer":             true,
	"on_behalf":          true,
	"session":            true,
	"launcher":           true,
	"count":              true,
	"hmac_key_id":        true,
	"query":              true, // report query kind, never its value
	"removed_from":       true,
	"removed_to":         true,
	"returned":           true, // count of resources returned
	"withheld":           true, // count of resources withheld
	"withheld_reason":    true, // fixed reason code
	"next_page":          true, // "yes" when a search returned a cursor
	"page_offset":        true, // records skipped for a cursor page
	"dev":                true, // the fixed --dev warning text
	"policy_hash_before": true, // the policy in force before a reload
}

// listFields hold comma-separated lists, so they may be longer than one
// plain value: a search can return many records.
var listFields = map[string]bool{"resource_ids": true, "version_ids": true, "param_names": true}

const maxList = 48 << 10

const maxPlain = 512

func plainText(s string) bool {
	if len(s) > maxPlain {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func isHMAC(v string) bool {
	h, ok := strings.CutPrefix(v, HMACPrefix)
	if !ok || len(h) != 64 {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil
}

// CheckRecord refuses a record that breaks the minimising rules.
func CheckRecord(r gwcore.LogRecord) error {
	if r.Tool == "" || !plainText(r.Tool) {
		return fmt.Errorf("log record has no tool name, or the name is not plain text")
	}
	switch r.Decision {
	case "allowed", "refused", "error":
	default:
		return fmt.Errorf("log record decision must be allowed, refused or error, got %q", r.Decision)
	}
	for _, s := range []string{r.Agent, r.Person, r.BindingID, r.Reason} {
		if !plainText(s) {
			return fmt.Errorf("log record text is too long or holds control characters")
		}
	}
	hasHMAC := false
	for k, v := range r.Fields {
		if strings.HasSuffix(k, "_hmac") {
			for _, part := range strings.Split(v, ",") {
				if !isHMAC(part) {
					return fmt.Errorf("log field %s must hold only HMAC values", k)
				}
			}
			hasHMAC = true
			continue
		}
		if !plainFields[k] {
			return fmt.Errorf("log field %s is not allowed in plain form; send it as %s_hmac", k, k)
		}
		limit := maxPlain
		if listFields[k] {
			limit = maxList
		}
		if len(v) > limit || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return fmt.Errorf("log field %s is too long or holds control characters", k)
		}
	}
	if hasHMAC && r.Fields["hmac_key_id"] == "" {
		return fmt.Errorf("log record has HMAC values but no hmac_key_id")
	}
	return nil
}

// HMAC is the keyed hash the log stores in place of a patient identifier or
// parameter value: HMAC-SHA-256 over the upstream base URL and the value.
func HMAC(key []byte, baseURL, value string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(baseURL))
	m.Write([]byte{0})
	m.Write([]byte(value))
	return HMACPrefix + hex.EncodeToString(m.Sum(nil))
}

// HMACKeyID names an HMAC key in log records without revealing it.
func HMACKeyID(key []byte) string {
	s := sha256.Sum256(append([]byte("fhirctl hmac key id\x00"), key...))
	return hex.EncodeToString(s[:8])
}
