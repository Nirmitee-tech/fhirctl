// Package policy decides what an AI agent may read or write.
//
// The rules are deny-by-default. An agent sees only listed resource types and
// fields. Every write needs a human approval token, checked by the caller's
// Approver. Bulk export is never allowed for agents.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Policy is loaded from a policy file. A field list of ["*"] allows all fields.
type Policy struct {
	Read       map[string][]string `json:"read"`
	MaxPerCall int                 `json:"maxPerCall"`
	WriteTypes []string            `json:"writeTypes"`
}

// Errors returned by checks. Each refusal is meant to be logged by the caller.
var (
	ErrTypeNotAllowed = errors.New("resource type not allowed by policy")
	ErrTooMany        = errors.New("request is over the per-call record limit")
	ErrNeedsApproval  = errors.New("write needs a human approval")
	ErrBulkForbidden  = errors.New("bulk export is not available to agents")
)

// Load parses and checks a policy.
func Load(b []byte) (*Policy, error) {
	var p Policy
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("policy file: %w", err)
	}
	if p.MaxPerCall <= 0 {
		return nil, errors.New("policy file: maxPerCall must be above 0")
	}
	return &p, nil
}

// CheckSearch allows a search of type t returning up to count records.
func (p *Policy) CheckSearch(t string, count int) error {
	if _, ok := p.Read[t]; !ok {
		return fmt.Errorf("%w: %s", ErrTypeNotAllowed, t)
	}
	if count > p.MaxPerCall {
		return fmt.Errorf("%w: %d > %d", ErrTooMany, count, p.MaxPerCall)
	}
	return nil
}

// CheckBulk always refuses for agents.
func (p *Policy) CheckBulk() error { return ErrBulkForbidden }

// Approver confirms a human approved a specific write. It must check that the
// token belongs to this exact change, not only that a token exists.
type Approver interface {
	Approved(token string, resourceType string, body []byte) bool
}

// CheckWrite allows a write only for listed types with a valid approval.
func (p *Policy) CheckWrite(t string, body []byte, token string, a Approver) error {
	allowed := false
	for _, w := range p.WriteTypes {
		allowed = allowed || w == t
	}
	if !allowed {
		return fmt.Errorf("%w: write %s", ErrTypeNotAllowed, t)
	}
	if token == "" || a == nil || !a.Approved(token, t, body) {
		return ErrNeedsApproval
	}
	return nil
}

// Filter returns the resource with only the allowed top-level fields.
// resourceType and id are always kept.
func (p *Policy) Filter(raw []byte) ([]byte, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	var t string
	_ = json.Unmarshal(m["resourceType"], &t)
	fields, ok := p.Read[t]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrTypeNotAllowed, t)
	}
	if len(fields) == 1 && fields[0] == "*" {
		return raw, nil
	}
	keep := map[string]bool{"resourceType": true, "id": true}
	for _, f := range fields {
		keep[f] = true
	}
	for k := range m {
		if !keep[k] {
			delete(m, k)
		}
	}
	return json.Marshal(m)
}
