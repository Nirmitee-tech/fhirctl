// Package policy decides what an agent program may read or write through the
// fhirctl gateway.
//
// The rules are deny-by-default. An agent sees only listed resource types and
// the fields listed for them, at any depth. Searches use only listed
// parameters. Sensitive labels withhold a resource unless a rule allows the
// label with a reason. Every write needs a human approval, checked by the
// caller's Approver. Bulk export is never allowed for agents.
//
// A policy file is JSON, read strictly: unknown keys are refused, so a typo
// never silently widens or narrows access. The gateway loads a policy only
// with a signature from the deployment's admin key (see LoadSigned).
//
// This package holds the logic only. The gateway that applies it to live
// traffic is not built yet.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/labels"
)

// Format is the value of the "format" key in every policy file.
const Format = "fhirctl.policy.v1"

// MaxFileSize is the largest policy file accepted, in bytes.
const MaxFileSize = 1 << 20

// DefaultMinCount is the smallest count reported exactly. Below it a count
// says "fewer than N".
const DefaultMinCount = 11

// Policy is a whole policy file.
type Policy struct {
	Format              string             `json:"format"`
	Description         string             `json:"description,omitempty"`
	Serial              int64              `json:"serial"`
	NotAfter            time.Time          `json:"not_after"`
	DebugUpstreamErrors bool               `json:"debug_upstream_errors,omitempty"`
	DevMarker           *Coding            `json:"dev_marker,omitempty"`
	DevServers          []string           `json:"dev_servers,omitempty"`
	Persons             map[string]*Person `json:"persons,omitempty"`
	Agents              map[string]*Agent  `json:"agents"`
}

// Coding is a FHIR system and code.
type Coding struct {
	System string `json:"system"`
	Code   string `json:"code"`
}

// Person is someone the policy names: a binder, approver, raw granter,
// revoker or a person who can hold a binding.
type Person struct {
	Keys       []Key      `json:"keys,omitempty"`
	Identities []Identity `json:"identities,omitempty"`
}

// Key is a public signing key a person uses. KeyID is the hex SHA-256 of the
// public key, as `fhirctl gateway keygen` prints it.
type Key struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
}

// Identity is a person's login at one authorization server, for HTTP agents.
type Identity struct {
	Iss string `json:"iss"`
	Sub string `json:"sub"`
}

// Agent is what one named agent may do.
type Agent struct {
	Transport           string               `json:"transport"`
	SingleAgent         bool                 `json:"single_agent,omitempty"`
	ClientIDs           []string             `json:"client_ids,omitempty"`
	Persons             []string             `json:"persons,omitempty"`
	BindablePatients    []string             `json:"bindable_patients,omitempty"`
	Binders             []string             `json:"binders,omitempty"`
	Approvers           []string             `json:"approvers,omitempty"`
	RawGranters         []string             `json:"raw_granters,omitempty"`
	Revokers            []string             `json:"revokers,omitempty"`
	Read                map[string]*ReadRule `json:"read,omitempty"`
	NonPatientTypes     []string             `json:"non_patient_types,omitempty"`
	WriteTypes          map[string]*Write    `json:"write_types,omitempty"`
	Masking             string               `json:"masking,omitempty"`
	AllowLabels         []LabelRule          `json:"allow_labels,omitempty"`
	DenyCategories      []Coding             `json:"deny_categories,omitempty"`
	DenyCodes           []Coding             `json:"deny_codes,omitempty"`
	Limits              Limits               `json:"limits"`
	MinCount            int                  `json:"min_count,omitempty"`
	MaxOpenProposals    int                  `json:"max_open_proposals,omitempty"`
	MaxProposalsPerHour int                  `json:"max_proposals_per_hour,omitempty"`
	MaxTokenLifetime    string               `json:"max_token_lifetime,omitempty"`

	name     string
	labels   *labels.Policy
	fields   map[string]*node
	writes   map[string]*node
	lifetime time.Duration
}

// ReadRule says which fields of one type an agent sees and how it may search.
type ReadRule struct {
	Fields        []string `json:"fields"`
	Search        []string `json:"search,omitempty"`
	PatientParams []string `json:"patient_params,omitempty"`
}

// Write lists the element paths an agent may propose to change in one type.
type Write struct {
	Paths []string `json:"paths"`
}

// LabelRule allows one sensitive label, with the reason it is allowed.
type LabelRule struct {
	Label  string `json:"label"`
	Reason string `json:"reason"`
}

// Limits are per-agent call limits.
type Limits struct {
	MaxPerCall int `json:"max_per_call"`
	PerMinute  int `json:"per_minute,omitempty"`
	PerDay     int `json:"per_day,omitempty"`
}

// Masking modes.
const (
	MaskingMasked = "masked"
	MaskingRaw    = "raw"
)

// Transports.
const (
	TransportStdio = "stdio"
	TransportHTTP  = "http"
)

// neverReadable types can never appear in a read rule: each can pull in
// records about other patients.
var neverReadable = map[string]bool{"Group": true, "List": true, "Bundle": true}

// Errors returned by checks. Each refusal is meant to be logged by the caller.
var (
	ErrFile           = errors.New("policy file")
	ErrTypeNotAllowed = errors.New("resource type not allowed by policy")
	ErrTooMany        = errors.New("request is over the per-call record limit")
	ErrNeedsApproval  = errors.New("write needs a human approval")
	ErrBulkForbidden  = errors.New("bulk export is not available to agents")
	ErrUnknownAgent   = errors.New("agent is not named in the policy")
	ErrParamNotAllow  = errors.New("search parameter not allowed by policy")
	ErrPathNotAllowed = errors.New("element path not allowed by policy")
	ErrBadPath        = errors.New("element path is not a plain path")
	ErrMaskedValue    = errors.New("value is a masked or scrubbed placeholder")
	ErrWithheld       = errors.New("resource withheld by policy")
)

// renamed maps keys from the first policy format to their new names.
var renamed = map[string]string{
	"maxPerCall": "limits.max_per_call",
	"writeTypes": "write_types",
}

func fileErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrFile, fmt.Sprintf(format, a...))
}

// scanKeys walks the raw JSON and refuses keys that were renamed or removed,
// and any key given twice in one object, before the strict decode runs. The
// strict decoder alone would say only "unknown field", and would keep the
// last of two duplicate keys silently.
func scanKeys(dec *json.Decoder, depth int) error {
	if depth > 64 {
		return fileErr("nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return fileErr("%v", err)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return fileErr("%v", err)
			}
			k, _ := tok.(string)
			if n, ok := renamed[k]; ok {
				return fileErr("%q was renamed to %q; all keys now use snake case", k, n)
			}
			if k == "allow_self_approval" {
				return fileErr("allow_self_approval was removed: outside --dev, the person who signed a binding and the person it names can never approve writes or grant raw mode for that session (two-person rule)")
			}
			if seen[k] {
				return fileErr("key %q appears twice in one object", k)
			}
			seen[k] = true
			if err := scanKeys(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := scanKeys(dec, depth+1); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token() // closing delimiter
	return err
}

// Parse reads a policy file strictly and checks that it is complete and
// consistent. It does not check a signature, the serial against earlier ones,
// or the expiry date; LoadSigned does those.
func Parse(b []byte) (*Policy, error) {
	if len(b) > MaxFileSize {
		return nil, fileErr("over %d bytes", MaxFileSize)
	}
	if err := scanKeys(json.NewDecoder(bytes.NewReader(b)), 0); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fileErr("%v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fileErr("extra data after the policy object")
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Policy) validate() error {
	if p.Format != Format {
		return fileErr("format must be %q, got %q", Format, p.Format)
	}
	if p.Serial < 1 {
		return fileErr("serial must be 1 or more; raise it each time you change the policy")
	}
	if p.NotAfter.IsZero() {
		return fileErr("not_after is missing; set the date after which this policy stops working")
	}
	if p.DevMarker != nil && (p.DevMarker.System == "" || p.DevMarker.Code == "") {
		return fileErr("dev_marker needs both a system and a code")
	}
	for id, per := range p.Persons {
		if per == nil {
			return fileErr("person %q is empty", id)
		}
		for _, k := range per.Keys {
			if err := checkKey(k); err != nil {
				return fileErr("person %q: %v", id, err)
			}
		}
		for _, ident := range per.Identities {
			if ident.Iss == "" || ident.Sub == "" {
				return fileErr("person %q: each identity needs iss and sub", id)
			}
		}
	}
	if len(p.Agents) == 0 {
		return fileErr("no agents are named, so nothing could use this policy")
	}
	for name, a := range p.Agents {
		if a == nil {
			return fileErr("agent %q is empty", name)
		}
		a.name = name
		if err := a.validate(p); err != nil {
			return fileErr("agent %q: %v", name, err)
		}
	}
	return nil
}

func (a *Agent) validate(p *Policy) error {
	switch a.Transport {
	case TransportStdio, TransportHTTP:
	default:
		return fmt.Errorf("transport must be %q or %q", TransportStdio, TransportHTTP)
	}
	if a.Transport == TransportHTTP && len(a.ClientIDs) == 0 {
		return errors.New("an http agent needs client_ids")
	}
	if a.Transport == TransportStdio && len(a.ClientIDs) > 0 {
		return errors.New("client_ids apply only to http agents")
	}
	if a.Limits.MaxPerCall <= 0 {
		return errors.New("limits.max_per_call must be above 0")
	}
	if a.Limits.PerMinute < 0 || a.Limits.PerDay < 0 || a.MinCount < 0 || a.MaxOpenProposals < 0 || a.MaxProposalsPerHour < 0 {
		return errors.New("limits and counts cannot be negative")
	}
	if a.MinCount == 0 {
		a.MinCount = DefaultMinCount
	}
	switch a.Masking {
	case "":
		a.Masking = MaskingMasked
	case MaskingMasked, MaskingRaw:
	default:
		return fmt.Errorf("masking must be %q or %q", MaskingMasked, MaskingRaw)
	}
	if a.MaxTokenLifetime != "" {
		d, err := time.ParseDuration(a.MaxTokenLifetime)
		if err != nil || d <= 0 {
			return fmt.Errorf("max_token_lifetime %q is not a duration such as 15m", a.MaxTokenLifetime)
		}
		a.lifetime = d
	}
	for role, list := range map[string][]string{"persons": a.Persons, "binders": a.Binders,
		"approvers": a.Approvers, "raw_granters": a.RawGranters, "revokers": a.Revokers} {
		for _, id := range list {
			per, ok := p.Persons[id]
			if !ok {
				return fmt.Errorf("%s names %q, who is not under persons", role, id)
			}
			if role != "persons" && len(per.Keys) == 0 {
				return fmt.Errorf("%s names %q, who has no key", role, id)
			}
		}
	}
	a.fields = map[string]*node{}
	for t, r := range a.Read {
		if !isTypeName(t) {
			return fmt.Errorf("read: %q is not a resource type name", t)
		}
		if neverReadable[t] {
			return fmt.Errorf("read: %s can never be readable, since it can pull in other patients' records", t)
		}
		if r == nil || len(r.Fields) == 0 {
			return fmt.Errorf("read %s: fields is empty; list the fields, or use [\"*\"] for all", t)
		}
		n, err := buildTree(r.Fields)
		if err != nil {
			return fmt.Errorf("read %s: %v", t, err)
		}
		a.fields[t] = n
		for _, s := range r.Search {
			if err := checkParamName(s); err != nil {
				return fmt.Errorf("read %s: %v", t, err)
			}
		}
		for _, pp := range r.PatientParams {
			if !contains(r.Search, pp) {
				return fmt.Errorf("read %s: patient parameter %q must also be under search", t, pp)
			}
		}
	}
	for _, t := range a.NonPatientTypes {
		if _, ok := a.Read[t]; !ok {
			return fmt.Errorf("non_patient_types lists %s, which is not under read", t)
		}
	}
	a.writes = map[string]*node{}
	for t, w := range a.WriteTypes {
		if !isTypeName(t) {
			return fmt.Errorf("write_types: %q is not a resource type name", t)
		}
		var paths []string
		if w != nil {
			paths = w.Paths
		}
		n, err := buildTree(paths)
		if err != nil {
			return fmt.Errorf("write_types %s: %v", t, err)
		}
		a.writes[t] = n
	}
	var allow []string
	for _, l := range a.AllowLabels {
		if strings.TrimSpace(l.Reason) == "" {
			return fmt.Errorf("allow_labels %q has no reason; say why this agent may see it", l.Label)
		}
		allow = append(allow, l.Label)
	}
	lp, err := labels.NewPolicy(allow...)
	if err != nil {
		return err
	}
	a.labels = lp
	for _, c := range append(append([]Coding{}, a.DenyCategories...), a.DenyCodes...) {
		if c.System == "" || c.Code == "" {
			return errors.New("each deny_categories and deny_codes entry needs a system and a code")
		}
	}
	return nil
}

func checkKey(k Key) error {
	if len(k.KeyID) != 64 || strings.Trim(k.KeyID, "0123456789abcdef") != "" {
		return fmt.Errorf("key_id %q is not 64 hex characters", k.KeyID)
	}
	if k.PublicKey == "" {
		return fmt.Errorf("key %s has no public_key", k.KeyID)
	}
	return nil
}

func isTypeName(t string) bool {
	if t == "" || t[0] < 'A' || t[0] > 'Z' {
		return false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// Agent returns the rules for one agent.
func (p *Policy) Agent(name string) (*Agent, error) {
	a, ok := p.Agents[name]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownAgent, name)
	}
	return a, nil
}

// AgentNames lists the agents in a stable order.
func (p *Policy) AgentNames() []string {
	names := make([]string, 0, len(p.Agents))
	for n := range p.Agents {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// TokenLifetime is the agent's maximum token lifetime, or 0 when not set.
func (a *Agent) TokenLifetime() time.Duration { return a.lifetime }

// CheckRead allows reading type t.
func (a *Agent) CheckRead(t string) error {
	if _, ok := a.Read[t]; !ok || neverReadable[t] {
		return fmt.Errorf("%w: %s", ErrTypeNotAllowed, t)
	}
	return nil
}

// CheckBulk always refuses for agents.
func (a *Agent) CheckBulk() error { return ErrBulkForbidden }

// Approver confirms a human approved a specific write. It must check that the
// token belongs to this exact change, not only that a token exists.
type Approver interface {
	Approved(token string, resourceType string, body []byte) bool
}

// CheckWrite allows a write only for listed types with a valid approval.
// The approval check is only as strong as the Approver passed in.
func (a *Agent) CheckWrite(t string, body []byte, token string, ap Approver) error {
	if _, ok := a.WriteTypes[t]; !ok {
		return fmt.Errorf("%w: write %s", ErrTypeNotAllowed, t)
	}
	if token == "" || ap == nil || !ap.Approved(token, t, body) {
		return ErrNeedsApproval
	}
	return nil
}
