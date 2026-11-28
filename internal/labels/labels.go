// Package labels enforces FHIR sensitivity labels (meta.security).
//
// What it catches: any resource, or any resource in its contained list, that
// carries a security coding not named in the Policy. Codes it does not know,
// systems it does not know, and security data it cannot read are all withheld,
// so the check fails closed.
//
// What it does not catch: sensitive content that nobody labelled. A therapy
// note with no PSY label is released. Labels on other resources that this one
// refers to are not looked up. The confidentiality codes U, L, M and N are
// treated as no restriction and released.
package labels

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Code systems read from meta.security.
const (
	Confidentiality = "http://terminology.hl7.org/CodeSystem/v3-Confidentiality"
	ActCode         = "http://terminology.hl7.org/CodeSystem/v3-ActCode"
)

// Restricting lists the labels that withhold a resource unless allowed.
var Restricting = map[Label]string{
	{Confidentiality, "R"}:  "restricted",
	{Confidentiality, "V"}:  "very restricted",
	{ActCode, "42CFRPart2"}: "substance use disorder records (42 CFR Part 2)",
	{ActCode, "ETH"}:        "substance abuse information",
	{ActCode, "HIV"}:        "HIV/AIDS information",
	{ActCode, "PSY"}:        "psychiatry information",
	{ActCode, "PSYTHPN"}:    "psychotherapy note",
	{ActCode, "SDV"}:        "sexual assault, abuse or domestic violence information",
	{ActCode, "SEX"}:        "sexuality and reproductive health information",
	{ActCode, "SICKLE"}:     "sickle cell anemia information",
	{ActCode, "STD"}:        "sexually transmitted disease information",
	{ActCode, "SUD"}:        "substance use disorder information",
	{ActCode, "MH"}:         "mental health information",
	{ActCode, "GDIS"}:       "genetic disease information",
	{ActCode, "BH"}:         "behavioral health information",
}

// nonRestricting are confidentiality levels below R. They release.
var nonRestricting = map[Label]bool{
	{Confidentiality, "U"}: true, {Confidentiality, "L"}: true,
	{Confidentiality, "M"}: true, {Confidentiality, "N"}: true,
}

// Label is one security coding.
type Label struct {
	System string
	Code   string
}

// String is the short name used in reports: the code for the two known
// systems, otherwise "system|code".
func (l Label) String() string {
	if l.System == Confidentiality || l.System == ActCode {
		return l.Code
	}
	return l.System + "|" + l.Code
}

// Report keys for results that have no single label.
const (
	KeyMalformed = "malformed"
	KeyUnlabeled = "unlabeled"
)

// Policy lists the labels that may be released.
type Policy struct {
	allow map[Label]bool
}

// ErrUnknownLabel is returned for a short code that is not in Restricting.
var ErrUnknownLabel = errors.New("labels: unknown label")

// NewPolicy builds a policy from short codes ("R", "HIV") or full
// "system|code" entries. An empty list allows no labels.
func NewPolicy(allow ...string) (*Policy, error) {
	p := &Policy{allow: map[Label]bool{}}
	for _, a := range allow {
		a = strings.TrimSpace(a)
		if sys, code, ok := strings.Cut(a, "|"); ok {
			if sys == "" || code == "" {
				return nil, fmt.Errorf("%w: %q needs both a system and a code", ErrUnknownLabel, a)
			}
			p.allow[Label{sys, code}] = true
			continue
		}
		l, ok := short(a)
		if !ok {
			return nil, fmt.Errorf("%w: %q (use system|code for codes outside the built-in list)", ErrUnknownLabel, a)
		}
		p.allow[l] = true
	}
	return p, nil
}

func short(code string) (Label, bool) {
	for l := range Restricting {
		if l.Code == code {
			return l, true
		}
	}
	if l := (Label{Confidentiality, code}); nonRestricting[l] {
		return l, true
	}
	return Label{}, false
}

// Allows reports whether one label may be released.
func (p *Policy) Allows(l Label) bool {
	if nonRestricting[l] {
		return true
	}
	return p != nil && p.allow[l]
}

// Result is the outcome for one resource. When Released is false, Resource
// is nil and Reason says why.
type Result struct {
	Released  bool
	Resource  []byte
	Reason    string
	Labels    []Label // every label found, sorted
	Blocking  []Label // labels that caused withholding
	Malformed bool
}

type coding struct {
	System *string `json:"system"`
	Code   *string `json:"code"`
}

// Release checks one resource against the policy. It never returns the
// resource when its security data is missing a system or code, has the wrong
// shape, or uses a code the policy does not allow.
func (p *Policy) Release(raw []byte) Result {
	labels, err := read(raw)
	if err != nil {
		return Result{Reason: "withheld: security labels could not be read: " + err.Error(), Malformed: true}
	}
	var blocking []Label
	for _, l := range labels {
		if !p.Allows(l) {
			blocking = append(blocking, l)
		}
	}
	if len(blocking) > 0 {
		names := make([]string, len(blocking))
		for i, b := range blocking {
			names[i] = b.String()
			if d, ok := Restricting[b]; ok {
				names[i] += " (" + d + ")"
			} else {
				names[i] += " (not a known label)"
			}
		}
		return Result{Labels: labels, Blocking: blocking,
			Reason: "withheld: label not allowed by policy: " + strings.Join(names, ", ")}
	}
	return Result{Released: true, Resource: raw, Labels: labels}
}

type resourceMeta struct {
	Meta *struct {
		Security json.RawMessage `json:"security"`
	} `json:"meta"`
	Contained []json.RawMessage `json:"contained"`
}

// read returns the labels of a resource and its contained resources.
func read(raw []byte) ([]Label, error) {
	seen := map[Label]bool{}
	if err := readOne(raw, seen, 0); err != nil {
		return nil, err
	}
	out := make([]Label, 0, len(seen))
	for l := range seen {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out, nil
}

func readOne(raw []byte, seen map[Label]bool, depth int) error {
	if depth > 1 {
		return errors.New("contained resources nested inside contained resources")
	}
	var r resourceMeta
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	if r.Meta != nil && len(r.Meta.Security) > 0 && string(r.Meta.Security) != "null" {
		var cs []coding
		if err := json.Unmarshal(r.Meta.Security, &cs); err != nil {
			return fmt.Errorf("meta.security: %w", err)
		}
		for i, c := range cs {
			if c.System == nil || c.Code == nil || *c.System == "" || *c.Code == "" {
				return fmt.Errorf("meta.security[%d] needs a system and a code", i)
			}
			seen[Label{*c.System, *c.Code}] = true
		}
	}
	for _, c := range r.Contained {
		if err := readOne(c, seen, depth+1); err != nil {
			return fmt.Errorf("contained: %w", err)
		}
	}
	return nil
}

// Summary counts results per label for a run report. It is safe for
// concurrent use.
type Summary struct {
	mu       sync.Mutex
	released int
	withheld int
	seen     map[string]int
	blocked  map[string]int
}

// Add records one result.
func (s *Summary) Add(r Result) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen, s.blocked = map[string]int{}, map[string]int{}
	}
	if r.Released {
		s.released++
	} else {
		s.withheld++
	}
	if r.Malformed {
		s.blocked[KeyMalformed]++
	}
	if len(r.Labels) == 0 && !r.Malformed {
		s.seen[KeyUnlabeled]++
	}
	for _, l := range r.Labels {
		s.seen[l.String()]++
	}
	for _, l := range r.Blocking {
		s.blocked[l.String()]++
	}
}

// Counts is a copy of the summary.
type Counts struct {
	Released   int            `json:"released"`
	Withheld   int            `json:"withheld"`
	Seen       map[string]int `json:"seen"`       // resources carrying each label
	WithheldBy map[string]int `json:"withheldBy"` // resources withheld because of each label
}

// Counts returns the totals so far.
func (s *Summary) Counts() Counts {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := Counts{Released: s.released, Withheld: s.withheld, Seen: map[string]int{}, WithheldBy: map[string]int{}}
	for k, v := range s.seen {
		c.Seen[k] = v
	}
	for k, v := range s.blocked {
		c.WithheldBy[k] = v
	}
	return c
}
