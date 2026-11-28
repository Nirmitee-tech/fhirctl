package policy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// Release decides whether one resource may reach the agent, and returns it
// with only the allowed fields.
//
// Order: the type must be readable; any sensitive label not allowed with a
// reason, and any unknown or malformed label, withholds it; a category or
// code on the deny lists withholds it; then the field rules apply.
//
// What it does not catch: sensitive content nobody labelled or coded. An
// unlabelled record is released unless a type, category or code rule
// withholds it. fhirctl does not decide whether a record falls under 42 CFR
// Part 2, psychotherapy note rules or state law.
func (a *Agent) Release(raw []byte) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%w: not a JSON resource", ErrWithheld)
	}
	t, _ := m["resourceType"].(string)
	if err := a.CheckRead(t); err != nil {
		return nil, err
	}
	if res := a.labels.Release(raw); !res.Released {
		return nil, fmt.Errorf("%w: %s", ErrWithheld, res.Reason)
	}
	if c, ok := a.denied(m); ok {
		return nil, fmt.Errorf("%w: %s %s|%s is on the deny list", ErrWithheld, c.kind, c.System, c.Code)
	}
	out, err := a.filterResource(m, 0)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

type hit struct {
	Coding
	kind string
}

// denied looks for a denied category or code on the resource and on each
// contained resource.
func (a *Agent) denied(m map[string]any) (hit, bool) {
	for _, c := range codings(m["category"]) {
		if containsCoding(a.DenyCategories, c) {
			return hit{c, "category"}, true
		}
	}
	for _, c := range codings(m["code"]) {
		if containsCoding(a.DenyCodes, c) {
			return hit{c, "code"}, true
		}
	}
	if list, ok := m["contained"].([]any); ok {
		for _, x := range list {
			if cm, ok := x.(map[string]any); ok {
				if h, ok := a.denied(cm); ok {
					return h, true
				}
			}
		}
	}
	return hit{}, false
}

// codings collects system|code pairs from a CodeableConcept or a list of them.
func codings(v any) []Coding {
	var out []Coding
	switch t := v.(type) {
	case []any:
		for _, e := range t {
			out = append(out, codings(e)...)
		}
	case map[string]any:
		list, _ := t["coding"].([]any)
		for _, e := range list {
			cm, _ := e.(map[string]any)
			s, _ := cm["system"].(string)
			c, _ := cm["code"].(string)
			out = append(out, Coding{System: s, Code: c})
		}
	}
	return out
}

func containsCoding(list []Coding, c Coding) bool {
	for _, d := range list {
		if d == c {
			return true
		}
	}
	return false
}

// Count is what a count tool returns: an exact total, or "fewer than N".
type Count struct {
	Total     int `json:"total,omitempty"`
	FewerThan int `json:"fewer_than,omitempty"`
}

// CountOf turns the number of resources the agent would receive, after every
// rule, into what it may be told. It never uses an upstream count.
func (a *Agent) CountOf(n int) Count {
	if n < a.MinCount {
		return Count{FewerThan: a.MinCount}
	}
	return Count{Total: n}
}

// CountQuery builds the query for a count inside the bound patient. The
// gateway adds the patient parameter itself. A query that names a patient
// parameter at all is refused, since that could only widen or move the set.
func (a *Agent) CountQuery(t, q, patientID string) (string, error) {
	if err := a.CheckSearch(t, q, 0); err != nil {
		return "", err
	}
	rule := a.Read[t]
	if len(rule.PatientParams) == 0 {
		return "", fmt.Errorf("%w: %s has no patient parameter, so it cannot be counted for a patient", ErrParamNotAllow, t)
	}
	params, _ := ParseSearch(q)
	for _, p := range params {
		if contains(rule.PatientParams, p.Name) {
			return "", fmt.Errorf("%w: a count may not name %s; the gateway sets the patient", ErrParamNotAllow, p.Name)
		}
	}
	add := rule.PatientParams[0] + "=" + url.QueryEscape("Patient/"+patientID)
	if q = strings.Trim(q, "&"); q == "" {
		return add, nil
	}
	return q + "&" + add, nil
}

// CleanBundle removes what an upstream search result says about records the
// agent did not get: Bundle.total, Bundle.link and entry.search.score. It
// keeps only the entries in kept (resources already passed through Release),
// and sets total to their number.
func CleanBundle(kept [][]byte) ([]byte, error) {
	entries := make([]map[string]json.RawMessage, 0, len(kept))
	for _, r := range kept {
		if !json.Valid(r) {
			return nil, fmt.Errorf("%w: entry is not JSON", ErrWithheld)
		}
		entries = append(entries, map[string]json.RawMessage{"resource": r})
	}
	return json.Marshal(map[string]any{
		"resourceType": "Bundle", "type": "searchset", "total": len(entries), "entry": entries,
	})
}
