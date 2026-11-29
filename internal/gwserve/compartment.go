package gwserve

import (
	"strings"
)

// personTypes are the types whose references must stay inside the bound set.
var personTypes = map[string]bool{"Patient": true, "RelatedPerson": true, "Person": true}

// compartment checks one resource against the bound patients (R-V9).
//
// A resource passes when every reference to a Patient, RelatedPerson or
// Person, at any depth, points to a bound Patient after normalising: an
// absolute URL on the upstream base becomes relative, and a _history suffix
// is dropped. Any urn:uuid: reference, a person-type reference on another
// base, an identifier-only reference typed as a person type, and a
// contained resource of a person type each fail. A type with no reference to
// a bound patient passes only when nonPatient lists it.
//
// The bound set holds Patient ids only, so any RelatedPerson or Person
// reference fails. What it does not catch: a person named only in free text;
// masking and scrubbing handle that, and scrubbing is not de-identification.
type compartment struct {
	base       string
	bound      map[string]bool // Patient ids
	nonPatient map[string]bool
	binding    string // the session's binding ID, for paging and revoke checks
}

func (c *compartment) normalise(ref string) string {
	if c.base != "" && strings.HasPrefix(ref, c.base+"/") {
		ref = ref[len(c.base)+1:]
	}
	if i := strings.Index(ref, "/_history/"); i >= 0 {
		ref = ref[:i]
	}
	return ref
}

// check returns "" when m passes, or a short reason code.
func (c *compartment) check(m map[string]any) string {
	t, _ := m["resourceType"].(string)
	id, _ := m["id"].(string)
	touches := false
	if t == "Patient" {
		if !c.bound[id] {
			return "patient-outside-set"
		}
		touches = true
	} else if personTypes[t] {
		return "person-type"
	}
	if list, ok := m["contained"].([]any); ok {
		for _, x := range list {
			cm, _ := x.(map[string]any)
			if ct, _ := cm["resourceType"].(string); personTypes[ct] {
				return "contained-person"
			}
		}
	}
	reason := c.walk(m, &touches, 0)
	if reason != "" {
		return reason
	}
	if !touches && !c.nonPatient[t] {
		return "no-patient-reference"
	}
	return ""
}

const maxDepth = 64

func (c *compartment) walk(v any, touches *bool, depth int) string {
	if depth > maxDepth {
		return "too-deep"
	}
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if r := c.walk(e, touches, depth+1); r != "" {
				return r
			}
		}
	case map[string]any:
		if r := c.reference(x, touches); r != "" {
			return r
		}
		for _, e := range x {
			if r := c.walk(e, touches, depth+1); r != "" {
				return r
			}
		}
	}
	return ""
}

// reference checks a map that may be a FHIR Reference.
func (c *compartment) reference(m map[string]any, touches *bool) string {
	ref, hasRef := m["reference"].(string)
	typ, _ := m["type"].(string)
	if !hasRef {
		if _, ok := m["identifier"]; ok && personTypes[typ] {
			return "identifier-only-person"
		}
		return ""
	}
	if strings.HasPrefix(strings.ToLower(ref), "urn:uuid:") || strings.HasPrefix(strings.ToLower(ref), "urn:oid:") {
		return "urn-reference"
	}
	if strings.HasPrefix(ref, "#") {
		return "" // contained; person types were refused above
	}
	n := c.normalise(ref)
	if strings.Contains(n, "://") {
		for p := range personTypes {
			if strings.Contains(n, "/"+p+"/") {
				return "person-on-other-base"
			}
		}
		if personTypes[typ] {
			return "person-on-other-base"
		}
		return ""
	}
	rt, id, _ := strings.Cut(n, "/")
	if !personTypes[rt] {
		return ""
	}
	if rt != "Patient" || !c.bound[id] {
		return "reference-outside-set"
	}
	*touches = true
	return ""
}

// tidy removes Patient.link and the display text of every reference. A
// display is free text the upstream filled in, and it can name another
// patient even on a reference to the bound one, so none is kept. It runs on
// a resource that passed check.
func (c *compartment) tidy(v any, depth int) {
	if depth > maxDepth {
		return
	}
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			c.tidy(e, depth+1)
		}
	case map[string]any:
		if t, _ := x["resourceType"].(string); t == "Patient" {
			delete(x, "link")
		}
		if _, ok := x["reference"].(string); ok {
			delete(x, "display")
		}
		for _, e := range x {
			c.tidy(e, depth+1)
		}
	}
}
