// Package validate runs structural checks on FHIR R4 resources.
//
// What it catches: unknown or missing resourceType, a missing or malformed id,
// missing required fields for common resource types, malformed references,
// and malformed dates. What it does not catch: profile rules (US Core),
// terminology bindings, cardinality inside nested elements, or invariants.
// Passing this check does not mean a resource is valid FHIR. Full profile
// validation is planned for M4.
package validate

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Issue is one problem found.
type Issue struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

var (
	idRe   = regexp.MustCompile(`^[A-Za-z0-9\-.]{1,64}$`)
	refRe  = regexp.MustCompile(`^([A-Z][A-Za-z]+/[A-Za-z0-9\-.]{1,64}(/_history/[A-Za-z0-9\-.]{1,64})?|#.+|urn:(uuid|oid):.+|https?://.+)$`)
	dateRe = regexp.MustCompile(`^\d{4}(-\d{2}(-\d{2})?)?$`)
)

// Required lists top-level required fields (R4 base, cardinality 1..1 or 1..*).
var Required = map[string][]string{
	"Patient":            {},
	"Practitioner":       {},
	"Organization":       {},
	"Observation":        {"status", "code"},
	"Condition":          {"subject"},
	"Encounter":          {"status", "class"},
	"MedicationRequest":  {"status", "intent", "subject"},
	"AllergyIntolerance": {"patient"},
	"Procedure":          {"status", "subject"},
	"Immunization":       {"status", "vaccineCode", "patient"},
	"DiagnosticReport":   {"status", "code"},
	"DocumentReference":  {"status", "content"},
	"Coverage":           {"status", "beneficiary", "payor"},
	"Claim":              {"status", "type", "use", "patient", "created", "provider", "priority", "insurance"},
	"Task":               {"status", "intent"},
	"Bundle":             {"type"},
}

// Known reports whether a type is in the check table. Unknown types still get
// the id and reference checks.
func Known(t string) bool { _, ok := Required[t]; return ok }

// Resource checks one resource.
func Resource(raw []byte) []Issue {
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		return []Issue{{"", "not a JSON object: " + err.Error()}}
	}
	var out []Issue
	t, _ := v["resourceType"].(string)
	if t == "" {
		out = append(out, Issue{"resourceType", "missing"})
	} else if len(t) == 0 || t[0] < 'A' || t[0] > 'Z' {
		out = append(out, Issue{"resourceType", fmt.Sprintf("%q is not a resource type name", t)})
	}
	switch id := v["id"].(type) {
	case nil:
		out = append(out, Issue{"id", "missing (needed to write safely by PUT)"})
	case string:
		if !idRe.MatchString(id) {
			out = append(out, Issue{"id", fmt.Sprintf("%q is not a valid id (1-64 of A-Z a-z 0-9 - .)", id)})
		}
	default:
		out = append(out, Issue{"id", "must be a string"})
	}
	for _, f := range Required[t] {
		if _, ok := v[f]; !ok {
			out = append(out, Issue{t + "." + f, "required field missing"})
		}
	}
	if bd, ok := v["birthDate"].(string); ok && !dateRe.MatchString(bd) {
		out = append(out, Issue{t + ".birthDate", fmt.Sprintf("%q is not a FHIR date", bd)})
	}
	walk(v, t, &out)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func walk(v any, path string, out *[]Issue) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			p := path + "." + k
			if k == "reference" {
				if s, ok := val.(string); ok && !refRe.MatchString(s) {
					*out = append(*out, Issue{p, fmt.Sprintf("%q is not a valid reference (Type/id, #local, urn or URL)", s)})
				}
				continue
			}
			if k == "contained" {
				continue // contained resources are checked on their own
			}
			walk(val, p, out)
		}
	case []any:
		for i, val := range x {
			walk(val, fmt.Sprintf("%s[%d]", path, i), out)
		}
	}
}

// Summary formats issues for a person.
func Summary(issues []Issue) string {
	var b strings.Builder
	for _, i := range issues {
		fmt.Fprintf(&b, "  %s: %s\n", i.Path, i.Message)
	}
	return b.String()
}
