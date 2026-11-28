package policy

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Param is one search parameter from a query string.
type Param struct {
	Name     string // without modifier
	Modifier string // after ':' in the name, if any
	Value    string
}

// MaxQuery is the longest query string accepted, in bytes.
const MaxQuery = 8192

// forbidden parameters are refused even when a policy lists them. Each can
// pull in records outside the bound patient, or return data the field rules
// would not have allowed.
var forbidden = map[string]string{
	"_include":       "pulls in other resources",
	"_revinclude":    "pulls in other resources",
	"_has":           "searches through other resources",
	"_contained":     "searches inside contained resources",
	"_containedType": "searches inside contained resources",
	"_elements":      "chooses fields outside the field rules",
	"_summary":       "chooses fields outside the field rules",
	"_query":         "runs a named server query",
	"_list":          "searches through a List",
	"_type":          "searches across types",
}

// broadText parameters search across all of a resource's text. They are
// allowed only when the field rule for the type hides nothing.
var broadText = map[string]bool{"_text": true, "_content": true, "_filter": true}

// ParseSearch splits a query string ("patient=123&code=abc") into
// parameters. It refuses a malformed string. Names keep their case.
func ParseSearch(q string) ([]Param, error) {
	if len(q) > MaxQuery {
		return nil, fmt.Errorf("%w: query is over %d bytes", ErrParamNotAllow, MaxQuery)
	}
	var out []Param
	for _, part := range strings.Split(q, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		name, err := url.QueryUnescape(k)
		if err != nil {
			return nil, fmt.Errorf("%w: %q is not a valid parameter name", ErrParamNotAllow, k)
		}
		val, err := url.QueryUnescape(v)
		if err != nil {
			return nil, fmt.Errorf("%w: value of %q is not valid", ErrParamNotAllow, name)
		}
		p := Param{Name: name, Value: val}
		if n, mod, ok := strings.Cut(name, ":"); ok {
			p.Name, p.Modifier = n, mod
		}
		if p.Name == "" {
			return nil, fmt.Errorf("%w: a parameter has no name", ErrParamNotAllow)
		}
		out = append(out, p)
	}
	return out, nil
}

func checkParamName(s string) error {
	if why, ok := forbidden[s]; ok {
		return fmt.Errorf("search parameter %s is never allowed: it %s", s, why)
	}
	if strings.HasPrefix(s, "_has") {
		return fmt.Errorf("search parameter %s is never allowed: it searches through other resources", s)
	}
	if s == "" || strings.ContainsAny(s, ".:") {
		return fmt.Errorf("search parameter %q must be a plain name, with no chain or modifier", s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return fmt.Errorf("search parameter %q may only use letters, digits, '_' and '-'", s)
		}
	}
	return nil
}

// CheckSearch allows a search of type t with the query q returning up to
// count records. Every parameter must be listed for the type. Chained
// parameters, modifiers other than a type on a patient parameter, and the
// forbidden parameters are refused.
func (a *Agent) CheckSearch(t, q string, count int) error {
	if err := a.CheckRead(t); err != nil {
		return err
	}
	if count > a.Limits.MaxPerCall {
		return fmt.Errorf("%w: %d > %d", ErrTooMany, count, a.Limits.MaxPerCall)
	}
	params, err := ParseSearch(q)
	if err != nil {
		return err
	}
	rule := a.Read[t]
	for _, p := range params {
		if p.Name == "_count" {
			n, err := strconv.Atoi(p.Value)
			if err != nil || n < 0 || n > a.Limits.MaxPerCall {
				return fmt.Errorf("%w: _count must be a number from 0 to %d", ErrTooMany, a.Limits.MaxPerCall)
			}
			continue
		}
		if err := checkParamName(p.Name); err != nil {
			return fmt.Errorf("%w: %v", ErrParamNotAllow, err)
		}
		if !contains(rule.Search, p.Name) {
			return fmt.Errorf("%w: %s on %s", ErrParamNotAllow, p.Name, t)
		}
		if p.Modifier != "" && !(contains(rule.PatientParams, p.Name) && p.Modifier == "Patient") {
			return fmt.Errorf("%w: modifier :%s on %s", ErrParamNotAllow, p.Modifier, p.Name)
		}
		if broadText[p.Name] && a.fields[t].hidesAnything() {
			return fmt.Errorf("%w: %s searches fields hidden from this agent", ErrParamNotAllow, p.Name)
		}
		if p.Name == "_sort" {
			for _, key := range strings.Split(p.Value, ",") {
				key = strings.TrimPrefix(key, "-")
				if targets, ok := searchTarget(t, key); !ok || !contains(rule.Search, key) || a.hiddenTarget(t, targets) != "" {
					return fmt.Errorf("%w: _sort on %q", ErrParamNotAllow, key)
				}
			}
		}
	}
	return nil
}

// hiddenTarget returns the first target element that the field rule hides,
// or "" when every target is visible.
func (a *Agent) hiddenTarget(t string, targets []string) string {
	tree := a.fields[t]
	for _, el := range targets {
		if el == "" {
			continue
		}
		if !tree.covers(strings.Split(el, ".")) {
			return el
		}
	}
	return ""
}

// Search parameter targets. A search on a parameter reveals whether the
// element it searches matches, so a parameter is safe only when its target
// element is visible. This table covers the common parameters of the common
// types. A parameter that is not in it cannot be checked, so `policy check`
// refuses it.
var commonTargets = map[string][]string{
	"_id":          {""}, // id is always visible
	"_lastUpdated": {"meta.lastUpdated"},
	"_tag":         {"meta.tag"},
	"_security":    {"meta.security"},
	"_profile":     {"meta.profile"},
	"_sort":        {""}, // checked per value at search time
	"_count":       {""}, // page size only
	"identifier":   {"identifier"},
	"status":       {"status"},
	"category":     {"category"},
	"code":         {"code"},
	"encounter":    {"encounter"},
}

var typeTargets = map[string]map[string][]string{
	"Patient": {
		"name": {"name"}, "family": {"name"}, "given": {"name"}, "birthdate": {"birthDate"},
		"gender": {"gender"}, "address": {"address"}, "address-city": {"address"},
		"address-postalcode": {"address"}, "address-state": {"address"}, "phone": {"telecom"},
		"email": {"telecom"}, "telecom": {"telecom"}, "active": {"active"},
		"general-practitioner": {"generalPractitioner"}, "organization": {"managingOrganization"},
		"deceased": {"deceased[x]"}, "language": {"communication"},
	},
	"Observation": {
		"patient": {"subject"}, "subject": {"subject"}, "date": {"effective[x]"},
		"value-quantity": {"value[x]"}, "value-concept": {"value[x]"}, "value-string": {"value[x]"},
		"performer": {"performer"}, "based-on": {"basedOn"}, "component-code": {"component.code"},
	},
	"Condition": {
		"patient": {"subject"}, "subject": {"subject"}, "clinical-status": {"clinicalStatus"},
		"verification-status": {"verificationStatus"}, "onset-date": {"onset[x]"},
		"recorded-date": {"recordedDate"}, "severity": {"severity"}, "body-site": {"bodySite"},
	},
	"Encounter": {
		"patient": {"subject"}, "subject": {"subject"}, "date": {"period"}, "class": {"class"},
		"type": {"type"}, "participant": {"participant"}, "reason-code": {"reasonCode"},
		"service-provider": {"serviceProvider"},
	},
	"MedicationRequest": {
		"patient": {"subject"}, "subject": {"subject"}, "authoredon": {"authoredOn"},
		"intent": {"intent"}, "medication": {"medication[x]"}, "requester": {"requester"},
	},
	"AllergyIntolerance": {
		"patient": {"patient"}, "clinical-status": {"clinicalStatus"}, "criticality": {"criticality"},
		"date": {"recordedDate"}, "type": {"type"},
	},
	"Procedure": {
		"patient": {"subject"}, "subject": {"subject"}, "date": {"performed[x]"},
		"performer": {"performer"},
	},
	"Immunization": {
		"patient": {"patient"}, "date": {"occurrence[x]"}, "vaccine-code": {"vaccineCode"},
	},
	"DiagnosticReport": {
		"patient": {"subject"}, "subject": {"subject"}, "date": {"effective[x]"},
		"result": {"result"}, "conclusion": {"conclusionCode"},
	},
	"DocumentReference": {
		"patient": {"subject"}, "subject": {"subject"}, "date": {"date"}, "type": {"type"},
		"author": {"author"}, "description": {"description"},
	},
	"Task": {
		"patient": {"for"}, "subject": {"for"}, "owner": {"owner"}, "authored-on": {"authoredOn"},
		"intent": {"intent"}, "priority": {"priority"}, "focus": {"focus"},
	},
	"Practitioner": {
		"name": {"name"}, "family": {"name"}, "given": {"name"}, "active": {"active"},
	},
	"Organization": {
		"name": {"name"}, "type": {"type"}, "active": {"active"}, "address": {"address"},
	},
}

// searchTarget returns the element paths a parameter searches on type t.
func searchTarget(t, param string) ([]string, bool) {
	if broadText[param] {
		return nil, true
	}
	if m, ok := typeTargets[t]; ok {
		if el, ok := m[param]; ok {
			return el, true
		}
	}
	el, ok := commonTargets[param]
	return el, ok
}
