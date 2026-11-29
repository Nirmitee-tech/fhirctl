package policy

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Nirmitee-tech/fhirctl/internal/mask"
)

// Report is what `fhirctl policy check` prints: a plain explanation of each
// rule, warnings to read before signing, and refusals that stop signing.
type Report struct {
	Notes    []string
	Warnings []string
	Refusals []string
}

// OK reports whether the policy has no refusals.
func (r *Report) OK() bool { return len(r.Refusals) == 0 }

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Check explains the policy and finds rules that are risky (warnings) or
// that would leak hidden data (refusals).
//
// What it catches: a field rule of "*", raw mode, write types without paths,
// allowed sensitive labels, debug_upstream_errors, a search parameter whose
// target is hidden by a field rule (search membership would reveal the hidden
// value), a search parameter it cannot map to an element, _text, _content or
// _filter when any field is hidden, a search on a masked element, and a stdio
// agent that can write while more than one person may hold its binding.
//
// What it does not catch: whether the rules match your own minimum-necessary
// policy. The search target table covers common parameters of common types
// only; a parameter it does not know is refused rather than guessed.
func Check(p *Policy) *Report {
	r := &Report{}
	r.Notes = append(r.Notes, fmt.Sprintf("Policy serial %d, valid until %s.", p.Serial, p.NotAfter.UTC().Format("2006-01-02 15:04 MST")))
	if p.DebugUpstreamErrors {
		r.Warnings = append(r.Warnings, "debug_upstream_errors is on: upstream error text can reach the log and may hold patient data. Turn it off outside testing.")
	}
	if p.DevMarker != nil {
		r.Notes = append(r.Notes, fmt.Sprintf("In --dev, only resources tagged %s|%s are used.", p.DevMarker.System, p.DevMarker.Code))
	}
	for _, name := range p.AgentNames() {
		checkAgent(r, p.Agents[name])
	}
	return r
}

func checkAgent(r *Report, a *Agent) {
	who := fmt.Sprintf("Agent %q", a.name)
	r.Notes = append(r.Notes, fmt.Sprintf("%s connects over %s and gets at most %d records per call.", who, a.Transport, a.Limits.MaxPerCall))
	if len(a.Read) == 0 {
		r.Notes = append(r.Notes, who+" can read nothing.")
	}
	if a.Masking == MaskingRaw {
		r.Warnings = append(r.Warnings, who+" may get unmasked data when a person grants raw mode. Raw results carry names and identifiers.")
	}
	for _, t := range sortedKeys(a.Read) {
		rule := a.Read[t]
		tree := a.fields[t]
		if tree.all {
			r.Warnings = append(r.Warnings, fmt.Sprintf("%s sees every field of %s (\"*\"). List the fields it needs instead.", who, t))
		} else {
			r.Notes = append(r.Notes, fmt.Sprintf("%s reads %s fields: %s.", who, t, strings.Join(rule.Fields, ", ")))
		}
		if len(rule.Search) > 0 {
			r.Notes = append(r.Notes, fmt.Sprintf("%s searches %s by: %s.", who, t, strings.Join(rule.Search, ", ")))
		}
		for _, s := range rule.Search {
			targets, ok := searchTarget(t, s)
			switch {
			case !ok:
				r.Refusals = append(r.Refusals, fmt.Sprintf("%s: search parameter %q on %s is not one fhirctl can check against the field rules. Remove it.", who, s, t))
			case broadText[s]:
				if tree.hidesAnything() {
					r.Refusals = append(r.Refusals, fmt.Sprintf("%s: %s on %s searches every field, including fields hidden from this agent. Remove it or allow all fields.", who, s, t))
				}
			default:
				if el := a.hiddenTarget(t, targets); el != "" {
					r.Refusals = append(r.Refusals, fmt.Sprintf("%s: search parameter %q on %s searches %s, which the field rule hides. A search would reveal the hidden value. Remove the parameter or allow the field.", who, s, t, el))
				} else if el := maskedTarget(targets); el != "" {
					r.Warnings = append(r.Warnings, fmt.Sprintf("%s: search parameter %q on %s searches %s, which is masked. Search results reveal whether a guessed value matches.", who, s, t, el))
				}
			}
		}
	}
	if len(a.NonPatientTypes) > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%s may read these types with no patient reference: %s.", who, strings.Join(a.NonPatientTypes, ", ")))
	}
	for _, t := range sortedKeys(a.WriteTypes) {
		w := a.WriteTypes[t]
		if w == nil || len(w.Paths) == 0 {
			r.Warnings = append(r.Warnings, fmt.Sprintf("%s may propose writes to %s but no paths are listed, so every change is refused. Add paths.", who, t))
			continue
		}
		r.Notes = append(r.Notes, fmt.Sprintf("%s may propose changes to %s at: %s. A second person approves each one.", who, t, strings.Join(w.Paths, ", ")))
	}
	if a.Transport == TransportStdio && len(a.WriteTypes) > 0 && len(a.Persons) > 1 {
		r.Refusals = append(r.Refusals, fmt.Sprintf("%s: a stdio agent that can write may have only one person able to hold its binding; %d are listed.", who, len(a.Persons)))
	}
	if a.Transport == TransportStdio && len(a.WriteTypes) == 0 && len(a.Persons) > 1 {
		r.Warnings = append(r.Warnings, fmt.Sprintf("%s: %d people may hold this stdio agent's binding. The log names the person on each binding, but one session cannot show which of them was at the keyboard.", who, len(a.Persons)))
	}
	for _, l := range a.AllowLabels {
		r.Warnings = append(r.Warnings, fmt.Sprintf("%s may see records labelled %s. Reason given: %s", who, l.Label, l.Reason))
	}
	if len(a.DenyCategories) > 0 || len(a.DenyCodes) > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%s never gets records with %d listed categories or %d listed codes. These lists are starting points; review them against your own code systems.", who, len(a.DenyCategories), len(a.DenyCodes)))
	}
	r.Notes = append(r.Notes, fmt.Sprintf("%s: records with a sensitive label are withheld unless allowed above. Counts under %d are reported as \"fewer than %d\".", who, a.MinCount, a.MinCount))
}

func maskedTarget(targets []string) string {
	for _, el := range targets {
		top, _, _ := strings.Cut(el, ".")
		if mask.Fields[top] {
			return el
		}
	}
	return ""
}
