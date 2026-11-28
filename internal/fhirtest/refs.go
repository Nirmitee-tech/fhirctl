package fhirtest

import "fmt"

// RefForm is one Observation whose subject uses one way of writing a
// reference to a patient.
type RefForm struct {
	// Name says which form this is, for test names.
	Name string
	// ID is the Observation id.
	ID string
	// Resource is the Observation JSON.
	Resource string
}

// ReferenceForms returns one Observation per way of writing a reference that
// a compartment check must handle: relative, absolute on base, either with a
// _history suffix, absolute on another base, urn:uuid, identifier only,
// contained, and references to RelatedPerson and Person. A form that names
// the patient on base refers to patientID. The forms are test inputs only:
// which ones a check should pass is decided by the check, not here.
func ReferenceForms(base, patientID string) []RefForm {
	subj := func(ref string) string { return fmt.Sprintf(`{"reference":%q}`, ref) }
	forms := []struct{ name, subject, extra string }{
		{"relative", subj("Patient/" + patientID), ""},
		{"absolute-on-base", subj(base + "/Patient/" + patientID), ""},
		{"relative-history", subj("Patient/" + patientID + "/_history/2"), ""},
		{"absolute-history", subj(base + "/Patient/" + patientID + "/_history/2"), ""},
		{"other-base", subj("https://other.example/fhir/Patient/" + patientID), ""},
		{"urn-uuid", subj("urn:uuid:7f0c9a52-3c1e-4c55-9b1a-0d6c1f2e9a01"), ""},
		{"identifier-only", `{"type":"Patient","identifier":{"system":"urn:example:mrn","value":"12345"}}`, ""},
		{"contained", subj("#p"), `,"contained":[{"resourceType":"Patient","id":"p","link":[{"other":{"reference":"Patient/someone-else"},"type":"seealso"}]}]`},
		{"related-person", subj("RelatedPerson/rp1"), ""},
		{"person", subj("Person/pe1"), ""},
	}
	out := make([]RefForm, len(forms))
	for i, f := range forms {
		id := "ref-" + f.name
		out[i] = RefForm{f.name, id, fmt.Sprintf(`{"resourceType":"Observation","id":%q,"status":"final","code":{"text":"x"},"subject":%s%s}`, id, f.subject, f.extra)}
	}
	return out
}

// SeedReferenceForms stores ReferenceForms for this server's URL and returns
// them.
func (s *Server) SeedReferenceForms(patientID string) []RefForm {
	forms := ReferenceForms(s.URL, patientID)
	for _, f := range forms {
		s.Seed(f.Resource)
	}
	return forms
}
