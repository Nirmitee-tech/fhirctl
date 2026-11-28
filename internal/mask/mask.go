// Package mask removes direct identifiers from FHIR JSON.
//
// What it catches: the standard identifying fields listed in Fields, at any depth.
// What it does not catch: identifiers typed into free-text fields such as
// Observation.note or code.text. Full Safe Harbor de-identification is a separate
// module (M4) and must not be claimed from this package.
package mask

import "encoding/json"

// Fields are replaced wherever they appear.
var Fields = map[string]bool{
	"name": true, "telecom": true, "address": true, "birthDate": true,
	"identifier": true, "photo": true, "contact": true, "text": true,
}

// Placeholder replaces a masked value.
const Placeholder = "***"

// Resource returns a masked copy of a FHIR resource. The input is not changed.
func Resource(raw []byte) ([]byte, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return json.Marshal(walk(v, ""))
}

func walk(v any, parentType string) any {
	switch t := v.(type) {
	case map[string]any:
		rt, _ := t["resourceType"].(string)
		out := make(map[string]any, len(t))
		for k, val := range t {
			// "text" inside a CodeableConcept is a code label, not PHI. Only mask resource narrative.
			if Fields[k] && !(k == "text" && rt == "") {
				out[k] = Placeholder
				continue
			}
			out[k] = walk(val, rt)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = walk(x, parentType)
		}
		return out
	default:
		return v
	}
}
