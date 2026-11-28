package gwserve

import (
	"encoding/json"
	"strings"
	"testing"
)

// FuzzCompartment checks that a resource passing the compartment check never
// keeps a reference to a person type outside the bound set.
func FuzzCompartment(f *testing.F) {
	for _, s := range []string{
		`{"resourceType":"Observation","subject":{"reference":"Patient/A"}}`,
		`{"resourceType":"Observation","subject":{"reference":"Patient/B"}}`,
		`{"resourceType":"Observation","subject":{"reference":"http://up.example/Patient/A/_history/2"},"performer":[{"reference":"RelatedPerson/x"}]}`,
		`{"resourceType":"Patient","id":"A","link":[{"other":{"reference":"Patient/B","display":"Bob"}}]}`,
		`{"resourceType":"Observation","contained":[{"resourceType":"Patient","id":"p"}],"subject":{"reference":"#p"}}`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		var m map[string]any
		if json.Unmarshal([]byte(s), &m) != nil {
			return
		}
		c := &compartment{base: base, bound: map[string]bool{"A": true}, nonPatient: map[string]bool{}}
		if c.check(m) != "" {
			return
		}
		c.tidy(m, 0)
		var walk func(v any, d int)
		walk = func(v any, d int) {
			if d > maxDepth {
				return
			}
			switch x := v.(type) {
			case []any:
				for _, e := range x {
					walk(e, d+1)
				}
			case map[string]any:
				if ref, ok := x["reference"].(string); ok {
					n := c.normalise(ref)
					for p := range personTypes {
						if strings.HasPrefix(n, p+"/") && n != "Patient/A" {
							t.Fatalf("passed with %q", ref)
						}
					}
				}
				for _, e := range x {
					walk(e, d+1)
				}
			}
		}
		walk(m, 0)
	})
}
