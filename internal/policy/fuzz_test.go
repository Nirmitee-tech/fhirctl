package policy

import (
	"encoding/json"
	"testing"
)

// Fuzz targets. Their seeds run in the normal suite; run one for longer with
// `go test -fuzz=FuzzParse ./internal/policy`.

// FuzzParse: the policy parser never panics, and a policy it accepts passes
// through Check without panicking.
func FuzzParse(f *testing.F) {
	for _, b := range Examples() {
		f.Add(b)
	}
	f.Add([]byte(base))
	f.Add([]byte(`{"maxPerCall":1}`))
	f.Add([]byte(`{"agents":{"a":{"allow_self_approval":true}}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := Parse(b)
		if err != nil {
			return
		}
		_ = Check(p)
	})
}

// FuzzParseSearch: the search parameter parser never panics, and every
// accepted parameter has a name.
func FuzzParseSearch(f *testing.F) {
	for _, s := range []string{"patient=1&code=a", "_has:Obs:patient:code=1", "a%20b=c", "=x", "code:text=%zz", "&&"} {
		f.Add(s)
	}
	a := mustAgentF(f)
	f.Fuzz(func(t *testing.T, q string) {
		ps, err := ParseSearch(q)
		if err != nil {
			return
		}
		for _, p := range ps {
			if p.Name == "" {
				t.Fatalf("empty name from %q", q)
			}
		}
		_ = a.CheckSearch("Observation", q, 1)
	})
}

// FuzzFilter: the path walker never panics, never returns invalid JSON, and
// never keeps a top-level key the rule does not name.
func FuzzFilter(f *testing.F) {
	f.Add([]byte(`{"resourceType":"Observation","note":"x","code":{"text":"y"},"contained":[{"resourceType":"Patient","name":[{"family":"A"}]}]}`))
	f.Add([]byte(`{"resourceType":"Patient","name":[[[{"family":"A"}]]]}`))
	f.Add([]byte(`[]`))
	a := mustAgentF(f)
	allowed := map[string]bool{"resourceType": true, "id": true, "code": true, "subject": true, "contained": true, "component": true, "gender": true, "name": true}
	f.Fuzz(func(t *testing.T, b []byte) {
		out, err := a.Filter(b)
		if err != nil {
			return
		}
		var m map[string]any
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatalf("invalid JSON out: %s", out)
		}
		for k := range m {
			if !allowed[k] && !isChoice(k, "value") && !isChoice(k, "effective") && k != "_gender" {
				t.Fatalf("kept %q from %s", k, b)
			}
		}
	})
}

func isChoice(k, base string) bool {
	return len(k) > len(base) && k[:len(base)] == base && k[len(base)] >= 'A' && k[len(base)] <= 'Z' ||
		len(k) > len(base)+1 && k[0] == '_' && isChoice(k[1:], base)
}

// FuzzPatchPath: the patch path parser never panics, and anything it accepts
// is made only of plain element names.
func FuzzPatchPath(f *testing.F) {
	for _, s := range []string{"Task.note[0].text", "status", "note.where(x)", "a[999999999999]", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		segs, err := ParsePatchPath("Task", p)
		if err != nil {
			return
		}
		for _, s := range segs {
			if checkSegment(s) != nil {
				t.Fatalf("accepted bad segment %q from %q", s, p)
			}
		}
	})
}

func mustAgentF(f *testing.F) *Agent {
	p, err := Parse([]byte(base))
	if err != nil {
		f.Fatal(err)
	}
	a, _ := p.Agent("bot")
	return a
}
