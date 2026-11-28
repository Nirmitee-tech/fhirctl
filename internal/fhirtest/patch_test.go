package fhirtest

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func op(typ, path string, extra ...string) string {
	parts := []string{fmt.Sprintf(`{"name":"type","valueCode":%q}`, typ), fmt.Sprintf(`{"name":"path","valueString":%q}`, path)}
	parts = append(parts, extra...)
	return `{"name":"operation","part":[` + strings.Join(parts, ",") + `]}`
}

func params(ops ...string) []byte {
	return []byte(`{"resourceType":"Parameters","parameter":[` + strings.Join(ops, ",") + `]}`)
}

const base = `{"resourceType":"Patient","id":"p","active":true,"name":[{"family":"A","given":["x","y","z"]},{"family":"B"}],"contact":{"gender":"male"}}`

func applied(t *testing.T, p []byte) (string, error) {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(base), &m); err != nil {
		t.Fatal(err)
	}
	err := ApplyPatch(m, p)
	b, _ := json.Marshal(m)
	return string(b), err
}

func TestApplyPatchOperations(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, want string
		p          []byte
	}{
		{"replace", `"active":false`, params(op("replace", "Patient.active", `{"name":"value","valueBoolean":false}`))},
		{"replace index", `"family":"C"`, params(op("replace", "Patient.name[1].family", `{"name":"value","valueString":"C"}`))},
		{"replace list item", `"given":["q","y","z"]`, params(op("replace", "Patient.name[0].given[0]", `{"name":"value","valueString":"q"}`))},
		{"delete", `"contact":{"gender":"male"},"id"`, params(op("delete", "Patient.active"))},
		{"delete index", `"given":["x","z"]`, params(op("delete", "Patient.name[0].given[1]"))},
		{"delete missing", `"active":true`, params(op("delete", "Patient.birthDate"))},
		{"add to object", `"birthDate":"2000"`, params(op("add", "Patient", `{"name":"name","valueString":"birthDate"}`, `{"name":"value","valueDate":"2000"}`))},
		{"add to list", `{"family":"N"}`, params(op("add", "Patient", `{"name":"name","valueString":"name"}`, `{"name":"value","part":[{"name":"family","valueString":"N"}]}`))},
		{"add nested", `"contact":{"gender":"male","relationship":"r"}`, params(op("add", "Patient.contact", `{"name":"name","valueString":"relationship"}`, `{"name":"value","valueString":"r"}`))},
		{"insert", `"given":["x","w","y","z"]`, params(op("insert", "Patient.name[0].given", `{"name":"index","valueInteger":1}`, `{"name":"value","valueString":"w"}`))},
		{"move", `"given":["y","z","x"]`, params(op("move", "Patient.name[0].given", `{"name":"source","valueInteger":0}`, `{"name":"destination","valueInteger":2}`))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := applied(t, c.p)
			if err != nil || !strings.Contains(got, c.want) {
				t.Fatalf("err=%v got=%s", err, got)
			}
		})
	}
}

func TestApplyPatchRefusals(t *testing.T) {
	t.Parallel()
	val := `{"name":"value","valueString":"v"}`
	cases := map[string][]byte{
		"not parameters":   []byte(`{"resourceType":"Bundle"}`),
		"not json":         []byte(`{`),
		"wrong name":       []byte(`{"resourceType":"Parameters","parameter":[{"name":"op"}]}`),
		"function":         params(op("replace", "Patient.name.where(family='A')", val)),
		"wrong type":       params(op("replace", "Observation.status", val)),
		"no element":       params(op("replace", "Patient", val)),
		"bad index":        params(op("replace", "Patient.name[x]", val)),
		"negative index":   params(op("replace", "Patient.name[-1]", val)),
		"unclosed index":   params(op("replace", "Patient.name[0", val)),
		"empty name":       params(op("replace", "Patient..active", val)),
		"missing parent":   params(op("replace", "Patient.link.other", val)),
		"parent not obj":   params(op("replace", "Patient.active.x", val)),
		"index too big":    params(op("replace", "Patient.name[9].family", val)),
		"replace missing":  params(op("replace", "Patient.gender", val)),
		"replace no value": params(op("replace", "Patient.active")),
		"add no name":      params(op("add", "Patient", val)),
		"add over value":   params(op("add", "Patient", `{"name":"name","valueString":"active"}`, val)),
		"add not object":   params(op("add", "Patient.active", `{"name":"name","valueString":"x"}`, val)),
		"insert not list":  params(op("insert", "Patient.active", `{"name":"index","valueInteger":0}`, val)),
		"insert no value":  params(op("insert", "Patient.name", `{"name":"index","valueInteger":0}`)),
		"insert bad index": params(op("insert", "Patient.name", `{"name":"index","valueInteger":9}`, val)),
		"insert frac":      params(op("insert", "Patient.name", `{"name":"index","valueDecimal":0.5}`, val)),
		"move bad source":  params(op("move", "Patient.name", `{"name":"source","valueInteger":5}`, `{"name":"destination","valueInteger":0}`)),
		"move no dest":     params(op("move", "Patient.name", `{"name":"source","valueInteger":0}`)),
		"unknown type":     params(op("copy", "Patient.active", val)),
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := applied(t, p); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// FuzzApplyPatch checks that no patch body panics. Its seeds run in the
// normal suite.
func FuzzApplyPatch(f *testing.F) {
	f.Add(params(op("replace", "Patient.active", `{"name":"value","valueBoolean":false}`)))
	f.Add(params(op("delete", "Patient.name[0].given[1]")))
	f.Add(params(op("move", "Patient.name[0].given", `{"name":"source","valueInteger":0}`, `{"name":"destination","valueInteger":2}`)))
	f.Add(params(op("insert", "Patient.name", `{"name":"index","valueInteger":0}`, `{"name":"value","part":[{"name":"family","part":[]}]}`)))
	f.Add([]byte(`{"resourceType":"Parameters","parameter":[{"name":"operation","part":[1,{"name":2}]}]}`))
	f.Fuzz(func(t *testing.T, p []byte) {
		var m map[string]any
		_ = json.Unmarshal([]byte(base), &m)
		_ = ApplyPatch(m, p)
	})
}
