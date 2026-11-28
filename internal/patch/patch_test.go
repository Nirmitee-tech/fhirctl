package patch

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const patient = `{"resourceType":"Patient","id":"p1",
 "name":[{"family":"Shaw","given":["Amy","V"]},{"family":"Old"}],
 "telecom":[{"system":"phone","value":"555-0100"}],
 "gender":"female","birthDate":"1980-01-02"}`

// op builds one operation parameter from part name to part JSON.
func op(parts ...string) string {
	return `{"name":"operation","part":[` + strings.Join(parts, ",") + `]}`
}
func pType(t string) string { return `{"name":"type","valueCode":"` + t + `"}` }
func pPath(p string) string { return `{"name":"path","valueString":"` + p + `"}` }
func pName(n string) string { return `{"name":"name","valueString":"` + n + `"}` }
func pVal(v string) string  { return `{"name":"value",` + v + `}` }
func pInt(n string, i int) string {
	return fmt.Sprintf(`{"name":%q,"valueInteger":%d}`, n, i)
}
func params(ops ...string) string {
	return `{"resourceType":"Parameters","parameter":[` + strings.Join(ops, ",") + `]}`
}

func mustParse(t *testing.T, s string) *Patch {
	t.Helper()
	p, err := Parse([]byte(s))
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, s)
	}
	return p
}

// T51: paths with where(), resolve() or ofType() are refused, and a patch whose
// effect touches an unlisted path is refused.
func TestT51(t *testing.T) {
	t.Parallel()
	for _, path := range []string{
		"Patient.telecom.where(system='phone').value",
		"Observation.subject.resolve().name",
		"Observation.value.ofType(Quantity).value",
		"Patient.name.first()",
	} {
		_, err := Parse([]byte(params(op(pType("replace"), pPath(path), pVal(`"valueString":"x"`)))))
		if !errors.Is(err, ErrPath) {
			t.Errorf("%s: got %v, want ErrPath", path, err)
		}
		if !strings.Contains(err.Error(), "function") {
			t.Errorf("%s: message %q does not say functions are refused", path, err)
		}
	}
	allowed := PathList{"Patient.telecom"}
	ok := mustParse(t, params(op(pType("replace"), pPath("Patient.telecom[0].value"), pVal(`"valueString":"555-0199"`))))
	if _, err := ok.Check([]byte(patient), allowed); err != nil {
		t.Fatalf("listed path refused: %v", err)
	}
	// Each of these changes an unlisted path, some only through their effect.
	for name, s := range map[string]string{
		"direct":        params(op(pType("replace"), pPath("Patient.gender"), pVal(`"valueCode":"male"`))),
		"add":           params(op(pType("add"), pPath("Patient.name[0]"), pName("prefix"), pVal(`"valueString":"Dr"`))),
		"delete":        params(op(pType("delete"), pPath("Patient.birthDate"))),
		"second op":     params(op(pType("replace"), pPath("Patient.telecom[0].value"), pVal(`"valueString":"1"`)), op(pType("delete"), pPath("Patient.name[1]"))),
		"move":          params(op(pType("move"), pPath("Patient.name"), pInt("source", 0), pInt("destination", 1))),
		"insert":        params(op(pType("insert"), pPath("Patient.name"), pInt("index", 0), pVal(`"part":[{"name":"family","valueString":"X"}]`))),
		"replace whole": params(op(pType("replace"), pPath("Patient.name[1]"), pVal(`"valueHumanName":{"family":"Old","text":"x"}`))),
	} {
		p := mustParse(t, s)
		r, err := p.Check([]byte(patient), allowed)
		if !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s: got %v, want ErrNotAllowed", name, err)
			continue
		}
		if r == nil || len(r.Changed) == 0 {
			t.Errorf("%s: no changed paths reported", name)
		}
	}
	if _, err := ok.Check([]byte(patient), nil); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("nil allowed list: %v", err)
	}
}

func TestEffectExact(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, patch string
		changed     []string
		check       func(map[string]any) bool
	}{
		{"replace leaf", params(op(pType("replace"), pPath("Patient.telecom[0].value"), pVal(`"valueString":"1"`))),
			[]string{"Patient.telecom.value"}, nil},
		{"replace same value is no change", params(op(pType("replace"), pPath("Patient.gender"), pVal(`"valueCode":"female"`))),
			[]string{}, nil},
		{"add to list", params(op(pType("add"), pPath("Patient"), pName("telecom"), pVal(`"valueContactPoint":{"system":"email","value":"a@b"}`))),
			[]string{"Patient.telecom.system", "Patient.telecom.value"},
			func(m map[string]any) bool { return len(m["telecom"].([]any)) == 2 }},
		{"add new element", params(op(pType("add"), pPath("Patient"), pName("active"), pVal(`"valueBoolean":true`))),
			[]string{"Patient.active"}, func(m map[string]any) bool { return m["active"] == true }},
		{"add empty object", params(op(pType("add"), pPath("Patient"), pName("text"), pVal(`"valueNarrative":{}`))),
			[]string{"Patient.text"}, nil},
		{"delete list item keeps rest", params(op(pType("delete"), pPath("Patient.name[0].given[1]"))),
			[]string{"Patient.name.given"},
			func(m map[string]any) bool {
				return reflect.DeepEqual(m["name"].([]any)[0].(map[string]any)["given"], []any{"Amy"})
			}},
		{"delete last item removes list", params(op(pType("delete"), pPath("Patient.telecom[0]"))),
			[]string{"Patient.telecom.system", "Patient.telecom.value"},
			func(m map[string]any) bool { _, ok := m["telecom"]; return !ok }},
		{"delete missing is a no-op", params(op(pType("delete"), pPath("Patient.deceasedBoolean"))), []string{}, nil},
		{"insert at end", params(op(pType("insert"), pPath("Patient.name[0].given"), pInt("index", 2), pVal(`"valueString":"Z"`))),
			[]string{"Patient.name.given"}, nil},
		{"insert into absent list", params(op(pType("insert"), pPath("Patient.address"), pInt("index", 0), pVal(`"part":[{"name":"city","valueString":"Pune"},{"name":"line","valueString":"a"},{"name":"line","valueString":"b"},{"name":"line","valueString":"c"}]`))),
			[]string{"Patient.address.city", "Patient.address.line"},
			func(m map[string]any) bool {
				return reflect.DeepEqual(m["address"], []any{map[string]any{"city": "Pune", "line": []any{"a", "b", "c"}}})
			}},
		{"replace scalar with empty list", params(op(pType("replace"), pPath("Patient.gender"), pVal(`"valueX":[]`))),
			[]string{"Patient.gender"}, nil},
		{"move", params(op(pType("move"), pPath("Patient.name[0].given"), pInt("source", 1), pInt("destination", 0))),
			[]string{"Patient.name.given"},
			func(m map[string]any) bool {
				return reflect.DeepEqual(m["name"].([]any)[0].(map[string]any)["given"], []any{"V", "Amy"})
			}},
		{"index on single element", params(op(pType("replace"), pPath("Patient.gender[0]"), pVal(`"valueCode":"male"`))),
			[]string{"Patient.gender"}, nil},
		{"decimal kept exactly", params(op(pType("add"), pPath("Patient"), pName("x"), pVal(`"valueDecimal":1.50`))),
			[]string{"Patient.x"}, func(m map[string]any) bool { return fmt.Sprint(m["x"]) == "1.50" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p := mustParse(t, c.patch)
			r, err := p.Effect([]byte(patient))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(r.Changed, c.changed) {
				t.Fatalf("changed %v, want %v", r.Changed, c.changed)
			}
			var m map[string]any
			d := json.NewDecoder(strings.NewReader(string(r.After)))
			d.UseNumber()
			if err := d.Decode(&m); err != nil {
				t.Fatal(err)
			}
			if c.check != nil && !c.check(m) {
				t.Fatalf("after: %s", r.After)
			}
		})
	}
}

// The patch value must not be shared between runs, and the input never changes.
func TestEffectDoesNotMutate(t *testing.T) {
	t.Parallel()
	p := mustParse(t, params(
		op(pType("add"), pPath("Patient"), pName("contact"), pVal(`"part":[{"name":"gender","valueCode":"male"}]`)),
		op(pType("replace"), pPath("Patient.contact[0].gender"), pVal(`"valueCode":"other"`)),
	))
	in := []byte(patient)
	orig := string(in)
	for i := 0; i < 2; i++ {
		r, err := p.Effect(in)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(r.After), `"other"`) {
			t.Fatalf("run %d: %s", i, r.After)
		}
	}
	if p.Ops[0].Value.(map[string]any)["gender"] != "male" {
		t.Fatal("patch value was changed by applying it")
	}
	if string(in) != orig {
		t.Fatal("input changed")
	}
}

func TestApplyErrors(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ res, patch string }{
		"wrong type":        {patient, params(op(pType("delete"), pPath("Observation.status")))},
		"not object":        {`[1]`, params(op(pType("delete"), pPath("Patient.id")))},
		"no resourceType":   {`{"id":"x"}`, params(op(pType("delete"), pPath("Patient.id")))},
		"replace missing":   {patient, params(op(pType("replace"), pPath("Patient.active"), pVal(`"valueBoolean":true`)))},
		"replace many":      {patient, params(op(pType("replace"), pPath("Patient.name.family"), pVal(`"valueString":"x"`)))},
		"delete many":       {patient, params(op(pType("delete"), pPath("Patient.name")))},
		"add to scalar":     {patient, params(op(pType("add"), pPath("Patient.gender"), pName("x"), pVal(`"valueString":"x"`)))},
		"add existing one":  {patient, params(op(pType("add"), pPath("Patient"), pName("gender"), pVal(`"valueCode":"male"`)))},
		"add missing":       {patient, params(op(pType("add"), pPath("Patient.contact"), pName("x"), pVal(`"valueString":"x"`)))},
		"insert past end":   {patient, params(op(pType("insert"), pPath("Patient.name"), pInt("index", 3), pVal(`"valueString":"x"`)))},
		"insert not list":   {patient, params(op(pType("insert"), pPath("Patient.gender"), pInt("index", 0), pVal(`"valueString":"x"`)))},
		"insert bad parent": {patient, params(op(pType("insert"), pPath("Patient.name.given"), pInt("index", 0), pVal(`"valueString":"x"`)))},
		"insert scalar par": {patient, params(op(pType("insert"), pPath("Patient.gender.x"), pInt("index", 0), pVal(`"valueString":"x"`)))},
		"move out of range": {patient, params(op(pType("move"), pPath("Patient.name"), pInt("source", 0), pInt("destination", 2)))},
		"move bad parent":   {patient, params(op(pType("move"), pPath("Patient.name.given"), pInt("source", 0), pInt("destination", 0)))},
		"index past end":    {patient, params(op(pType("replace"), pPath("Patient.name[5].family"), pVal(`"valueString":"x"`)))},
		"index on scalar":   {patient, params(op(pType("replace"), pPath("Patient.gender[1]"), pVal(`"valueString":"x"`)))},
		"through a scalar":  {patient, params(op(pType("replace"), pPath("Patient.gender.x"), pVal(`"valueString":"x"`)))},
	} {
		p := mustParse(t, c.patch)
		if _, err := p.Effect([]byte(c.res)); !errors.Is(err, ErrApply) {
			t.Errorf("%s: got %v, want ErrApply", name, err)
		}
		if _, err := p.Check([]byte(c.res), PathList{"Patient"}); !errors.Is(err, ErrApply) {
			t.Errorf("%s: Check got %v, want ErrApply", name, err)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	t.Parallel()
	good := op(pType("delete"), pPath("Patient.gender"))
	for name, s := range map[string]string{
		"not json":           `{`,
		"trailing data":      params(good) + `{}`,
		"wrong type":         `{"resourceType":"Bundle","parameter":[` + good + `]}`,
		"extra key":          `{"resourceType":"Parameters","text":{},"parameter":[` + good + `]}`,
		"no parameter":       `{"resourceType":"Parameters"}`,
		"empty parameter":    `{"resourceType":"Parameters","parameter":[]}`,
		"too many":           params(strings.Repeat(good+",", maxOps) + good),
		"op not object":      params(`1`),
		"op extra key":       params(`{"name":"operation","valueString":"x","part":[]}`),
		"op wrong name":      params(`{"name":"op","part":[` + pType("delete") + `,` + pPath("Patient.gender") + `]}`),
		"part not object":    params(op(`1`)),
		"part no name":       params(op(`{"valueCode":"delete"}`)),
		"dup part":           params(op(pType("delete"), pPath("Patient.gender"), pPath("Patient.id"))),
		"no type":            params(op(pPath("Patient.gender"))),
		"type wrong key":     params(op(`{"name":"type","valueString":"delete"}`, pPath("Patient.gender"))),
		"unknown type":       params(op(pType("copy"), pPath("Patient.gender"))),
		"missing part":       params(op(pType("replace"), pPath("Patient.gender"))),
		"wrong part":         params(op(pType("replace"), pPath("Patient.gender"), pName("x"))),
		"extra part":         params(op(pType("delete"), pPath("Patient.gender"), pName("x"))),
		"path empty":         params(op(pType("delete"), `{"name":"path","valueString":""}`)),
		"path bad":           params(op(pType("delete"), pPath("Patient..gender"))),
		"name bad":           params(op(pType("add"), pPath("Patient"), pName("a.b"), pVal(`"valueString":"x"`))),
		"index negative":     params(op(pType("insert"), pPath("Patient.name"), `{"name":"index","valueInteger":-1}`, pVal(`"valueString":"x"`))),
		"index huge":         params(op(pType("insert"), pPath("Patient.name"), pInt("index", maxIndex+1), pVal(`"valueString":"x"`))),
		"index wrong key":    params(op(pType("insert"), pPath("Patient.name"), `{"name":"index","valueString":"1"}`, pVal(`"valueString":"x"`))),
		"value none":         params(op(pType("replace"), pPath("Patient.gender"), `{"name":"value"}`)),
		"value two":          params(op(pType("replace"), pPath("Patient.gender"), pVal(`"valueString":"a","valueCode":"b"`))),
		"value bare key":     params(op(pType("replace"), pPath("Patient.gender"), pVal(`"value":"a"`))),
		"value null":         params(op(pType("replace"), pPath("Patient.gender"), pVal(`"valueString":null`))),
		"value bad json":     params(op(pType("replace"), pPath("Patient.gender"), pVal(`"valueString":01`))),
		"value extra key":    params(op(pType("replace"), pPath("Patient.gender"), pVal(`"valueString":"a","x":1`))),
		"parts empty":        params(op(pType("replace"), pPath("Patient.gender"), pVal(`"part":[]`))),
		"nested not object":  params(op(pType("replace"), pPath("Patient.gender"), pVal(`"part":[1]`))),
		"nested bad name":    params(op(pType("replace"), pPath("Patient.gender"), pVal(`"part":[{"name":"a b","valueString":"x"}]`))),
		"nested no value":    params(op(pType("replace"), pPath("Patient.gender"), pVal(`"part":[{"name":"a"}]`))),
		"insert with index":  params(op(pType("insert"), pPath("Patient.name[0]"), pInt("index", 0), pVal(`"valueString":"x"`))),
		"move with index":    params(op(pType("move"), pPath("Patient.name[0]"), pInt("source", 0), pInt("destination", 0))),
		"whole resource":     params(op(pType("delete"), pPath("Patient"))),
		"type lower":         params(op(pType("delete"), pPath("patient.gender"))),
		"type with index":    params(op(pType("delete"), pPath("Patient[0].gender"))),
		"unclosed index":     params(op(pType("delete"), pPath("Patient.name[0"))),
		"empty index":        params(op(pType("delete"), pPath("Patient.name[]"))),
		"signed index":       params(op(pType("delete"), pPath("Patient.name[+1]"))),
		"long index":         params(op(pType("delete"), pPath("Patient.name[00001]"))),
		"operator":           params(op(pType("delete"), pPath("Patient.name | Patient.id"))),
		"this":               params(op(pType("delete"), pPath("Patient.$this"))),
		"digit start":        params(op(pType("delete"), pPath("Patient.1a"))),
		"long name":          params(op(pType("delete"), pPath("Patient."+strings.Repeat("a", 65)))),
		"value odd key":      params(op(pType("replace"), pPath("Patient.gender"), pVal(`"valueX":{"a":[{"_b":1}]}`))),
		"type and parts mix": params(op(`{"name":"type","valueCode":"delete","x":1}`, pPath("Patient.gender"))),
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !errors.Is(err, ErrFormat) && !errors.Is(err, ErrPath) {
			t.Errorf("%s: %v is neither ErrFormat nor ErrPath", name, err)
		}
	}
}

func TestParsePathAndString(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"Patient.name[0].given[12]", "Observation.component.code", "Patient.contained.id", "Patient.a_1"} {
		p, err := ParsePath(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if p.String() != s {
			t.Fatalf("round trip %q gave %q", s, p.String())
		}
	}
	if _, err := ParsePath("Patient.name.where(use='official')"); err == nil || !strings.Contains(err.Error(), "where()") {
		t.Fatalf("where not named: %v", err)
	}
}

func TestPathList(t *testing.T) {
	t.Parallel()
	l := PathList{"Patient.telecom", "Patient.name.given"}
	for path, want := range map[string]bool{
		"Patient.telecom":        true,
		"Patient.telecom.value":  true,
		"Patient.telecomX":       false,
		"Patient.name.given":     true,
		"Patient.name.family":    false,
		"Patient.name":           false,
		"Observation.telecom":    false,
		"Patient.telecom.period": true,
	} {
		if l.Allows(path) != want {
			t.Errorf("%s: got %v", path, !want)
		}
	}
	var _ Allowed = l
}

// Fuzz the parser and the apply step. Seeds run in the normal suite.
// It checks that no input panics, and that a parsed patch never reports a
// changed path that the path language would not accept.
func FuzzParse(f *testing.F) {
	f.Add([]byte(params(op(pType("replace"), pPath("Patient.telecom[0].value"), pVal(`"valueString":"x"`)))))
	f.Add([]byte(params(op(pType("add"), pPath("Patient"), pName("telecom"), pVal(`"part":[{"name":"value","valueString":"1"}]`)))))
	f.Add([]byte(params(op(pType("insert"), pPath("Patient.name"), pInt("index", 1), pVal(`"valueString":"x"`)))))
	f.Add([]byte(params(op(pType("move"), pPath("Patient.name"), pInt("source", 1), pInt("destination", 0)))))
	f.Add([]byte(params(op(pType("delete"), pPath("Patient.name[0].given[1]")))))
	f.Add([]byte(params(op(pType("replace"), pPath("Patient.telecom.where(system='phone').value"), pVal(`"valueString":"x"`)))))
	f.Add([]byte(`{"resourceType":"Parameters","parameter":[{"name":"operation","part":[{"name":"type","valueCode":"delete"}]}]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data)
		if err != nil {
			return
		}
		r, err := p.Effect([]byte(patient))
		if err != nil {
			return
		}
		for _, c := range r.Changed {
			if _, err := ParsePath(c); err != nil {
				t.Fatalf("changed path %q is not a plain path: %v", c, err)
			}
		}
	})
}
