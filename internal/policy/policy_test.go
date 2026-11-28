package policy

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// base is a valid policy. Tests change one part of it with edit.
const base = `{
  "format": "fhirctl.policy.v1",
  "serial": 3,
  "not_after": "2030-01-01T00:00:00Z",
  "persons": {
    "pat-owner": {},
    "binder": {"keys": [{"key_id": "` + zeroKey + `", "public_key": "x"}], "identities": [{"iss": "https://idp", "sub": "b"}]}
  },
  "agents": {
    "bot": {
      "transport": "stdio",
      "persons": ["pat-owner"],
      "binders": ["binder"],
      "read": {
        "Patient": {"fields": ["gender", "name.family"], "search": ["_id"]},
        "Observation": {"fields": ["code", "subject", "value[x]", "effective[x]", "contained", "component.code"], "search": ["patient", "code", "_sort", "date"], "patient_params": ["patient"]},
        "Medication": {"fields": ["code"]}
      },
      "non_patient_types": ["Medication"],
      "write_types": {"Task": {"paths": ["status", "note.text", "input.value[x]"]}},
      "limits": {"max_per_call": 10}
    }
  }
}`

const zeroKey = "0000000000000000000000000000000000000000000000000000000000000000"

func mustParse(t *testing.T, s string) *Policy {
	t.Helper()
	p, err := Parse([]byte(s))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return p
}

func bot(t *testing.T, s string) *Agent {
	t.Helper()
	a, err := mustParse(t, s).Agent("bot")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// edit applies a change to the decoded base policy and re-encodes it.
func edit(t *testing.T, f func(m map[string]any)) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(base), &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	b, _ := json.Marshal(m)
	return string(b)
}

func agentMap(m map[string]any) map[string]any {
	return m["agents"].(map[string]any)["bot"].(map[string]any)
}

func TestParseBase(t *testing.T) {
	t.Parallel()
	p := mustParse(t, base)
	a, _ := p.Agent("bot")
	if a.MinCount != DefaultMinCount || a.Masking != MaskingMasked || a.TokenLifetime() != 0 {
		t.Fatalf("defaults: %+v", a)
	}
	if _, err := p.Agent("other"); !errors.Is(err, ErrUnknownAgent) {
		t.Fatal(err)
	}
	if got := p.AgentNames(); len(got) != 1 || got[0] != "bot" {
		t.Fatal(got)
	}
}

// R-B18: old names are refused with the new name, allow_self_approval is
// refused naming the two-person rule, unknown keys are refused.
func TestParseRefusesOldAndUnknownKeys(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		`{"maxPerCall": 5}`:                               `"limits.max_per_call"`,
		`{"agents":{"a":{"writeTypes":[]}}}`:              `"write_types"`,
		`{"agents":{"a":{"allow_self_approval":true}}}`:   "two-person rule",
		`{"format":"fhirctl.policy.v1","surprise":1}`:     "unknown field",
		`{"format":"a","format":"b"}`:                     "appears twice",
		`[1, {"maxPerCall": 1}]`:                          `"limits.max_per_call"`,
		`{"a":`:                                           "policy file",
		`{"format":"fhirctl.policy.v1"} {}`:               "policy file",
		strings.Repeat("[", 70) + strings.Repeat("]", 70): "nested too deeply",
		`{"x": [1, }`:                                     "policy file",
	}
	for in, want := range cases {
		_, err := Parse([]byte(in))
		if err == nil || !strings.Contains(err.Error(), want) || !errors.Is(err, ErrFile) {
			t.Errorf("%s: err=%v, want %q", in, err, want)
		}
	}
	if _, err := Parse(make([]byte, MaxFileSize+1)); err == nil {
		t.Error("oversize accepted")
	}
}

func TestParseValidation(t *testing.T) {
	t.Parallel()
	cases := map[string]func(m map[string]any){
		"format":      func(m map[string]any) { m["format"] = "v0" },
		"serial":      func(m map[string]any) { m["serial"] = 0 },
		"not_after":   func(m map[string]any) { delete(m, "not_after") },
		"dev marker":  func(m map[string]any) { m["dev_marker"] = map[string]any{"system": "s"} },
		"null person": func(m map[string]any) { m["persons"].(map[string]any)["x"] = nil },
		"bad key": func(m map[string]any) {
			m["persons"].(map[string]any)["x"] = map[string]any{"keys": []any{map[string]any{"key_id": "zz"}}}
		},
		"no public key": func(m map[string]any) {
			m["persons"].(map[string]any)["x"] = map[string]any{"keys": []any{map[string]any{"key_id": zeroKey}}}
		},
		"identity": func(m map[string]any) {
			m["persons"].(map[string]any)["x"] = map[string]any{"identities": []any{map[string]any{"iss": "i"}}}
		},
		"no agents":        func(m map[string]any) { m["agents"] = map[string]any{} },
		"null agent":       func(m map[string]any) { m["agents"] = map[string]any{"bot": nil} },
		"transport":        func(m map[string]any) { agentMap(m)["transport"] = "smoke" },
		"http no client":   func(m map[string]any) { agentMap(m)["transport"] = "http" },
		"stdio client":     func(m map[string]any) { agentMap(m)["client_ids"] = []any{"c"} },
		"max per call":     func(m map[string]any) { agentMap(m)["limits"] = map[string]any{"max_per_call": 0} },
		"negative":         func(m map[string]any) { agentMap(m)["min_count"] = -1 },
		"masking":          func(m map[string]any) { agentMap(m)["masking"] = "some" },
		"lifetime":         func(m map[string]any) { agentMap(m)["max_token_lifetime"] = "soon" },
		"unknown person":   func(m map[string]any) { agentMap(m)["approvers"] = []any{"ghost"} },
		"keyless approver": func(m map[string]any) { agentMap(m)["approvers"] = []any{"pat-owner"} },
		"type name": func(m map[string]any) {
			agentMap(m)["read"].(map[string]any)["patient"] = map[string]any{"fields": []any{"a"}}
		},
		"group": func(m map[string]any) {
			agentMap(m)["read"].(map[string]any)["Group"] = map[string]any{"fields": []any{"*"}}
		},
		"empty fields": func(m map[string]any) {
			agentMap(m)["read"].(map[string]any)["Encounter"] = map[string]any{"fields": []any{}}
		},
		"bad field": func(m map[string]any) {
			agentMap(m)["read"].(map[string]any)["Encounter"] = map[string]any{"fields": []any{"where(x)"}}
		},
		"bad search": func(m map[string]any) {
			agentMap(m)["read"].(map[string]any)["Encounter"] = map[string]any{"fields": []any{"a"}, "search": []any{"_include"}}
		},
		"patient param": func(m map[string]any) {
			agentMap(m)["read"].(map[string]any)["Encounter"] = map[string]any{"fields": []any{"a"}, "patient_params": []any{"patient"}}
		},
		"non patient": func(m map[string]any) { agentMap(m)["non_patient_types"] = []any{"Device"} },
		"write type":  func(m map[string]any) { agentMap(m)["write_types"] = map[string]any{"task": nil} },
		"write path": func(m map[string]any) {
			agentMap(m)["write_types"] = map[string]any{"Task": map[string]any{"paths": []any{"Bad"}}}
		},
		"label no reason": func(m map[string]any) { agentMap(m)["allow_labels"] = []any{map[string]any{"label": "PSY"}} },
		"unknown label": func(m map[string]any) {
			agentMap(m)["allow_labels"] = []any{map[string]any{"label": "NOPE", "reason": "r"}}
		},
		"deny coding": func(m map[string]any) { agentMap(m)["deny_codes"] = []any{map[string]any{"system": "s"}} },
	}
	for name, f := range cases {
		if _, err := Parse([]byte(edit(t, f))); !errors.Is(err, ErrFile) {
			t.Errorf("%s: err=%v", name, err)
		}
	}
	ok := edit(t, func(m map[string]any) {
		a := agentMap(m)
		a["transport"] = "http"
		a["client_ids"] = []any{"https://client.example/meta"}
		a["max_token_lifetime"] = "10m"
		a["masking"] = "raw"
		a["write_types"] = map[string]any{"Task": nil}
		m["dev_marker"] = map[string]any{"system": "s", "code": "c"}
	})
	a := bot(t, ok)
	if a.TokenLifetime() != 10*time.Minute {
		t.Fatal(a.TokenLifetime())
	}
}

func TestCheckReadSearchBulkWrite(t *testing.T) {
	t.Parallel()
	a := bot(t, base)
	if err := a.CheckRead("Encounter"); !errors.Is(err, ErrTypeNotAllowed) {
		t.Fatal(err)
	}
	if err := a.CheckBulk(); !errors.Is(err, ErrBulkForbidden) {
		t.Fatal(err)
	}
	// R-B4: allow-listed parameters only.
	good := []string{"patient=Patient/1&code=abc", "patient:Patient=1", "_count=5", "", "&&patient=1", "_sort=-date"}
	for _, q := range good {
		if err := a.CheckSearch("Observation", q, 5); err != nil {
			t.Errorf("%q: %v", q, err)
		}
	}
	bad := map[string]error{
		"_include=Observation:subject":    ErrParamNotAllow,
		"_revinclude=x":                   ErrParamNotAllow,
		"_has:Observation:patient:code=1": ErrParamNotAllow,
		"subject.name=x":                  ErrParamNotAllow,
		"_contained=true":                 ErrParamNotAllow,
		"_elements=code":                  ErrParamNotAllow,
		"_summary=true":                   ErrParamNotAllow,
		"_query=x":                        ErrParamNotAllow,
		"value-quantity=5":                ErrParamNotAllow,
		"code:text=x":                     ErrParamNotAllow,
		"_count=500":                      ErrTooMany,
		"_count=x":                        ErrTooMany,
		"_sort=name":                      ErrParamNotAllow,
		"=x":                              ErrParamNotAllow,
		"%zz=1":                           ErrParamNotAllow,
		"code=%zz":                        ErrParamNotAllow,
		"_text=x":                         ErrParamNotAllow,
		"a b=1":                           ErrParamNotAllow,
	}
	for q, want := range bad {
		if err := a.CheckSearch("Observation", q, 5); !errors.Is(err, want) {
			t.Errorf("%q: err=%v want %v", q, err, want)
		}
	}
	if err := a.CheckSearch("Observation", "", 11); !errors.Is(err, ErrTooMany) {
		t.Fatal(err)
	}
	if err := a.CheckSearch("Group", "", 1); !errors.Is(err, ErrTypeNotAllowed) {
		t.Fatal(err)
	}
	if err := a.CheckSearch("Observation", strings.Repeat("a", MaxQuery+1), 1); !errors.Is(err, ErrParamNotAllow) {
		t.Fatal(err)
	}
	if err := a.CheckWrite("Patient", nil, "tok", approveAll{}); !errors.Is(err, ErrTypeNotAllowed) {
		t.Fatal(err)
	}
	if err := a.CheckWrite("Task", nil, "", approveAll{}); !errors.Is(err, ErrNeedsApproval) {
		t.Fatal(err)
	}
	if err := a.CheckWrite("Task", nil, "tok", nil); !errors.Is(err, ErrNeedsApproval) {
		t.Fatal(err)
	}
	if err := a.CheckWrite("Task", []byte("{}"), "tok", approveAll{}); err != nil {
		t.Fatal(err)
	}
}

type approveAll struct{}

func (approveAll) Approved(string, string, []byte) bool { return true }

// R-B5: field rules reach nested data; contained resources follow their own
// type's rule or are dropped.
func TestFilterNested(t *testing.T) {
	t.Parallel()
	a := bot(t, base)
	in := `{"resourceType":"Observation","id":"o1","note":[{"text":"secret"}],
	  "code":{"text":"glucose"},"valueQuantity":{"value":5},"_valueString":{"x":1},
	  "component":[{"code":{"text":"c"},"valueString":"hidden"},{"valueString":"only hidden"}],
	  "contained":[{"resourceType":"Medication","code":{"text":"m"},"batch":{"lotNumber":"1"}},
	               {"resourceType":"Patient","gender":"female","name":[{"family":"Lee","given":["Ann"]}],"birthDate":"1970"},
	               {"resourceType":"Practitioner","name":[{"family":"Doc"}]}, "junk"]}`
	out, err := a.Filter([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, gone := range []string{"secret", "hidden", "lotNumber", "Ann", "1970", "Practitioner", "Doc", "junk"} {
		if strings.Contains(s, gone) {
			t.Errorf("%q leaked: %s", gone, s)
		}
	}
	for _, kept := range []string{`"id":"o1"`, "glucose", `"value":5`, `"Lee"`, `"female"`, `"code":{"text":"c"}`, `"_valueString"`} {
		if !strings.Contains(s, kept) {
			t.Errorf("%q missing: %s", kept, s)
		}
	}
	// Without "contained" in the rule, contained resources are dropped.
	p := bot(t, edit(t, func(m map[string]any) {
		agentMap(m)["read"].(map[string]any)["Observation"] = map[string]any{"fields": []any{"code"}}
	}))
	out, _ = p.Filter([]byte(in))
	if strings.Contains(string(out), "contained") {
		t.Fatal(string(out))
	}
	if _, err := a.Filter([]byte(`{"resourceType":"Encounter"}`)); !errors.Is(err, ErrTypeNotAllowed) {
		t.Fatal(err)
	}
	if _, err := a.Filter([]byte(`nope`)); err == nil {
		t.Fatal("bad JSON accepted")
	}
	star := bot(t, edit(t, func(m map[string]any) {
		agentMap(m)["read"].(map[string]any)["Observation"] = map[string]any{"fields": []any{"*"}}
	}))
	out, _ = star.Filter([]byte(in))
	if !strings.Contains(string(out), "secret") || strings.Contains(string(out), "Doc") {
		t.Fatalf("star: %s", out)
	}
}

func TestFilterDeep(t *testing.T) {
	t.Parallel()
	a := bot(t, base)
	deep := `{"resourceType":"Patient","name":` + strings.Repeat("[", 80) + strings.Repeat("]", 80) + `}`
	if _, err := a.Filter([]byte(deep)); err != nil {
		t.Fatal(err)
	}
	nest := `{"resourceType":"Observation","contained":[` + strings.Repeat(`{"resourceType":"Observation","contained":[`, 12) + strings.Repeat(`]}`, 12) + `]}`
	if _, err := a.Filter([]byte(nest)); err != nil {
		t.Fatal(err)
	}
}

// R-V13: patch paths are plain paths with numeric indexes and must be listed.
func TestPatchPaths(t *testing.T) {
	t.Parallel()
	a := bot(t, base)
	ok := []string{"status", "Task.status", "note[0].text", "Task.note[12].text", "input[0].valueString"}
	if err := a.CheckPatchPaths("Task", ok); err != nil {
		t.Fatal(err)
	}
	bad := map[string]error{
		"note":                         ErrPathNotAllowed,
		"owner":                        ErrPathNotAllowed,
		"note[0].author":               ErrPathNotAllowed,
		"Patient.status":               ErrBadPath,
		"note.where(x=1).text":         ErrBadPath,
		"note[a].text":                 ErrBadPath,
		"note[].text":                  ErrBadPath,
		"note[0":                       ErrBadPath,
		"input.value[x]":               ErrBadPath,
		"":                             ErrBadPath,
		"Task":                         ErrBadPath,
		"note..text":                   ErrBadPath,
		"status-x":                     ErrBadPath,
		strings.Repeat("a.", 40) + "a": ErrBadPath,
	}
	for p, want := range bad {
		if err := a.CheckPatchPaths("Task", []string{p}); !errors.Is(err, want) {
			t.Errorf("%q: err=%v want %v", p, err, want)
		}
	}
	if err := a.CheckPatchPaths("Patient", ok); !errors.Is(err, ErrTypeNotAllowed) {
		t.Fatal(err)
	}
	if _, err := splitPath(strings.Repeat("a.", 40) + "a"); !errors.Is(err, ErrBadPath) {
		t.Fatal(err)
	}
	all := bot(t, edit(t, func(m map[string]any) {
		agentMap(m)["write_types"] = map[string]any{"Task": map[string]any{"paths": []any{"*"}}}
	}))
	if err := all.CheckPatchPaths("Task", []string{"owner"}); err != nil {
		t.Fatal(err)
	}
}

// R-C10: sensitive labels withhold by default; an allowed label needs a
// reason; deny lists withhold by category and code, also in contained.
func TestRelease(t *testing.T) {
	t.Parallel()
	a := bot(t, base)
	psy := `{"resourceType":"Observation","meta":{"security":[{"system":"http://terminology.hl7.org/CodeSystem/v3-ActCode","code":"PSY"}]},"code":{"text":"x"}}`
	unknown := `{"resourceType":"Observation","meta":{"security":[{"system":"urn:x","code":"Q"}]}}`
	malformed := `{"resourceType":"Observation","meta":{"security":"PSY"}}`
	for _, r := range []string{psy, unknown, malformed} {
		if _, err := a.Release([]byte(r)); !errors.Is(err, ErrWithheld) {
			t.Errorf("released %s: %v", r, err)
		}
	}
	plain := `{"resourceType":"Observation","code":{"text":"x"},"note":"n"}`
	out, err := a.Release([]byte(plain))
	if err != nil || strings.Contains(string(out), `"note"`) {
		t.Fatalf("plain: %s %v", out, err)
	}
	allowed := bot(t, edit(t, func(m map[string]any) {
		a := agentMap(m)
		a["allow_labels"] = []any{map[string]any{"label": "PSY", "reason": "psychiatry clinic"}}
		a["deny_categories"] = []any{map[string]any{"system": "cat", "code": "sud"}}
		a["deny_codes"] = []any{map[string]any{"system": "icd", "code": "F10.20"}}
	}))
	if _, err := allowed.Release([]byte(psy)); err != nil {
		t.Fatal(err)
	}
	denied := []string{
		`{"resourceType":"Observation","category":[{"coding":[{"system":"cat","code":"sud"}]}]}`,
		`{"resourceType":"Observation","code":{"coding":[{"system":"icd","code":"F10.20"}]}}`,
		`{"resourceType":"Observation","contained":[{"resourceType":"Medication","code":{"coding":[{"system":"icd","code":"F10.20"}]}}, 1]}`,
	}
	for _, r := range denied {
		if _, err := allowed.Release([]byte(r)); !errors.Is(err, ErrWithheld) {
			t.Errorf("released %s: %v", r, err)
		}
	}
	if _, err := allowed.Release([]byte(`{"resourceType":"Observation","code":{"coding":[{"system":"icd","code":"F10.21"}]}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Release([]byte(`x`)); !errors.Is(err, ErrWithheld) {
		t.Fatal(err)
	}
	if _, err := a.Release([]byte(`{"resourceType":"Group"}`)); !errors.Is(err, ErrTypeNotAllowed) {
		t.Fatal(err)
	}
}

// R-B6: counts never go below min_count, the gateway sets the patient, and a
// search result keeps no upstream total, links or scores.
func TestCountsAndBundle(t *testing.T) {
	t.Parallel()
	a := bot(t, base)
	if c := a.CountOf(3); c.FewerThan != 11 || c.Total != 0 {
		t.Fatal(c)
	}
	if c := a.CountOf(11); c.Total != 11 {
		t.Fatal(c)
	}
	q, err := a.CountQuery("Observation", "code=abc", "p1")
	if err != nil || q != "code=abc&patient=Patient%2Fp1" {
		t.Fatalf("%q %v", q, err)
	}
	if q, _ := a.CountQuery("Observation", "", "p1"); q != "patient=Patient%2Fp1" {
		t.Fatal(q)
	}
	if _, err := a.CountQuery("Observation", "patient=Patient/2", "p1"); !errors.Is(err, ErrParamNotAllow) {
		t.Fatal(err)
	}
	if _, err := a.CountQuery("Patient", "", "p1"); !errors.Is(err, ErrParamNotAllow) {
		t.Fatal(err)
	}
	if _, err := a.CountQuery("Observation", "_include=x", "p1"); !errors.Is(err, ErrParamNotAllow) {
		t.Fatal(err)
	}
	b, err := CleanBundle([][]byte{[]byte(`{"resourceType":"Observation"}`)})
	if err != nil || strings.Contains(string(b), "link") || !strings.Contains(string(b), `"total":1`) {
		t.Fatalf("%s %v", b, err)
	}
	if _, err := CleanBundle([][]byte{[]byte(`{`)}); err == nil {
		t.Fatal("bad entry accepted")
	}
}

// R-V44: placeholders and values this session produced are refused.
func TestCheckValues(t *testing.T) {
	t.Parallel()
	var o Outputs
	o.Add("1980-03-14", "")
	bad := []string{
		`{"note":[{"text":"call [NAME] today"}]}`,
		`{"name":"***"}`,
		`{"a":{"b":["1980-03-14"]}}`,
		`"[DATE]"`,
		`x`,
	}
	for _, b := range bad {
		if err := CheckValues([]byte(b), &o); !errors.Is(err, ErrMaskedValue) {
			t.Errorf("%s: %v", b, err)
		}
	}
	if err := CheckValues([]byte(`{"status":"completed","n":1,"d":"1980-03-15"}`), &o); err != nil {
		t.Fatal(err)
	}
	if err := CheckValues([]byte(`{"d":"1980-03-14"}`), nil); err != nil {
		t.Fatal("nil outputs should check placeholders only")
	}
}
