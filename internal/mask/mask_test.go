package mask

import (
	"strings"
	"testing"
)

const patient = `{"resourceType":"Patient","id":"p1","name":[{"family":"Rivera","given":["Ana"]}],
"telecom":[{"system":"phone","value":"555-0100"},{"system":"email","value":"ana@example.com"}],
"address":[{"line":["1 Main St"]}],"birthDate":"1980-02-03","identifier":[{"value":"MRN123"}],
"text":{"div":"<div>Ana Rivera</div>"},"gender":"female"}`

const obs = `{"resourceType":"Observation","id":"o1","code":{"coding":[{"system":"http://loinc.org","code":"8867-4"}],"text":"Heart rate"},"valueQuantity":{"value":72}}`

func TestMaskRemovesIdentifiers(t *testing.T) {
	t.Parallel()
	out, err := Resource([]byte(patient))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"Rivera", "Ana", "555-0100", "ana@example.com", "1 Main St", "1980-02-03", "MRN123"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("leaked %q in %s", leak, out)
		}
	}
	if !strings.Contains(string(out), `"gender":"female"`) || !strings.Contains(string(out), `"id":"p1"`) {
		t.Errorf("removed non-identifying fields: %s", out)
	}
}

func TestMaskKeepsClinicalCodes(t *testing.T) {
	t.Parallel()
	out, _ := Resource([]byte(obs))
	for _, keep := range []string{"8867-4", "Heart rate", "72"} {
		if !strings.Contains(string(out), keep) {
			t.Errorf("lost %q: %s", keep, out)
		}
	}
}

func TestMaskDoesNotChangeInput(t *testing.T) {
	t.Parallel()
	in := []byte(patient)
	before := string(in)
	_, _ = Resource(in)
	if string(in) != before {
		t.Fatal("input changed")
	}
}

func TestMaskRejectsBadJSON(t *testing.T) {
	t.Parallel()
	if _, err := Resource([]byte("{nope")); err == nil {
		t.Fatal("want error")
	}
}
