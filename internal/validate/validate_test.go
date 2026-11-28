package validate

import (
	"strings"
	"testing"
)

func TestValidResources(t *testing.T) {
	t.Parallel()
	for _, r := range []string{
		`{"resourceType":"Patient","id":"p1","birthDate":"1980-02-03"}`,
		`{"resourceType":"Observation","id":"o1","status":"final","code":{},"subject":{"reference":"Patient/p1"}}`,
		`{"resourceType":"Observation","id":"o2","status":"final","code":{},"subject":{"reference":"urn:uuid:abc"}}`,
		`{"resourceType":"CustomThing","id":"x"}`,
	} {
		if is := Resource([]byte(r)); len(is) != 0 {
			t.Errorf("%s:\n%s", r, Summary(is))
		}
	}
}

func TestCatchesProblems(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		`{"id":"a"}`:                                        "resourceType",
		`{"resourceType":"patient","id":"a"}`:               "not a resource type",
		`{"resourceType":"Patient"}`:                        "id: missing",
		`{"resourceType":"Patient","id":"has space"}`:       "not a valid id",
		`{"resourceType":"Patient","id":7}`:                 "must be a string",
		`{"resourceType":"Observation","id":"o","code":{}}`: "Observation.status",
		`{"resourceType":"Observation","id":"o","status":"final","code":{},"subject":{"reference":"patient 1"}}`: "not a valid reference",
		`{"resourceType":"Patient","id":"p","birthDate":"03/02/1980"}`:                                           "not a FHIR date",
		`[1,2]`: "not a JSON object",
	}
	for in, want := range cases {
		got := Summary(Resource([]byte(in)))
		if !strings.Contains(got, want) {
			t.Errorf("%s: want %q in\n%s", in, want, got)
		}
	}
}

func TestKnown(t *testing.T) {
	t.Parallel()
	if !Known("Observation") || Known("Nope") {
		t.Fatal("Known table wrong")
	}
}
