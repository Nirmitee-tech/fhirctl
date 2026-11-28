package policy

import (
	"errors"
	"strings"
	"testing"
)

const file = `{"read":{"Observation":["code","valueQuantity"],"Condition":["*"]},"maxPerCall":50,"writeTypes":["Task"]}`

func load(t *testing.T) *Policy {
	t.Helper()
	p, err := Load([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type fakeApprover struct{ token string }

func (f fakeApprover) Approved(tok, _ string, _ []byte) bool { return tok == f.token }

func TestSearchRules(t *testing.T) {
	t.Parallel()
	p := load(t)
	cases := []struct {
		typ   string
		count int
		want  error
	}{
		{"Observation", 10, nil},
		{"Patient", 1, ErrTypeNotAllowed},
		{"Observation", 51, ErrTooMany},
	}
	for _, c := range cases {
		if err := p.CheckSearch(c.typ, c.count); !errors.Is(err, c.want) && !(c.want == nil && err == nil) {
			t.Errorf("%s/%d: got %v want %v", c.typ, c.count, err, c.want)
		}
	}
}

func TestBulkAlwaysRefused(t *testing.T) {
	t.Parallel()
	if !errors.Is(load(t).CheckBulk(), ErrBulkForbidden) {
		t.Fatal("bulk allowed")
	}
}

func TestWriteNeedsApproval(t *testing.T) {
	t.Parallel()
	p := load(t)
	a := fakeApprover{token: "ok-123"}
	if err := p.CheckWrite("Task", nil, "", a); !errors.Is(err, ErrNeedsApproval) {
		t.Errorf("no token: %v", err)
	}
	if err := p.CheckWrite("Task", nil, "forged", a); !errors.Is(err, ErrNeedsApproval) {
		t.Errorf("bad token: %v", err)
	}
	if err := p.CheckWrite("Task", nil, "ok-123", nil); !errors.Is(err, ErrNeedsApproval) {
		t.Errorf("nil approver: %v", err)
	}
	if err := p.CheckWrite("Patient", nil, "ok-123", a); !errors.Is(err, ErrTypeNotAllowed) {
		t.Errorf("unlisted type: %v", err)
	}
	if err := p.CheckWrite("Task", nil, "ok-123", a); err != nil {
		t.Errorf("approved write refused: %v", err)
	}
}

func TestFilterStripsFields(t *testing.T) {
	t.Parallel()
	p := load(t)
	out, err := p.Filter([]byte(`{"resourceType":"Observation","id":"1","code":{},"subject":{"reference":"Patient/9"},"note":[{"text":"Ana"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Contains(s, "subject") || strings.Contains(s, "Ana") || !strings.Contains(s, `"code"`) || !strings.Contains(s, `"id"`) {
		t.Fatalf("bad filter: %s", s)
	}
	if _, err := p.Filter([]byte(`{"resourceType":"Patient","id":"9"}`)); !errors.Is(err, ErrTypeNotAllowed) {
		t.Fatalf("unlisted type passed: %v", err)
	}
	all, _ := p.Filter([]byte(`{"resourceType":"Condition","id":"c","note":"x"}`))
	if !strings.Contains(string(all), "note") {
		t.Fatal("wildcard dropped fields")
	}
}

func TestLoadRejectsBadFiles(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"{", `{"read":{}}`, `{"maxPerCall":0}`} {
		if _, err := Load([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
