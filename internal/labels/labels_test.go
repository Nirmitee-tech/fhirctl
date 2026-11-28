package labels

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func res(security string) []byte {
	return []byte(`{"resourceType":"Observation","id":"o1","meta":{"security":[` + security + `]},"status":"final"}`)
}

func sec(system, code string) string {
	return fmt.Sprintf(`{"system":%q,"code":%q}`, system, code)
}

func mustPolicy(t *testing.T, allow ...string) *Policy {
	t.Helper()
	p, err := NewPolicy(allow...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEveryCodeWithheldByDefault(t *testing.T) {
	t.Parallel()
	deny := mustPolicy(t)
	for l := range Restricting {
		r := deny.Release(res(sec(l.System, l.Code)))
		if r.Released || r.Resource != nil {
			t.Errorf("%s released with an empty policy", l)
		}
		if !strings.Contains(r.Reason, l.Code) || len(r.Blocking) != 1 || r.Blocking[0] != l {
			t.Errorf("%s: reason %q blocking %v", l, r.Reason, r.Blocking)
		}
		allow := mustPolicy(t, l.Code)
		if r := allow.Release(res(sec(l.System, l.Code))); !r.Released || r.Resource == nil {
			t.Errorf("%s withheld although allowed: %s", l, r.Reason)
		}
	}
}

func TestNonRestrictingLevelsRelease(t *testing.T) {
	t.Parallel()
	p := mustPolicy(t)
	for _, c := range []string{"U", "L", "M", "N"} {
		if r := p.Release(res(sec(Confidentiality, c))); !r.Released {
			t.Errorf("%s withheld: %s", c, r.Reason)
		}
	}
	var nilPolicy *Policy
	if nilPolicy.Allows(Label{ActCode, "HIV"}) || !nilPolicy.Allows(Label{Confidentiality, "N"}) {
		t.Error("nil policy must allow only non-restricting levels")
	}
}

func TestMixedLabels(t *testing.T) {
	t.Parallel()
	both := res(sec(Confidentiality, "R") + "," + sec(ActCode, "HIV") + "," + sec(Confidentiality, "N"))
	cases := []struct {
		allow    []string
		released bool
		blocking string
	}{
		{nil, false, "HIV,R"},
		{[]string{"R"}, false, "HIV"},
		{[]string{"HIV"}, false, "R"},
		{[]string{"R", "HIV"}, true, ""},
		{[]string{Confidentiality + "|R", ActCode + "|HIV"}, true, ""},
	}
	for _, c := range cases {
		r := mustPolicy(t, c.allow...).Release(both)
		var got []string
		for _, b := range r.Blocking {
			got = append(got, b.String())
		}
		if r.Released != c.released || strings.Join(got, ",") != c.blocking {
			t.Errorf("allow %v: released %v blocking %v reason %q", c.allow, r.Released, got, r.Reason)
		}
		if len(r.Labels) != 3 {
			t.Errorf("labels = %v", r.Labels)
		}
	}
}

func TestUnknownLabelsFailClosed(t *testing.T) {
	t.Parallel()
	p := mustPolicy(t, "R", "V", "HIV", "PSY", "ETH", "42CFRPart2", "SDV", "SICKLE", "STD")
	for _, s := range []string{
		sec(Confidentiality, "X"),
		sec(ActCode, "NEWCODE"),
		sec("http://terminology.hl7.org/CodeSystem/v3-ObservationValue", "REDACTED"),
		sec("http://example.org/local", "R"),
	} {
		r := p.Release(res(s))
		if r.Released || !strings.Contains(r.Reason, "not a known label") {
			t.Errorf("%s: released=%v reason %q", s, r.Released, r.Reason)
		}
	}
	local := mustPolicy(t, "http://example.org/local|R")
	if r := local.Release(res(sec("http://example.org/local", "R"))); !r.Released {
		t.Errorf("explicitly allowed local label withheld: %s", r.Reason)
	}
}

func TestMalformedFailsClosed(t *testing.T) {
	t.Parallel()
	p := mustPolicy(t, "R", "V", "HIV")
	for name, raw := range map[string]string{
		"not json":             `{"resourceType":`,
		"meta not object":      `{"meta":"R"}`,
		"security not array":   `{"meta":{"security":{"system":"x","code":"R"}}}`,
		"coding not object":    `{"meta":{"security":["R"]}}`,
		"missing system":       `{"meta":{"security":[{"code":"R"}]}}`,
		"missing code":         `{"meta":{"security":[{"system":"` + Confidentiality + `"}]}}`,
		"empty code":           `{"meta":{"security":[{"system":"` + Confidentiality + `","code":""}]}}`,
		"code not string":      `{"meta":{"security":[{"system":"` + Confidentiality + `","code":5}]}}`,
		"contained malformed":  `{"contained":[{"meta":{"security":[{"code":"HIV"}]}}]}`,
		"contained not object": `{"contained":[42]}`,
		"contained nested":     `{"contained":[{"contained":[{"resourceType":"X"}]}]}`,
		"top level array":      `[{"meta":{}}]`,
	} {
		r := p.Release([]byte(raw))
		if r.Released || r.Resource != nil || !r.Malformed || !strings.HasPrefix(r.Reason, "withheld:") {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestUnlabeledAndContained(t *testing.T) {
	t.Parallel()
	p := mustPolicy(t)
	for _, raw := range []string{
		`{"resourceType":"Patient","id":"1"}`,
		`{"meta":{"versionId":"2"}}`,
		`{"meta":{"security":null}}`,
		`{"meta":{"security":[]}}`,
	} {
		if r := p.Release([]byte(raw)); !r.Released || string(r.Resource) != raw {
			t.Errorf("%s: %+v", raw, r)
		}
	}
	hidden := `{"resourceType":"Bundle","contained":[{"resourceType":"Condition","meta":{"security":[` + sec(ActCode, "PSY") + `]}}]}`
	if r := p.Release([]byte(hidden)); r.Released || r.Blocking[0].Code != "PSY" {
		t.Errorf("label inside contained resource ignored: %+v", r)
	}
}

func TestNewPolicyErrors(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"BOGUS", "|R", "system|", ""} {
		if _, err := NewPolicy(bad); !errors.Is(err, ErrUnknownLabel) {
			t.Errorf("%q: want ErrUnknownLabel, got %v", bad, err)
		}
	}
	if (Label{"http://x", "Y"}).String() != "http://x|Y" {
		t.Error("String for other systems")
	}
}

// TestZeroLabeledLeak is the M2 measure: 20 labelled resources, an allow list
// that names none of them, and zero released.
func TestZeroLabeledLeak(t *testing.T) {
	t.Parallel()
	p := mustPolicy(t, "N")
	codes := []Label{}
	for l := range Restricting {
		codes = append(codes, l)
	}
	var s Summary
	for i := 0; i < 20; i++ {
		l := codes[i%len(codes)]
		s.Add(p.Release(res(sec(l.System, l.Code))))
	}
	s.Add(p.Release([]byte(`{"resourceType":"Patient"}`)))
	s.Add(p.Release([]byte(`{bad`)))
	c := s.Counts()
	if c.Released != 1 || c.Withheld != 21 {
		t.Errorf("counts = %+v", c)
	}
	if c.Seen[KeyUnlabeled] != 1 || c.WithheldBy[KeyMalformed] != 1 {
		t.Errorf("counts = %+v", c)
	}
	total := 0
	for k, v := range c.WithheldBy {
		if k != KeyMalformed {
			total += v
		}
	}
	if total != 20 {
		t.Errorf("withheld by label = %d, want 20 (%v)", total, c.WithheldBy)
	}
}

func TestSummaryConcurrent(t *testing.T) {
	t.Parallel()
	p := mustPolicy(t, "PSY")
	var s Summary
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			code := "PSY"
			if i%2 == 0 {
				code = "HIV"
			}
			s.Add(p.Release(res(sec(ActCode, code))))
		}(i)
	}
	wg.Wait()
	c := s.Counts()
	if c.Released != 25 || c.Withheld != 25 || c.Seen["PSY"] != 25 || c.WithheldBy["HIV"] != 25 {
		t.Errorf("counts = %+v", c)
	}
}
