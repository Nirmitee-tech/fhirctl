package policy

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

func has(list []string, sub string) bool {
	for _, s := range list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// T34: policy check warns on "*", raw mode, write types without paths and
// allowed sensitive labels; it refuses an allowed search parameter on a field
// hidden by a field rule, and refuses allow_self_approval.
func TestT34PolicyCheck(t *testing.T) {
	t.Parallel()
	r := Check(mustParse(t, base))
	if !r.OK() || len(r.Warnings) != 0 {
		t.Fatalf("base: %+v", r)
	}
	if !has(r.Notes, `reads Observation fields`) || !has(r.Notes, "may propose changes to Task") || !has(r.Notes, "with no patient reference") {
		t.Fatalf("notes: %v", r.Notes)
	}
	risky := edit(t, func(m map[string]any) {
		m["debug_upstream_errors"] = true
		m["dev_marker"] = map[string]any{"system": "urn:dev", "code": "test"}
		a := agentMap(m)
		a["masking"] = "raw"
		a["write_types"] = map[string]any{"Task": map[string]any{"paths": []any{}}, "Note": nil}
		a["allow_labels"] = []any{map[string]any{"label": "HIV", "reason": "HIV clinic"}}
		a["deny_codes"] = []any{map[string]any{"system": "s", "code": "c"}}
		rd := a["read"].(map[string]any)
		rd["Encounter"] = map[string]any{"fields": []any{"*"}, "search": []any{"_text"}}
		rd["Patient"] = map[string]any{"fields": []any{"name", "gender"}, "search": []any{"name"}}
	})
	r = Check(mustParse(t, risky))
	for _, w := range []string{`every field of Encounter`, "unmasked data", "no paths are listed", "labelled HIV. Reason given: HIV clinic", "debug_upstream_errors", `"name" on Patient searches name, which is masked`} {
		if !has(r.Warnings, w) {
			t.Errorf("missing warning %q in %v", w, r.Warnings)
		}
	}
	if !r.OK() || !has(r.Notes, "starting points") || !has(r.Notes, "urn:dev|test") {
		t.Fatalf("refusals %v notes %v", r.Refusals, r.Notes)
	}
	leaky := edit(t, func(m map[string]any) {
		a := agentMap(m)
		a["persons"] = []any{"pat-owner", "binder"}
		rd := a["read"].(map[string]any)
		rd["Patient"] = map[string]any{"fields": []any{"gender"}, "search": []any{"birthdate", "nickname"}}
		rd["Encounter"] = map[string]any{"fields": []any{"status"}, "search": []any{"_content"}}
		rd["Condition"] = map[string]any{"fields": []any{"code"}, "search": []any{"onset-date"}}
	})
	r = Check(mustParse(t, leaky))
	for _, want := range []string{`"birthdate" on Patient searches birthDate, which the field rule hides`, `"nickname" on Patient is not one fhirctl can check`,
		"_content on Encounter searches every field", `"onset-date" on Condition searches onset[x]`, "only one person"} {
		if !has(r.Refusals, want) {
			t.Errorf("missing refusal %q in %v", want, r.Refusals)
		}
	}
	// T92: a read-only stdio agent with two persons gets a warning, not a refusal.
	shared := Check(mustParse(t, edit(t, func(m map[string]any) {
		a := agentMap(m)
		a["persons"] = []any{"pat-owner", "binder"}
		delete(a, "write_types")
	})))
	if !shared.OK() || !has(shared.Warnings, "2 people may hold this stdio agent's binding") {
		t.Fatalf("read-only shared: refusals %v warnings %v", shared.Refusals, shared.Warnings)
	}
	_, err := Parse([]byte(edit(t, func(m map[string]any) { agentMap(m)["allow_self_approval"] = true })))
	if err == nil || !strings.Contains(err.Error(), "two-person rule") {
		t.Fatalf("allow_self_approval: %v", err)
	}
	if !has(Check(mustParse(t, edit(t, func(m map[string]any) {
		agentMap(m)["read"] = map[string]any{}
		delete(agentMap(m), "non_patient_types")
	}))).Notes, "can read nothing") {
		t.Fatal("empty read not explained")
	}
}

// T77: each example loads and passes policy check with only its expected
// warnings (none for the four shipped examples).
func TestT77Examples(t *testing.T) {
	t.Parallel()
	want := map[string]int{"read-only-single-patient": 0, "read-and-task-drafts": 0, "deny-everything": 0, "behavioral-health": 0}
	names := ExampleNames()
	if len(names) != len(want) {
		t.Fatalf("examples: %v", names)
	}
	for name, b := range Examples() {
		p, err := Parse(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		r := Check(p)
		if n, ok := want[name]; !ok || !r.OK() || len(r.Warnings) != n {
			t.Errorf("%s: refusals %v warnings %v", name, r.Refusals, r.Warnings)
		}
	}
	bh, _ := Parse(Examples()["behavioral-health"])
	a, _ := bh.Agent("agent-1")
	for _, r := range []string{
		`{"resourceType":"Condition","code":{"coding":[{"system":"http://hl7.org/fhir/sid/icd-10-cm","code":"F10.20"}]}}`,
		`{"resourceType":"Condition","meta":{"security":[{"system":"http://terminology.hl7.org/CodeSystem/v3-ActCode","code":"42CFRPart2"}]}}`,
		`{"resourceType":"Condition","meta":{"security":[{"system":"urn:unknown","code":"x"}]}}`,
	} {
		if _, err := a.Release([]byte(r)); !errors.Is(err, ErrWithheld) {
			t.Errorf("behavioral-health released %s", r)
		}
	}
}

type deployment struct {
	cfg  *signed.Config
	priv ed25519.PrivateKey
}

func newDeployment(seed byte) deployment {
	s := make([]byte, 32)
	s[0] = seed
	priv := ed25519.NewKeyFromSeed(s)
	return deployment{
		cfg: &signed.Config{Format: signed.ConfigFormat, DeploymentName: "t",
			DeploymentID:   strings.Repeat(string("0123456789abcdef"[seed%16]), 32),
			AdminKeySHA256: signed.KeyID(priv.Public().(ed25519.PublicKey))},
		priv: priv,
	}
}

func withSerial(t *testing.T, serial int, notAfter string) []byte {
	return []byte(edit(t, func(m map[string]any) {
		m["serial"] = serial
		m["not_after"] = notAfter
	}))
}

// T94 (package side): a signed policy verifies; one signed by a key whose hash
// is not in the config is refused.
func TestT94SignAndVerify(t *testing.T) {
	t.Parallel()
	d := newDeployment(1)
	pol := []byte(base)
	sig, err := Sign(pol, d.priv, d.cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC)
	p, h, err := LoadSigned(pol, sig, d.cfg, Seen{}, now)
	if err != nil || p.Serial != 3 || h != Hash(pol) {
		t.Fatalf("%v %s", err, h)
	}
	other := newDeployment(2)
	if _, err := Sign(pol, other.priv, d.cfg); !errors.Is(err, ErrAdminKeyWrong) {
		t.Fatalf("signing with a key not in config: %v", err)
	}
	// A signature by another key, presented to this deployment, is refused.
	foreign, _ := Sign(pol, other.priv, &signed.Config{DeploymentID: d.cfg.DeploymentID, AdminKeySHA256: other.cfg.AdminKeySHA256})
	if _, _, err := LoadSigned(pol, foreign, d.cfg, Seen{}, now); !errors.Is(err, ErrNotSigned) || !errors.Is(err, signed.ErrUnknownKey) {
		t.Fatalf("foreign key: %v", err)
	}
	// Signed for another deployment.
	if _, _, err := LoadSigned(pol, sig, &signed.Config{DeploymentID: other.cfg.DeploymentID, AdminKeySHA256: d.cfg.AdminKeySHA256}, Seen{}, now); !errors.Is(err, signed.ErrWrongDeployment) {
		t.Fatalf("other deployment: %v", err)
	}
	// One changed byte in the policy.
	changed := []byte(strings.Replace(base, `"max_per_call": 10`, `"max_per_call": 99`, 1))
	if _, _, err := LoadSigned(changed, sig, d.cfg, Seen{}, now); !errors.Is(err, ErrChanged) {
		t.Fatalf("changed: %v", err)
	}
	// A policy that does not parse or that check refuses is not signed.
	if _, err := Sign([]byte(`{}`), d.priv, d.cfg); !errors.Is(err, ErrFile) {
		t.Fatal(err)
	}
	leaky := edit(t, func(m map[string]any) {
		agentMap(m)["read"].(map[string]any)["Patient"] = map[string]any{"fields": []any{"gender"}, "search": []any{"birthdate"}}
	})
	if _, err := Sign([]byte(leaky), d.priv, d.cfg); err == nil || !strings.Contains(err.Error(), "policy check refused") {
		t.Fatal(err)
	}
}

// T42a: a signed policy with a lower serial, or past its expiry, is refused.
func TestT42aSerialAndExpiry(t *testing.T) {
	t.Parallel()
	d := newDeployment(3)
	now := time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC)
	p5 := withSerial(t, 5, "2030-01-01T00:00:00Z")
	sig5, _ := Sign(p5, d.priv, d.cfg)
	if _, _, err := LoadSigned(p5, sig5, d.cfg, Seen{Serial: 6}, now); !errors.Is(err, ErrSerialTooLow) {
		t.Fatalf("lower serial: %v", err)
	}
	if _, _, err := LoadSigned(p5, sig5, d.cfg, Seen{Serial: 5, SHA256: Hash(p5)}, now); err != nil {
		t.Fatalf("same policy again: %v", err)
	}
	if _, _, err := LoadSigned(p5, sig5, d.cfg, Seen{Serial: 5, SHA256: "other"}, now); !errors.Is(err, ErrSerialReused) {
		t.Fatalf("reused serial: %v", err)
	}
	old := withSerial(t, 7, "2028-12-31T23:59:59Z")
	sigOld, _ := Sign(old, d.priv, d.cfg)
	if _, _, err := LoadSigned(old, sigOld, d.cfg, Seen{}, now); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
}

func TestLoadSignedPayloadChecks(t *testing.T) {
	t.Parallel()
	d := newDeployment(4)
	now := time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC)
	pol := []byte(base)
	h := Hash(pol)
	for name, body := range map[string]string{
		"unknown field": `{"policy_sha256":"` + h + `","x":1}`,
		"extra":         `{"policy_sha256":"` + h + `"} {}`,
		"serial":        `{"policy_sha256":"` + h + `","serial":4,"not_after":"2030-01-01T00:00:00Z"}`,
	} {
		sig, _ := signed.Sign(d.priv, signed.TypePolicy, d.cfg.DeploymentID, []byte(body))
		if _, _, err := LoadSigned(pol, sig, d.cfg, Seen{}, now); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	bad := []byte(`{"format":"x"}`)
	sig, _ := signed.Sign(d.priv, signed.TypePolicy, d.cfg.DeploymentID, []byte(`{"policy_sha256":"`+Hash(bad)+`"}`))
	if _, _, err := LoadSigned(bad, sig, d.cfg, Seen{}, now); !errors.Is(err, ErrFile) {
		t.Fatal(err)
	}
}
