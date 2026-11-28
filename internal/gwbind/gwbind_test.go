package gwbind_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwbind"
	"github.com/Nirmitee-tech/fhirctl/internal/gwbind/bindtest"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

var now = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

func bindReq(person string) gwbind.BindRequest {
	return gwbind.BindRequest{Agent: "agent-1", OSUser: "fhgw-agent", Person: person, Patients: []string{"p2", "p1"}, Life: time.Hour}
}

// T76 (logic part): binder X naming Y is refused; X naming X is accepted
// with signer X; the admin naming Y is accepted on_behalf.
func TestT76BinderSignsOnlyForSelf(t *testing.T) {
	t.Parallel()
	f := bindtest.New("t76")
	if _, _, err := gwbind.SignBinding(f.Person("binder-x"), f.Config, f.Policy, bindReq("binder-y"), now, nil); !errors.Is(err, gwbind.ErrSigner) {
		t.Fatalf("binder naming another person: %v", err)
	}
	data, b, err := gwbind.SignBinding(f.Person("binder-x"), f.Config, f.Policy, bindReq("binder-x"), now, nil)
	if err != nil || b.Signer != "binder-x" || b.OnBehalf {
		t.Fatalf("%+v %v", b, err)
	}
	v, err := gwbind.VerifyBinding(data, f.Config, f.Policy, now)
	if err != nil || v.Signer != "binder-x" || v.Person != "binder-x" || strings.Join(v.Patients, ",") != "p1,p2" {
		t.Fatalf("%+v %v", v, err)
	}
	c := v.Core()
	if c.Agent != "agent-1" || c.Signer != "binder-x" || c.PatientRefs[0] != "Patient/p1" || c.Serial != uint64(now.UnixMilli()) {
		t.Fatalf("%+v", c)
	}
	data, b, err = gwbind.SignBinding(f.AdminSigner(), f.Config, f.Policy, bindReq("clinician-z"), now, nil)
	if err != nil || !b.OnBehalf || b.Signer != "admin" {
		t.Fatalf("%+v %v", b, err)
	}
	if v, err := gwbind.VerifyBinding(data, f.Config, f.Policy, now); err != nil || !v.OnBehalf || v.SignerKeyID != f.Config.AdminKeySHA256 {
		t.Fatalf("%+v %v", v, err)
	}
	// binder-y is a person of agent-1 but not a binder.
	if _, _, err := gwbind.SignBinding(f.Person("binder-y"), f.Config, f.Policy, bindReq("binder-y"), now, nil); !errors.Is(err, gwbind.ErrSigner) {
		t.Fatalf("non-binder: %v", err)
	}
}

// resign re-signs a binding payload after a change, bypassing SignBinding's
// checks, to prove the verifier holds the same rules.
func resign(t *testing.T, priv ed25519.PrivateKey, cfg *signed.Config, typ string, v any) []byte {
	t.Helper()
	body, _ := json.Marshal(v)
	out, err := signed.Sign(priv, typ, cfg.DeploymentID, body)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVerifyBindingRefusesForgedPayloads(t *testing.T) {
	t.Parallel()
	f := bindtest.New("forged")
	_, good, err := gwbind.SignBinding(f.Person("binder-x"), f.Config, f.Policy, bindReq("binder-x"), now, nil)
	if err != nil {
		t.Fatal(err)
	}
	mut := func(change func(b *gwbind.Binding)) gwbind.Binding {
		b := *good
		change(&b)
		return b
	}
	x := f.Keys["binder-x"]
	cases := []struct {
		name string
		priv ed25519.PrivateKey
		b    gwbind.Binding
		want error
	}{
		{"binder names other", x, mut(func(b *gwbind.Binding) { b.Person = "binder-y" }), gwbind.ErrSigner},
		{"binder claims on_behalf", x, mut(func(b *gwbind.Binding) { b.OnBehalf = true }), gwbind.ErrSigner},
		{"key id mismatch", x, mut(func(b *gwbind.Binding) { b.SignerKeyID = f.Config.AdminKeySHA256 }), gwbind.ErrSigner},
		{"signer person mismatch", f.Keys["binder-y"], mut(func(b *gwbind.Binding) {
			b.SignerKeyID = signed.KeyID(f.Keys["binder-y"].Public().(ed25519.PublicKey))
		}), gwbind.ErrSigner},
		{"admin without on_behalf", f.Admin, mut(func(b *gwbind.Binding) { b.SignerKeyID = f.Config.AdminKeySHA256 }), gwbind.ErrSigner},
		{"unknown agent", x, mut(func(b *gwbind.Binding) { b.Agent = "nope" }), gwbind.ErrNotInPolicy},
		{"person not allowed", f.Admin, mut(func(b *gwbind.Binding) {
			b.Person, b.OnBehalf, b.SignerKeyID = "rev-1", true, f.Config.AdminKeySHA256
		}), gwbind.ErrNotInPolicy},
		{"bad id", x, mut(func(b *gwbind.Binding) { b.ID = "short" }), gwbind.ErrInvalid},
		{"no patients", x, mut(func(b *gwbind.Binding) { b.Patients = nil }), gwbind.ErrInvalid},
		{"bad patient", x, mut(func(b *gwbind.Binding) { b.Patients = []string{"a/b"} }), gwbind.ErrInvalid},
		{"expired", x, mut(func(b *gwbind.Binding) { b.NotAfter = now.Add(-time.Second) }), gwbind.ErrExpired},
		{"too long", x, mut(func(b *gwbind.Binding) { b.NotAfter = now.Add(9 * time.Hour) }), gwbind.ErrInvalid},
		{"serial after end", x, mut(func(b *gwbind.Binding) { b.Serial = now.Add(2 * time.Hour).UnixMilli() }), gwbind.ErrInvalid},
		// T42b: a serial one hour in the future is refused.
		{"serial ahead", x, mut(func(b *gwbind.Binding) {
			b.Serial = now.Add(time.Hour).UnixMilli()
			b.NotAfter = now.Add(2 * time.Hour)
		}), gwbind.ErrSerial},
	}
	for _, c := range cases {
		data := resign(t, c.priv, f.Config, signed.TypeBinding, c.b)
		if _, err := gwbind.VerifyBinding(data, f.Config, f.Policy, now); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	// A payload with an unknown field is refused.
	raw, _ := json.Marshal(good)
	raw = bytes.Replace(raw, []byte(`{`), []byte(`{"extra":1,`), 1)
	data, _ := signed.Sign(x, signed.TypeBinding, f.Config.DeploymentID, raw)
	if _, err := gwbind.VerifyBinding(data, f.Config, f.Policy, now); !errors.Is(err, gwbind.ErrInvalid) {
		t.Fatalf("unknown field: %v", err)
	}
	data, _ = signed.Sign(x, signed.TypeBinding, f.Config.DeploymentID, append(raw[:0:0], `{} {}`...))
	if _, err := gwbind.VerifyBinding(data, f.Config, f.Policy, now); !errors.Is(err, gwbind.ErrInvalid) {
		t.Fatalf("trailing data: %v", err)
	}
}

// T81: a binding presented as a policy or attestation, an attestation as a
// binding, and a binding from another deployment are refused.
func TestT81TypeAndDeployment(t *testing.T) {
	t.Parallel()
	f := bindtest.New("t81")
	other := bindtest.New("t81-other")
	bdata, _, err := gwbind.SignBinding(f.Person("binder-x"), f.Config, f.Policy, bindReq("binder-x"), now, nil)
	if err != nil {
		t.Fatal(err)
	}
	adata, _, err := gwbind.SignAttestation(f.AdminSigner(), f.Config, gwbind.AttestRequest{AdminPerson: "admin", Upstreams: []string{"https://u"}, Basis: "synthetic", Life: time.Hour}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gwbind.VerifyAttestation(bdata, f.Config, "https://u", now); !errors.Is(err, signed.ErrWrongType) {
		t.Fatalf("binding as attestation: %v", err)
	}
	if _, err := gwbind.VerifyBinding(adata, f.Config, f.Policy, now); !errors.Is(err, signed.ErrWrongType) {
		t.Fatalf("attestation as binding: %v", err)
	}
	if _, err := gwbind.VerifyEntry(bdata, f.Config, f.Policy); !errors.Is(err, signed.ErrWrongType) {
		t.Fatalf("binding as revoke: %v", err)
	}
	if _, err := gwbind.VerifyBinding(bdata, other.Config, other.Policy, now); !errors.Is(err, signed.ErrWrongDeployment) {
		t.Fatalf("other deployment: %v", err)
	}
	if gwbind.Kind(bdata) != signed.TypeBinding || gwbind.Kind([]byte("x")) != "" {
		t.Fatal("Kind")
	}
	// A key in no policy.
	stranger := gwbind.Signer{Priv: bindtest.Key("s"), Person: "binder-x"}
	if _, _, err := gwbind.SignBinding(stranger, f.Config, f.Policy, bindReq("binder-x"), now, nil); !errors.Is(err, gwbind.ErrSigner) {
		t.Fatalf("stranger sign: %v", err)
	}
	b := resign(t, bindtest.Key("s"), f.Config, signed.TypeBinding, map[string]any{})
	if _, err := gwbind.VerifyBinding(b, f.Config, f.Policy, now); !errors.Is(err, signed.ErrUnknownKey) {
		t.Fatalf("stranger verify: %v", err)
	}
}

func TestSignBindingRequestChecks(t *testing.T) {
	t.Parallel()
	f := bindtest.New("req")
	x := f.Person("binder-x")
	r := bindReq("binder-x")
	r.Life = 9 * time.Hour
	if _, _, err := gwbind.SignBinding(x, f.Config, f.Policy, r, now, nil); !errors.Is(err, gwbind.ErrInvalid) {
		t.Fatal(err)
	}
	r = bindReq("binder-x")
	if _, _, err := gwbind.SignBinding(x, f.Config, f.Policy, r, now, iotest.ErrReader(errors.New("no random"))); err == nil {
		t.Fatal("random failure ignored")
	}
	r.OSUser = ""
	if _, _, err := gwbind.SignBinding(x, f.Config, f.Policy, r, now, nil); !errors.Is(err, gwbind.ErrInvalid) {
		t.Fatal(err)
	}
	// bindable_patients on agent-2 holds p1 and p2.
	r = gwbind.BindRequest{Agent: "agent-2", OSUser: "u", Person: "binder-x", Patients: []string{"p3"}, Life: time.Hour}
	if _, _, err := gwbind.SignBinding(x, f.Config, f.Policy, r, now, nil); !errors.Is(err, gwbind.ErrNotInPolicy) {
		t.Fatal(err)
	}
	r.Patients = []string{"p2"}
	if _, _, err := gwbind.SignBinding(x, f.Config, f.Policy, r, now, nil); err != nil {
		t.Fatal(err)
	}
}

// T80 and T42b (logic part): only the higher serial applies; patient sets
// are not merged; an older binding put back cannot win; agent B is not
// refused because agent A holds a higher serial.
func TestT80NewestBindingWins(t *testing.T) {
	t.Parallel()
	f := bindtest.New("t80")
	_, older, _ := gwbind.SignBinding(f.Person("binder-x"), f.Config, f.Policy, bindReq("binder-x"), now, nil)
	r := bindReq("binder-x")
	r.Patients = []string{"p9"}
	_, newer, _ := gwbind.SignBinding(f.Person("binder-x"), f.Config, f.Policy, r, now.Add(time.Second), nil)
	r2 := gwbind.BindRequest{Agent: "agent-2", OSUser: "fhgw-agent", Person: "binder-x", Patients: []string{"p1"}, Life: time.Hour}
	_, otherAgent, _ := gwbind.SignBinding(f.Person("binder-x"), f.Config, f.Policy, r2, now.Add(-time.Minute), nil)
	all := []*gwbind.Binding{older, newer, otherAgent}
	got := gwbind.Newest(all, older.Key(), 0)
	if got != newer || strings.Join(got.Patients, ",") != "p9" {
		t.Fatalf("%+v", got)
	}
	if gwbind.Newest([]*gwbind.Binding{older}, older.Key(), newer.Serial) != nil {
		t.Fatal("older binding accepted after a newer one was seen")
	}
	if gwbind.Newest(all, otherAgent.Key(), newer.Serial) != nil {
		// agent-2's key has its own highest-seen value; the caller passes
		// that key's value, not agent-1's.
		t.Log("per-key highest seen is the caller's job")
	}
	if gwbind.Newest(all, otherAgent.Key(), 0) != otherAgent {
		t.Fatal("agent B refused")
	}
	twin := *newer
	twin.ID = strings.Repeat("f", 32)
	if gwbind.Newest([]*gwbind.Binding{newer, &twin}, newer.Key(), 0) != &twin {
		t.Fatal("tie break")
	}
}

// T56 (logic part) and T93: attestation sign and verify.
func TestT56Attestation(t *testing.T) {
	t.Parallel()
	f := bindtest.New("t56")
	req := gwbind.AttestRequest{AdminPerson: "admin", Upstreams: []string{"https://fhir.example/r4"}, Basis: "synthetic", Life: 24 * time.Hour}
	data, a, err := gwbind.SignAttestation(f.AdminSigner(), f.Config, req, now)
	if err != nil || a.Value != "no-phi" || a.StatementSHA256 != gwbind.StatementHash() {
		t.Fatalf("%+v %v", a, err)
	}
	if v, err := gwbind.VerifyAttestation(data, f.Config, "https://fhir.example/r4", now); err != nil || v.Basis != "synthetic" {
		t.Fatalf("%+v %v", v, err)
	}
	if _, err := gwbind.VerifyAttestation(data, f.Config, "", now); err != nil {
		t.Fatalf("empty upstream skips the URL rule: %v", err)
	}
	if _, err := gwbind.VerifyAttestation(data, f.Config, "https://fhir.example/r4/", now); !errors.Is(err, gwbind.ErrUpstream) {
		t.Fatalf("different URL: %v", err)
	}
	if _, err := gwbind.VerifyAttestation(data, f.Config, "https://fhir.example/r4", now.Add(25*time.Hour)); !errors.Is(err, gwbind.ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	if _, err := gwbind.VerifyAttestation(nil, f.Config, "x", now); !errors.Is(err, gwbind.ErrInvalid) || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing: %v", err)
	}
	if _, err := gwbind.VerifyAttestation([]byte("{}"), f.Config, "x", now); !errors.Is(err, gwbind.ErrInvalid) {
		t.Fatalf("unsigned: %v", err)
	}
	// Signed by a person key: refused at sign and at verify.
	if _, _, err := gwbind.SignAttestation(f.Person("binder-x"), f.Config, req, now); !errors.Is(err, gwbind.ErrSigner) {
		t.Fatal(err)
	}
	forged := resign(t, f.Keys["binder-x"], f.Config, signed.TypeAttestation, a)
	if _, err := gwbind.VerifyAttestation(forged, f.Config, "https://fhir.example/r4", now); !errors.Is(err, signed.ErrUnknownKey) {
		t.Fatal(err)
	}
	bad := []func(r *gwbind.AttestRequest){
		func(r *gwbind.AttestRequest) { r.Life = 366 * 24 * time.Hour },
		func(r *gwbind.AttestRequest) { r.Basis = "masked" },
		func(r *gwbind.AttestRequest) { r.Basis = "expert-determination" },
		func(r *gwbind.AttestRequest) { r.Upstreams = nil },
		func(r *gwbind.AttestRequest) { r.Upstreams = []string{""} },
		func(r *gwbind.AttestRequest) { r.AdminPerson = "" },
	}
	for i, change := range bad {
		r := req
		change(&r)
		if _, _, err := gwbind.SignAttestation(f.AdminSigner(), f.Config, r, now); !errors.Is(err, gwbind.ErrInvalid) {
			t.Errorf("case %d: %v", i, err)
		}
	}
	r := req
	r.Basis, r.BasisRef = "expert-determination", "DOC-12"
	if _, _, err := gwbind.SignAttestation(f.AdminSigner(), f.Config, r, now); err != nil {
		t.Fatal(err)
	}
	// Payload rules hold at verify too.
	for i, change := range []func(a *gwbind.Attestation){
		func(a *gwbind.Attestation) { a.Value = "phi" },
		func(a *gwbind.Attestation) { a.DeploymentID = strings.Repeat("0", 32) },
		func(a *gwbind.Attestation) { a.StatementSHA256 = strings.Repeat("0", 64) },
		func(a *gwbind.Attestation) { a.NotAfter = a.Date.Add(400 * 24 * time.Hour) },
	} {
		c := *a
		change(&c)
		if _, err := gwbind.VerifyAttestation(resign(t, f.Admin, f.Config, signed.TypeAttestation, c), f.Config, "", now); !errors.Is(err, gwbind.ErrInvalid) {
			t.Errorf("verify case %d: %v", i, err)
		}
	}
	extra := resign(t, f.Admin, f.Config, signed.TypeAttestation, map[string]any{"value": "no-phi", "x": 1})
	if _, err := gwbind.VerifyAttestation(extra, f.Config, "", now); !errors.Is(err, gwbind.ErrInvalid) {
		t.Fatal(err)
	}
}

// T83 (logic part) and R-V28: who may sign revokes, lifts and reloads; a
// lift by a revoker is refused; same-millisecond entries differ.
func TestT83RevokeEntries(t *testing.T) {
	t.Parallel()
	f := bindtest.New("t83")
	pol, cfg := f.Policy, f.Config
	sign := func(s gwbind.Signer, r gwbind.RevokeRequest) ([]byte, error) {
		b, _, err := gwbind.SignEntry(s, cfg, pol, r, now, nil)
		return b, err
	}
	r1, err := sign(f.Person("rev-1"), gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: "agent-1"})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := sign(f.Person("rev-2"), gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: "agent-2"})
	if err != nil {
		t.Fatal(err)
	}
	if gwbind.ContentHash(r1) == gwbind.ContentHash(r2) {
		t.Fatal("same hash")
	}
	// rev-1 is not a revoker for agent-2.
	if _, err := sign(f.Person("rev-1"), gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: "agent-2"}); !errors.Is(err, gwbind.ErrSigner) {
		t.Fatal(err)
	}
	// A binder is not a revoker; a key in no policy is refused.
	if _, err := sign(f.Person("binder-x"), gwbind.RevokeRequest{Kind: gwbind.KindRevoke, All: true}); !errors.Is(err, gwbind.ErrSigner) {
		t.Fatal(err)
	}
	if _, err := sign(gwbind.Signer{Priv: bindtest.Key("r"), Person: "rev-1"}, gwbind.RevokeRequest{Kind: gwbind.KindRevoke, All: true}); !errors.Is(err, gwbind.ErrSigner) {
		t.Fatal(err)
	}
	all, err := sign(f.Person("rev-1"), gwbind.RevokeRequest{Kind: gwbind.KindRevoke, All: true})
	if err != nil {
		t.Fatal(err)
	}
	adminRev, err := sign(f.AdminSigner(), gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: "agent-2", BindingID: "b1"})
	if err != nil {
		t.Fatal(err)
	}
	// Lifts: revoker refused, admin accepted.
	if _, err := sign(f.Person("rev-1"), gwbind.RevokeRequest{Kind: gwbind.KindLift, Lifts: gwbind.ContentHash(r1)}); !errors.Is(err, gwbind.ErrSigner) {
		t.Fatal(err)
	}
	lift, err := sign(f.AdminSigner(), gwbind.RevokeRequest{Kind: gwbind.KindLift, Lifts: gwbind.ContentHash(r1)})
	if err != nil {
		t.Fatal(err)
	}
	reload, err := sign(f.AdminSigner(), gwbind.RevokeRequest{Kind: gwbind.KindReload, ClearKey: "agent-1/fhgw-agent"})
	if err != nil {
		t.Fatal(err)
	}
	var es []gwbind.StoredEntry
	for _, d := range [][]byte{r1, r2, lift, reload} {
		e, err := gwbind.VerifyEntry(d, cfg, pol)
		if err != nil {
			t.Fatal(err)
		}
		es = append(es, gwbind.StoredEntry{Hash: gwbind.ContentHash(d), Entry: e})
	}
	if gwbind.Revoked(es, "agent-1", "") {
		t.Fatal("lifted revoke still in force")
	}
	if !gwbind.Revoked(es, "agent-2", "x") || !gwbind.Revoked(es[:1], "agent-1", "") {
		t.Fatal("revoke not in force")
	}
	if gwbind.ClearRequest(es, "agent-1/fhgw-agent") != now.UnixMilli() || gwbind.ClearRequest(es, "x") != 0 {
		t.Fatal("clear request")
	}
	ea, _ := gwbind.VerifyEntry(all, cfg, pol)
	if !gwbind.Revoked([]gwbind.StoredEntry{{Hash: "h", Entry: ea}}, "anything", "") {
		t.Fatal("--all")
	}
	eb, _ := gwbind.VerifyEntry(adminRev, cfg, pol)
	one := []gwbind.StoredEntry{{Hash: "h", Entry: eb}}
	if !gwbind.Revoked(one, "agent-2", "b1") || gwbind.Revoked(one, "agent-2", "b2") {
		t.Fatal("binding revoke")
	}
	// Request shape rules.
	bad := []gwbind.RevokeRequest{
		{Kind: gwbind.KindRevoke},
		{Kind: gwbind.KindRevoke, Agent: "agent-1", All: true},
		{Kind: gwbind.KindRevoke, Agent: "agent-1", Lifts: "x"},
		{Kind: gwbind.KindRevoke, Agent: "ghost"},
		{Kind: gwbind.KindLift, Lifts: "short"},
		{Kind: gwbind.KindLift, Agent: "agent-1", Lifts: strings.Repeat("a", 64)},
		{Kind: gwbind.KindReload, Lifts: "x"},
		{Kind: "pause"},
	}
	for i, r := range bad {
		if _, err := sign(f.AdminSigner(), r); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if _, _, err := gwbind.SignEntry(f.AdminSigner(), cfg, pol, gwbind.RevokeRequest{Kind: gwbind.KindRevoke, All: true}, now, iotest.ErrReader(errors.New("x"))); err == nil {
		t.Fatal("random failure ignored")
	}
}

func TestVerifyEntryForged(t *testing.T) {
	t.Parallel()
	f := bindtest.New("forged-entry")
	_, e, err := gwbind.SignEntry(f.Person("rev-1"), f.Config, f.Policy, gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: "agent-1"}, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := *e
	c.SignerKeyID = f.Config.AdminKeySHA256
	if _, err := gwbind.VerifyEntry(resign(t, f.Keys["rev-1"], f.Config, signed.TypeRevoke, c), f.Config, f.Policy); !errors.Is(err, gwbind.ErrSigner) {
		t.Fatal(err)
	}
	// An admin entry whose payload names another key.
	c = *e
	c.Kind = gwbind.KindRevoke
	if _, err := gwbind.VerifyEntry(resign(t, f.Admin, f.Config, signed.TypeRevoke, c), f.Config, f.Policy); !errors.Is(err, gwbind.ErrSigner) {
		t.Fatal(err)
	}
	if _, err := gwbind.VerifyEntry(resign(t, f.Keys["rev-1"], f.Config, signed.TypeRevoke, map[string]any{"kind": "revoke", "zzz": 1}), f.Config, f.Policy); !errors.Is(err, gwbind.ErrInvalid) {
		t.Fatal(err)
	}
	// A lift that a revoker signed by hand is refused at verify.
	l := gwbind.Entry{Kind: gwbind.KindLift, Lifts: strings.Repeat("a", 64), Signer: "rev-1", SignerKeyID: e.SignerKeyID}
	if _, err := gwbind.VerifyEntry(resign(t, f.Keys["rev-1"], f.Config, signed.TypeRevoke, l), f.Config, f.Policy); !errors.Is(err, gwbind.ErrSigner) {
		t.Fatal(err)
	}
}

func FuzzVerify(f *testing.F) {
	fx := bindtest.New("fuzz")
	b, _, _ := gwbind.SignBinding(fx.Person("binder-x"), fx.Config, fx.Policy, bindReq("binder-x"), now, nil)
	e, _, _ := gwbind.SignEntry(fx.Person("rev-1"), fx.Config, fx.Policy, gwbind.RevokeRequest{Kind: gwbind.KindRevoke, All: true}, now, nil)
	a, _, _ := gwbind.SignAttestation(fx.AdminSigner(), fx.Config, gwbind.AttestRequest{AdminPerson: "a", Upstreams: []string{"u"}, Basis: "synthetic", Life: time.Hour}, now)
	for _, s := range [][]byte{b, e, a, []byte("{}"), nil} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if v, err := gwbind.VerifyBinding(data, fx.Config, fx.Policy, now); err == nil && v.Signer != "binder-x" && !v.OnBehalf {
			t.Fatalf("accepted a binding outside the rules: %+v", v)
		}
		_, _ = gwbind.VerifyEntry(data, fx.Config, fx.Policy)
		_, _ = gwbind.VerifyAttestation(data, fx.Config, "u", now)
	})
}
