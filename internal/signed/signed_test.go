package signed

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	kdfRounds = 1000 // keeps key tests fast; TestKDFDefault checks the real value
	os.Exit(m.Run())
}

func TestKDFDefault(t *testing.T) {
	t.Parallel()
	if Iterations != 600_000 {
		t.Fatalf("Iterations = %d", Iterations)
	}
}

const depA = "0123456789abcdef0123456789abcdef"
const depB = "fedcba9876543210fedcba9876543210"

func testKey(t testing.TB, seed byte) ed25519.PrivateKey {
	t.Helper()
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
}

func trust(priv ed25519.PrivateKey, typ, dep string) Expect {
	return Expect{Type: typ, DeploymentID: dep, KeyIDs: []string{KeyID(priv.Public().(ed25519.PublicKey))}}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	t.Parallel()
	k := testKey(t, 1)
	for _, typ := range Types {
		data, err := Sign(k, typ, depA, []byte(`{"x":1}`))
		if err != nil {
			t.Fatal(err)
		}
		body, id, err := Verify(data, trust(k, typ, depA))
		if err != nil || string(body) != `{"x":1}` || id != KeyID(k.Public().(ed25519.PublicKey)) {
			t.Fatalf("%s: body=%s id=%s err=%v", typ, body, id, err)
		}
	}
}

// T81 (signed-pkg part): a binding presented as a policy, an attestation
// presented as a binding, and a binding from another deployment are refused.
func TestT81WrongKindOrDeploymentRefused(t *testing.T) {
	t.Parallel()
	k := testKey(t, 2)
	binding, _ := Sign(k, TypeBinding, depA, []byte(`{}`))
	attest, _ := Sign(k, TypeAttestation, depA, []byte(`{}`))
	otherDep, _ := Sign(k, TypeBinding, depB, []byte(`{}`))
	cases := []struct {
		name string
		data []byte
		want Expect
		err  error
	}{
		{"binding as policy", binding, trust(k, TypePolicy, depA), ErrWrongType},
		{"attestation as binding", attest, trust(k, TypeBinding, depA), ErrWrongType},
		{"binding from another deployment", otherDep, trust(k, TypeBinding, depA), ErrWrongDeployment},
	}
	for _, c := range cases {
		if _, _, err := Verify(c.data, c.want); !errors.Is(err, c.err) {
			t.Errorf("%s: err=%v, want %v", c.name, err, c.err)
		}
	}
}

// Changing the type or deployment field in the envelope, with the checks
// bypassed by also changing what the verifier expects, must still fail the
// signature: the type and deployment are inside the signed message.
func TestDomainSeparationInSignature(t *testing.T) {
	t.Parallel()
	k := testKey(t, 3)
	data, _ := Sign(k, TypeBinding, depA, []byte(`{"a":1}`))
	for _, edit := range []struct {
		field, val string
		want       Expect
	}{
		{"type", TypePolicy, trust(k, TypePolicy, depA)},
		{"deployment_id", depB, trust(k, TypeBinding, depB)},
	} {
		var m map[string]any
		_ = json.Unmarshal(data, &m)
		m[edit.field] = edit.val
		changed, _ := json.Marshal(m)
		if _, _, err := Verify(changed, edit.want); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s changed: err=%v", edit.field, err)
		}
	}
}

func TestVerifyRefusals(t *testing.T) {
	t.Parallel()
	k := testKey(t, 4)
	other := testKey(t, 5)
	data, _ := Sign(k, TypePolicy, depA, []byte(`payload`))
	if _, _, err := Verify(data, trust(other, TypePolicy, depA)); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("untrusted key: %v", err)
	}
	var env Envelope
	_ = json.Unmarshal(data, &env)
	env.Payload = base64.StdEncoding.EncodeToString([]byte("payloaD"))
	changed, _ := json.Marshal(env)
	if _, _, err := Verify(changed, trust(k, TypePolicy, depA)); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("changed payload: %v", err)
	}
	// A key ID that does not match the public key is malformed.
	_ = json.Unmarshal(data, &env)
	env.PublicKey = base64.StdEncoding.EncodeToString(other.Public().(ed25519.PublicKey))
	changed, _ = json.Marshal(env)
	if _, _, err := Verify(changed, trust(k, TypePolicy, depA)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("swapped public key: %v", err)
	}
}

func TestParseMalformed(t *testing.T) {
	t.Parallel()
	k := testKey(t, 6)
	good, _ := Sign(k, TypePolicy, depA, []byte(`x`))
	var env map[string]string
	_ = json.Unmarshal(good, &env)
	with := func(f, v string) []byte {
		m := map[string]string{}
		for a, b := range env {
			m[a] = b
		}
		m[f] = v
		out, _ := json.Marshal(m)
		return out
	}
	cases := map[string][]byte{
		"not json":         []byte("nope"),
		"array":            []byte("[]"),
		"empty":            nil,
		"too big":          bytes.Repeat([]byte(" "), MaxSize+1),
		"trailing":         append(append([]byte{}, good...), []byte(`{}`)...),
		"unknown field":    with("extra", "1"),
		"duplicate field":  []byte(`{"type":"fhirctl.policy.v1","type":"fhirctl.binding.v1"}`),
		"unknown type":     with("type", "fhirctl.other.v1"),
		"bad deployment":   with("deployment_id", "ABC"),
		"bad public key":   with("public_key", "!!"),
		"short public key": with("public_key", "AAAA"),
		"bad payload":      with("payload", "!!"),
		"bad signature":    with("signature", "AAAA"),
		"wrong field type": []byte(`{"type":1}`),
		"bad dup scan":     []byte(`{"a":}`),
		"bad dup key":      []byte(`{"a"`),
	}
	for name, data := range cases {
		if _, err := Parse(data); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err=%v", name, err)
		}
	}
	if _, _, err := Verify([]byte("x"), Expect{}); !errors.Is(err, ErrMalformed) {
		t.Errorf("verify malformed: %v", err)
	}
}

func TestSignRefusals(t *testing.T) {
	t.Parallel()
	k := testKey(t, 7)
	if _, err := Sign(k, "fhirctl.nope.v1", depA, nil); !errors.Is(err, ErrMalformed) {
		t.Error(err)
	}
	if _, err := Sign(k, TypePolicy, "short", nil); !errors.Is(err, ErrMalformed) {
		t.Error(err)
	}
	if _, err := Sign(k[:10], TypePolicy, depA, nil); !errors.Is(err, ErrMalformed) {
		t.Error(err)
	}
	if _, err := Sign(k, TypePolicy, depA, make([]byte, MaxSize)); !errors.Is(err, ErrMalformed) {
		t.Error(err)
	}
}

func TestValidDeploymentID(t *testing.T) {
	t.Parallel()
	if !ValidDeploymentID(depA) || ValidDeploymentID(strings.ToUpper(depA)) || ValidDeploymentID("") {
		t.Fatal("deployment ID check wrong")
	}
}

func TestConfig(t *testing.T) {
	t.Parallel()
	c := &Config{Format: ConfigFormat, DeploymentName: "lab", DeploymentID: depA, AdminKeySHA256: depA + depB}
	got, err := ParseConfig(c.Marshal())
	if err != nil || *got != *c {
		t.Fatalf("got %+v err %v", got, err)
	}
	bad := []string{
		`nope`,
		`{"format":"x"}`,
		`{"format":"fhirctl.gateway-config.v1","deployment_id":"x"}`,
		`{"format":"fhirctl.gateway-config.v1","deployment_id":"` + depA + `","admin_key_sha256":"zz"}`,
		`{"format":"fhirctl.gateway-config.v1","deployment_id":"` + depA + `","admin_key_sha256":"` + depA + depB + `"}`,
		`{"format":"fhirctl.gateway-config.v1","extra":1}`,
		`{"format":"fhirctl.gateway-config.v1"} {}`,
	}
	for _, b := range bad {
		if _, err := ParseConfig([]byte(b)); err == nil {
			t.Errorf("accepted %s", b)
		}
	}
}

func TestKeyFileRoundTrip(t *testing.T) {
	t.Parallel()
	pass := []byte("correct horse battery")
	data, pub, err := NewKey(RoleAdmin, "admin", pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	kf, err := ReadKeyFile(data)
	if err != nil || kf.KeyID != KeyID(pub) || kf.Role != RoleAdmin {
		t.Fatalf("%+v %v", kf, err)
	}
	priv, err := kf.Open(pass)
	if err != nil || !priv.Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatalf("open: %v", err)
	}
	if _, err := kf.Open([]byte("wrong passphrase!!")); !errors.Is(err, ErrWrongPass) {
		t.Fatalf("wrong pass: %v", err)
	}
	// A changed key ID (the AEAD's associated data) fails to open.
	kf2 := *kf
	kf2.KeyID = KeyID(testKey(t, 9).Public().(ed25519.PublicKey))
	if _, err := kf2.Open(pass); !errors.Is(err, ErrWrongPass) {
		t.Fatalf("changed id: %v", err)
	}
	for name, edit := range map[string]func(k *KeyFile){
		"salt":  func(k *KeyFile) { k.Salt = "!!" },
		"short": func(k *KeyFile) { k.Salt = "AAAA" },
		"nonce": func(k *KeyFile) { k.Nonce = "AAAA" },
		"iter":  func(k *KeyFile) { k.Iterations = 0 },
	} {
		k := *kf
		edit(&k)
		if _, err := k.Open(pass); !errors.Is(err, ErrKeyFileFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestKeyFileRefusals(t *testing.T) {
	t.Parallel()
	if _, _, err := NewKey(RoleAdmin, "a", []byte("short"), nil); !errors.Is(err, ErrWeakPass) {
		t.Fatal(err)
	}
	if _, _, err := NewKey("boss", "a", []byte("long enough passphrase"), nil); err == nil {
		t.Fatal("unknown role accepted")
	}
	if _, _, err := NewKey(RoleAdmin, "a", []byte("long enough passphrase"), bytes.NewReader(nil)); err == nil {
		t.Fatal("empty randomness accepted")
	}
	if _, _, err := NewKey(RoleAdmin, "a", []byte("long enough passphrase"), bytes.NewReader(make([]byte, 40))); err == nil {
		t.Fatal("short randomness for salt accepted")
	}
	if _, _, err := NewKey(RoleAdmin, "a", []byte("long enough passphrase"), bytes.NewReader(make([]byte, 50))); err == nil {
		t.Fatal("short randomness for nonce accepted")
	}
	raw := bytes.Repeat([]byte{1}, 64) // like `audit keygen` output
	if _, err := ReadKeyFile(raw); !errors.Is(err, ErrUnprotected) {
		t.Fatalf("raw key: %v", err)
	}
	pub := base64.StdEncoding.EncodeToString(testKey(t, 8).Public().(ed25519.PublicKey))
	id := KeyID(testKey(t, 8).Public().(ed25519.PublicKey))
	cases := map[string]struct {
		json string
		err  error
	}{
		"unknown field": {`{"format":"fhirctl.key.v1","x":1}`, ErrKeyFileFormat},
		"format":        {`{"format":"other"}`, ErrNotAKeyFile},
		"no kdf":        {`{"format":"fhirctl.key.v1","public_key":"` + pub + `","key_id":"` + id + `"}`, ErrUnprotected},
		"weak kdf":      {`{"format":"fhirctl.key.v1","kdf":"pbkdf2-sha256","iterations":999,"sealed":"x"}`, ErrUnprotected},
		"bad pub":       {`{"format":"fhirctl.key.v1","kdf":"pbkdf2-sha256","iterations":600000,"sealed":"x","public_key":"AAAA"}`, ErrKeyFileFormat},
	}
	for name, c := range cases {
		if _, err := ReadKeyFile([]byte(c.json)); !errors.Is(err, c.err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if CheckPassphrase([]byte{0xff, 0xfe, 0xff, 0xfe, 0xff, 0xfe, 0xff, 0xfe, 0xff, 0xfe, 0xff, 0xfe}) == nil {
		t.Error("invalid UTF-8 accepted")
	}
}

func TestCheckMode(t *testing.T) {
	t.Parallel()
	if CheckMode(0o600) != nil || !errors.Is(CheckMode(0o640), ErrOpenToOthers) || CheckMode(fs.FileMode(0o604)) == nil {
		t.Fatal("mode check wrong")
	}
}

// FuzzParse: the signed payload parser never panics, and anything it accepts
// re-encodes to an envelope that parses to the same fields.
func FuzzParse(f *testing.F) {
	k := testKey(f, 10)
	good, _ := Sign(k, TypeBinding, depA, []byte(`{"binding_id":"b1"}`))
	f.Add(good)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"type":"fhirctl.policy.v1","type":"x"}`))
	f.Add([]byte(`[1,2]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data)
		if err != nil {
			return
		}
		again, _ := json.Marshal(p.Envelope)
		q, err := Parse(again)
		if err != nil || q.Envelope != p.Envelope {
			t.Fatalf("accepted envelope does not round-trip: %v", err)
		}
	})
}
