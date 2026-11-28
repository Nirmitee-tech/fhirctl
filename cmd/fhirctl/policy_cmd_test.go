package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/policy"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

const testPass = "a long test passphrase\n"

// deployments made once and shared: making a key costs 600,000 PBKDF2 rounds.
var (
	depOnce  sync.Once
	depA     string
	depB     string
	depSetup error
)

func deploymentDirs(t *testing.T) (string, string) {
	t.Helper()
	depOnce.Do(func() {
		root, err := os.MkdirTemp(filepath.Dir(bin), "dep") // removed with the binary in TestMain
		if err != nil {
			depSetup = err
			return
		}
		var wg sync.WaitGroup
		codes := make([]int, 2)
		for i, d := range []*string{&depA, &depB} {
			*d = filepath.Join(root, string(rune('a'+i)))
			wg.Add(1)
			go func(i int, dir string) {
				defer wg.Done()
				var out, errw bytes.Buffer
				codes[i] = run([]string{"gateway", "init", "--deployment", "lab", "--dir", dir, "--passphrase-fd", "0"}, strings.NewReader(testPass), &out, &errw)
			}(i, *d)
		}
		wg.Wait()
		if codes[0] != 0 || codes[1] != 0 {
			depSetup = os.ErrInvalid
		}
	})
	if depSetup != nil {
		t.Fatal(depSetup)
	}
	return depA, depB
}

func runCmd(in string, args ...string) (int, string, string) {
	var out, errw bytes.Buffer
	code := run(args, strings.NewReader(in), &out, &errw)
	return code, out.String(), errw.String()
}

func writePolicy(t *testing.T, name string, body []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, body, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func examplePolicy(t *testing.T, serial, notAfter string) []byte {
	t.Helper()
	b := policy.Examples()["read-only-single-patient"]
	b = bytes.Replace(b, []byte(`"serial": 1`), []byte(`"serial": `+serial), 1)
	return bytes.Replace(b, []byte(`"2027-06-30T00:00:00Z"`), []byte(`"`+notAfter+`"`), 1)
}

// T94: policy sign writes a fhirctl.policy.v1 payload that the policy package
// verifies; a policy signed by a key whose hash is not in the config is
// refused.
func TestT94PolicySignCommand(t *testing.T) {
	t.Parallel()
	a, b := deploymentDirs(t)
	pol := writePolicy(t, "p.json", examplePolicy(t, "4", "2099-01-01T00:00:00Z"))
	code, out, errw := runCmd(testPass, "policy", "sign", pol, "--config", filepath.Join(a, "gateway.json"), "--key", filepath.Join(a, "admin.key"), "--passphrase-fd", "0")
	if code != 0 || !strings.Contains(out, "Signed") {
		t.Fatalf("sign: %d %s %s", code, out, errw)
	}
	sig, _ := os.ReadFile(pol + ".sig")
	parsed, err := signed.Parse(sig)
	if err != nil || parsed.Type != signed.TypePolicy {
		t.Fatalf("payload type: %v", err)
	}
	code, out, _ = runCmd("", "policy", "check", pol, "--config", filepath.Join(a, "gateway.json"))
	if code != 0 || !strings.Contains(out, "Signature: valid") {
		t.Fatalf("check: %d %s", code, out)
	}
	// Deployment B's admin key, with deployment A's config: refused.
	code, _, errw = runCmd(testPass, "policy", "sign", pol, "--config", filepath.Join(a, "gateway.json"), "--key", filepath.Join(b, "admin.key"), "--passphrase-fd", "0", "--out", pol+".b")
	if code != 1 || !strings.Contains(errw, "not this deployment's admin key") {
		t.Fatalf("other key: %d %s", code, errw)
	}
	// A policy signed for B, checked against A's config: refused.
	code, _, _ = runCmd(testPass, "policy", "sign", pol, "--config", filepath.Join(b, "gateway.json"), "--key", filepath.Join(b, "admin.key"), "--passphrase-fd", "0", "--out", pol+".b")
	if code != 0 {
		t.Fatal("sign for B failed")
	}
	code, _, errw = runCmd("", "policy", "check", pol, "--config", filepath.Join(a, "gateway.json"), "--sig", pol+".b")
	if code != 1 || !strings.Contains(errw, "another deployment") {
		t.Fatalf("B signature on A: %d %s", code, errw)
	}
	// Wrong passphrase.
	code, _, errw = runCmd("not the passphrase at all\n", "policy", "sign", pol, "--config", filepath.Join(a, "gateway.json"), "--key", filepath.Join(a, "admin.key"), "--passphrase-fd", "0", "--out", pol+".c")
	if code != 1 || !strings.Contains(errw, "wrong passphrase") {
		t.Fatalf("wrong pass: %d %s", code, errw)
	}
}

// T42a: policy check refuses a signed policy with a lower serial or past its
// expiry.
func TestT42aPolicyCheckSerialExpiry(t *testing.T) {
	t.Parallel()
	a, _ := deploymentDirs(t)
	cfg := filepath.Join(a, "gateway.json")
	key := filepath.Join(a, "admin.key")
	pol := writePolicy(t, "p.json", examplePolicy(t, "5", "2099-01-01T00:00:00Z"))
	expired := writePolicy(t, "old.json", examplePolicy(t, "9", "2001-01-01T00:00:00Z"))
	for _, p := range []string{pol, expired} {
		if code, _, errw := runCmd(testPass, "policy", "sign", p, "--config", cfg, "--key", key, "--passphrase-fd", "0"); code != 0 {
			t.Fatalf("sign %s: %s", p, errw)
		}
	}
	code, _, errw := runCmd("", "policy", "check", pol, "--config", cfg, "--last-serial", "6")
	if code != 1 || !strings.Contains(errw, "serial is lower") {
		t.Fatalf("lower serial: %d %s", code, errw)
	}
	code, _, errw = runCmd("", "policy", "check", expired, "--config", cfg)
	if code != 1 || !strings.Contains(errw, "past its not_after") {
		t.Fatalf("expired: %d %s", code, errw)
	}
	if code, _, _ := runCmd("", "policy", "check", pol, "--config", cfg, "--last-serial", "5"); code != 0 {
		t.Fatal("same serial refused")
	}
}

// T34 and T77 through the command.
func TestPolicyCheckCommand(t *testing.T) {
	t.Parallel()
	for _, name := range policy.ExampleNames() {
		code, out, errw := runCmd("", "policy", "example", name)
		if code != 0 {
			t.Fatalf("%s: %s", name, errw)
		}
		p := writePolicy(t, name+".json", []byte(out))
		code, out, errw = runCmd("", "policy", "check", p)
		if code != 0 || !strings.Contains(out, "passed with 0 warnings") {
			t.Errorf("%s: %d %s %s", name, code, out, errw)
		}
	}
	leaky := bytes.Replace(policy.Examples()["read-only-single-patient"], []byte(`"search": ["_id"]`), []byte(`"search": ["birthdate"]`), 1)
	leaky = bytes.Replace(leaky, []byte(`"fields": ["gender", "birthDate", "active"]`), []byte(`"fields": ["gender"]`), 1)
	p := writePolicy(t, "leaky.json", leaky)
	code, out, _ := runCmd("", "policy", "check", p)
	if code != 1 || !strings.Contains(out, "Refused:") || !strings.Contains(out, "1 refusals") {
		t.Fatalf("leaky: %d %s", code, out)
	}
	// A refused policy is never signed.
	a, _ := deploymentDirs(t)
	code, _, errw := runCmd(testPass, "policy", "sign", p, "--config", filepath.Join(a, "gateway.json"), "--key", filepath.Join(a, "admin.key"), "--passphrase-fd", "0")
	if code != 1 || !strings.Contains(errw, "policy check refused") {
		t.Fatalf("signed a refused policy: %d %s", code, errw)
	}
	raw := bytes.Replace(policy.Examples()["read-only-single-patient"], []byte(`"transport": "stdio",`), []byte(`"transport": "stdio", "masking": "raw",`), 1)
	code, out, _ = runCmd("", "policy", "check", writePolicy(t, "raw.json", raw))
	if code != 0 || !strings.Contains(out, "Warning:") {
		t.Fatalf("raw: %d %s", code, out)
	}
	self := []byte(`{"format":"fhirctl.policy.v1","agents":{"a":{"allow_self_approval":true}}}`)
	code, _, errw = runCmd("", "policy", "check", writePolicy(t, "self.json", self))
	if code != 1 || !strings.Contains(errw, "two-person rule") {
		t.Fatalf("self approval: %d %s", code, errw)
	}
}

func TestPolicyCommandErrors(t *testing.T) {
	t.Parallel()
	a, _ := deploymentDirs(t)
	cfg := filepath.Join(a, "gateway.json")
	key := filepath.Join(a, "admin.key")
	pol := writePolicy(t, "p.json", examplePolicy(t, "2", "2099-01-01T00:00:00Z"))
	cases := []struct {
		args []string
		code int
		want string
	}{
		{[]string{"policy"}, 2, "Usage"},
		{[]string{"policy", "nope"}, 2, "Usage"},
		{[]string{"policy", "example"}, 2, "Usage"},
		{[]string{"policy", "example", "nope"}, 1, "no example named"},
		{[]string{"policy", "check"}, 2, "give the policy file"},
		{[]string{"policy", "check", "a", "b"}, 2, "give one policy file"},
		{[]string{"policy", "check", "--bad"}, 2, "Usage"},
		{[]string{"policy", "check", filepath.Join(a, "missing.json")}, 1, "missing.json"},
		{[]string{"policy", "check", pol, "--config", filepath.Join(a, "missing.json")}, 1, "missing.json"},
		{[]string{"policy", "check", pol, "--config", cfg, "--sig", filepath.Join(a, "none.sig")}, 1, "policy sign"},
		{[]string{"policy", "sign", pol}, 2, "Usage"},
		{[]string{"policy", "sign", pol, "--config", filepath.Join(a, "missing.json"), "--key", key}, 1, "missing.json"},
		{[]string{"policy", "sign", filepath.Join(a, "none.json"), "--config", cfg, "--key", key}, 1, "none.json"},
		{[]string{"policy", "sign", pol, "--config", cfg, "--key", filepath.Join(a, "none.key")}, 1, "none.key"},
		{[]string{"policy", "sign", pol, "--config", cfg, "--key", cfg, "--passphrase-fd", "0"}, 1, "key file could not be read"},
		{[]string{"policy", "sign", pol, "--config", cfg, "--key", key, "--passphrase-fd", "0", "--out", filepath.Join(a, "no", "dir", "x.sig")}, 1, "x.sig"},
	}
	for _, c := range cases {
		code, out, errw := runCmd(testPass, c.args...)
		if code != c.code || !strings.Contains(out+errw, c.want) {
			t.Errorf("%v: code %d, out %s err %s", c.args, code, out, errw)
		}
	}
	// A key file other users can read is refused (mode bits mean nothing on Windows).
	if runtime.GOOS != "windows" {
		open := filepath.Join(t.TempDir(), "open.key")
		b, _ := os.ReadFile(key)
		os.WriteFile(open, b, 0o644)
		code, _, errw := runCmd(testPass, "policy", "sign", pol, "--config", cfg, "--key", open, "--passphrase-fd", "0")
		if code != 1 || !strings.Contains(errw, "other users") {
			t.Fatalf("open key: %d %s", code, errw)
		}
	}
	// No passphrase on standard input.
	code, _, errw := runCmd("", "policy", "sign", pol, "--config", cfg, "--key", key, "--passphrase-fd", "0")
	if code != 1 || !strings.Contains(errw, "reading the passphrase") {
		t.Fatalf("empty input: %d %s", code, errw)
	}
}
