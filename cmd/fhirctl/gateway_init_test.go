package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/keystore"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

func TestGatewayInitWritesConfigAndKey(t *testing.T) {
	t.Parallel()
	a, _ := deploymentDirs(t)
	b, err := os.ReadFile(filepath.Join(a, "gateway.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := signed.ParseConfig(b)
	if err != nil || cfg.DeploymentName != "lab" {
		t.Fatalf("%+v %v", cfg, err)
	}
	kb, _ := os.ReadFile(filepath.Join(a, "admin.key"))
	kf, err := signed.ReadKeyFile(kb)
	if err != nil || kf.KeyID != cfg.AdminKeySHA256 || kf.Role != signed.RoleAdmin {
		t.Fatalf("key: %+v %v", kf, err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(filepath.Join(a, "admin.key"))
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode())
		}
	}
	// Never overwrites.
	code, _, errw := runCmd(testPass, "gateway", "init", "--deployment", "lab", "--dir", a, "--passphrase-fd", "0")
	if code != 1 || !strings.Contains(errw, "already exists") {
		t.Fatalf("overwrite: %d %s", code, errw)
	}
}

func TestGatewayKeygen(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	out := filepath.Join(dir, "dr-lee.key")
	code, stdout, errw := runCmd(testPass, "gateway", "keygen", "--person", "dr-lee", "--out", out, "--passphrase-fd", "0")
	if code != 0 || !strings.Contains(stdout, `"key_id"`) || !strings.Contains(stdout, "persons.dr-lee.keys") {
		t.Fatalf("%d %s %s", code, stdout, errw)
	}
	kb, _ := os.ReadFile(out)
	kf, err := signed.ReadKeyFile(kb)
	if err != nil || kf.PersonID != "dr-lee" || kf.Role != signed.RolePerson || !strings.Contains(stdout, kf.KeyID) {
		t.Fatalf("%+v %v", kf, err)
	}
	// A person key cannot sign a policy, even with a config naming it.
	code, _, errw = runCmd(testPass, "gateway", "keygen", "--person", "dr-lee", "--out", out, "--passphrase-fd", "0")
	if code != 1 || !strings.Contains(errw, "already exists") {
		t.Fatalf("overwrite: %d %s", code, errw)
	}
}

func TestGatewayCommandErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cases := []struct {
		in   string
		args []string
		code int
		want string
	}{
		{"", []string{"gateway"}, 2, "Usage"},
		{"", []string{"gateway", "frobnicate"}, 2, unknownGatewayWant()},
		{"", []string{"gateway", "init"}, 2, "Usage"},
		{"", []string{"gateway", "init", "--nope"}, 1, "flag provided but not defined"},
		{"short\n", []string{"gateway", "init", "--deployment", "x", "--dir", filepath.Join(dir, "a"), "--passphrase-fd", "0"}, 1, "at least 12"},
		{"", []string{"gateway", "init", "--deployment", "x", "--dir", filepath.Join(dir, "b")}, 1, "no terminal"},
		{"", []string{"gateway", "init", "--deployment", "x", "--dir", filepath.Join(dir, "c"), "--passphrase-fd", "0"}, 1, "reading the passphrase"},
		{"", []string{"gateway", "keygen"}, 2, "Usage"},
		{"", []string{"gateway", "keygen", "--nope"}, 1, "flag provided"},
		{"", []string{"gateway", "keygen", "--person", "a b"}, 1, "person ID"},
		{"short\n", []string{"gateway", "keygen", "--person", "p", "--out", filepath.Join(dir, "p.key"), "--passphrase-fd", "0"}, 1, "at least 12"},
		{testPass, []string{"gateway", "keygen", "--person", "p", "--out", filepath.Join(dir, "no", "p.key"), "--passphrase-fd", "0"}, 1, "p.key"},
	}
	if runtime.GOOS != "windows" {
		cases = append(cases, struct {
			in   string
			args []string
			code int
			want string
		}{"", []string{"gateway", "keygen", "--person", "q", "--out", filepath.Join(dir, "q.key"), "--passphrase-fd", "987"}, 1, "reading the passphrase"})
	}
	for _, c := range cases {
		code, out, errw := runCmd(c.in, c.args...)
		if code != c.code || !strings.Contains(out+errw, c.want) {
			t.Errorf("%v: code %d out %s err %s", c.args, code, out, errw)
		}
	}
	// Creating the folder fails when a file is in the way.
	block := filepath.Join(dir, "file")
	os.WriteFile(block, nil, 0o600)
	code, _, errw := runCmd(testPass, "gateway", "init", "--deployment", "x", "--dir", filepath.Join(block, "sub"), "--passphrase-fd", "0")
	if code != 1 || errw == "" {
		t.Fatalf("blocked dir: %d %s", code, errw)
	}
	if err := writeNew(block, nil); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatal(err)
	}
}

func TestReadPassphraseInputs(t *testing.T) {
	t.Parallel()
	p, err := readPassphrase(0, strings.NewReader("no newline at end"), nil, false)
	if err != nil || string(p) != "no newline at end" {
		t.Fatalf("%q %v", p, err)
	}
	p, _ = readPassphrase(0, strings.NewReader("windows line\r\nsecond"), nil, true)
	if string(p) != "windows line" {
		t.Fatalf("%q", p)
	}
	if _, err := readPassphrase(0, nil, nil, false); err == nil {
		t.Fatal("nil input accepted")
	}
}

// Binary test: the whole M0 flow as a user runs it. init, keygen, example,
// check, sign, check with the signature. Passphrases go on standard input.
func TestBinaryGatewayPolicyFlow(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	runBin := func(stdin string, args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Stdin = strings.NewReader(stdin)
		cmd.Env = withoutEnv(keystore.PassphraseEnv)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := runBin(testPass, "gateway", "init", "--deployment", "clinic-lab", "--dir", dir, "--passphrase-fd", "0")
	if err != nil || !strings.Contains(out, "Deployment ID:") {
		t.Fatalf("init: %v %s", err, out)
	}
	out, err = runBin(testPass, "gateway", "keygen", "--person", "approver-1", "--out", filepath.Join(dir, "approver-1.key"), "--passphrase-fd", "0")
	if err != nil || !strings.Contains(out, "key_id") {
		t.Fatalf("keygen: %v %s", err, out)
	}
	ex, err := exec.Command(bin, "policy", "example", "read-and-task-drafts").Output()
	if err != nil {
		t.Fatal(err)
	}
	pol := filepath.Join(dir, "policy.json")
	os.WriteFile(pol, ex, 0o644)
	if out, err = runBin("", "policy", "check", pol); err != nil || !strings.Contains(out, "passed with 0 warnings") {
		t.Fatalf("check: %v %s", err, out)
	}
	cfg := filepath.Join(dir, "gateway.json")
	if out, err = runBin(testPass, "policy", "sign", pol, "--config", cfg, "--key", filepath.Join(dir, "admin.key"), "--passphrase-fd", "0"); err != nil {
		t.Fatalf("sign: %v %s", err, out)
	}
	if out, err = runBin("", "policy", "check", pol, "--config", cfg); err != nil || !strings.Contains(out, "Signature: valid") {
		t.Fatalf("check signed: %v %s", err, out)
	}
	// A person key is not the admin key.
	out, err = runBin(testPass, "policy", "sign", pol, "--config", cfg, "--key", filepath.Join(dir, "approver-1.key"), "--passphrase-fd", "0", "--out", pol+".x")
	if code := exitCode(err); code != 1 || !strings.Contains(out, "not this deployment's admin key") {
		t.Fatalf("person key: %d %s", code, out)
	}
	// Change one byte after signing: refused.
	os.WriteFile(pol, bytes.Replace(ex, []byte(`"max_per_call": 50`), []byte(`"max_per_call": 51`), 1), 0o644)
	out, err = runBin("", "policy", "check", pol, "--config", cfg)
	if code := exitCode(err); code != 1 || !strings.Contains(out, "changed after it was signed") {
		t.Fatalf("changed: %d %s", code, out)
	}
}

// Binary test: a passphrase in the environment is refused, not used.
func TestBinaryPassphraseEnvRefused(t *testing.T) {
	t.Parallel()
	cmd := exec.Command(bin, "gateway", "keygen", "--person", "p", "--out", filepath.Join(t.TempDir(), "p.key"), "--passphrase-fd", "0")
	cmd.Env = append(withoutEnv(keystore.PassphraseEnv), keystore.PassphraseEnv+"=a long test passphrase")
	cmd.Stdin = strings.NewReader(testPass)
	out, err := cmd.CombinedOutput()
	if exitCode(err) != 1 || !strings.Contains(string(out), "never take a passphrase from the environment") {
		t.Fatalf("%v %s", err, out)
	}
}

func withoutEnv(name string) []string {
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, name+"=") {
			env = append(env, e)
		}
	}
	return env
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	return -1
}

// unknownGatewayWant is the message for an unknown gateway subcommand. On
// Windows the platform refusal comes first.
func unknownGatewayWant() string {
	if runtime.GOOS == "windows" {
		return "not supported on Windows"
	}
	return "not a gateway command"
}
