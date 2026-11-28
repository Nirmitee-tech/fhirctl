package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/tenant"
)

// fileEnv is a fake environment that always forces the encrypted-file
// keystore, so no test reaches the real OS keychain.
func fileEnv(t *testing.T, kv ...string) func(string) string {
	m := map[string]string{"FHIRCTL_HOME": t.TempDir(), "FHIRCTL_KEYSTORE": "file", "FHIRCTL_KEYSTORE_PASSPHRASE": "test pass"}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return func(k string) string { return m[k] }
}

func TestScopeNoTenantKeepsPaths(t *testing.T) {
	t.Parallel()
	s, err := scopeFrom(fileEnv(t))
	if err != nil || s != nil {
		t.Fatalf("s=%v err=%v", s, err)
	}
	for _, p := range []string{"out", "../x", "/abs/path", ""} {
		if got, err := s.path(tenant.DataDir, p); err != nil || got != p {
			t.Errorf("%q: got %q %v", p, got, err)
		}
	}
}

func TestScopeBadTenant(t *testing.T) {
	t.Parallel()
	if _, err := scopeFrom(fileEnv(t, "FHIRCTL_TENANT", "Bad_ID")); !errors.Is(err, tenant.ErrBadID) {
		t.Fatalf("err=%v", err)
	}
	f := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(f, nil, 0o600)
	if _, err := scopeFrom(fileEnv(t, "FHIRCTL_TENANT", "acme", "FHIRCTL_HOME", f)); err == nil {
		t.Fatal("home that is a file was accepted")
	}
}

func TestScopePaths(t *testing.T) {
	t.Parallel()
	s, err := scopeFrom(fileEnv(t, "FHIRCTL_TENANT", "acme"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.path(tenant.DataDir, "run1/out")
	if err != nil || got != filepath.Join(s.t.Data(), "run1", "out") {
		t.Fatalf("relative: %q %v", got, err)
	}
	inside := filepath.Join(s.t.Audit(), "a.log")
	if got, err := s.path(tenant.DataDir, inside); err != nil || got != inside {
		t.Fatalf("absolute inside: %q %v", got, err)
	}
	for _, p := range []string{"../other", "a/../../b", filepath.Join(t.TempDir(), "x"), s.t.Dir() + "-evil"} {
		if _, err := s.path(tenant.DataDir, p); !errors.Is(err, tenant.ErrEscape) || !strings.Contains(err.Error(), `outside tenant "acme"`) {
			t.Errorf("%q: err=%v", p, err)
		}
	}
}

func TestKeystoreKeyRoundTrip(t *testing.T) {
	t.Parallel()
	// The no-tenant case writes NAME.pub to the working folder, so it is
	// covered by TestBinaryKeystoreNoTenant, which sets the folder.
	{
		get := fileEnv(t, "FHIRCTL_TENANT", "acme")
		pub, err := keygenKeystore(get, "signer")
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Base(pub) != "signer.pub" || !strings.Contains(pub, filepath.Join("acme", "keys")) {
			t.Fatalf("pub at %s", pub)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(pub), "signer.key")); err == nil {
			t.Fatal("private key written to disk")
		}
		key, err := loadAuditKey(get, "keystore:signer")
		if err != nil || len(key) != 64 {
			t.Fatalf("load: %v", err)
		}
		if _, err := keygenKeystore(get, "signer"); err == nil || !strings.Contains(err.Error(), "already holds") {
			t.Fatalf("overwrite allowed: %v", err)
		}
		// Another tenant in the same home cannot read it.
		other := func(k string) string {
			if k == "FHIRCTL_TENANT" {
				return "other"
			}
			return get(k)
		}
		if _, err := loadAuditKey(other, "keystore:signer"); err == nil {
			t.Fatal("other tenant read the key")
		}
	}
}

func TestKeystoreErrors(t *testing.T) {
	t.Parallel()
	get := fileEnv(t, "FHIRCTL_TENANT", "acme")
	for _, name := range []string{"", "a/b", strings.Repeat("x", 128)} {
		if _, err := keygenKeystore(get, name); err == nil {
			t.Errorf("name %q accepted", name)
		}
		if _, err := loadAuditKey(get, "keystore:"+name); err == nil {
			t.Errorf("load name %q accepted", name)
		}
	}
	if _, err := loadAuditKey(get, "keystore:missing"); err == nil || !strings.Contains(err.Error(), "audit keygen --keystore missing") {
		t.Fatalf("missing: %v", err)
	}
	noPass := fileEnv(t, "FHIRCTL_TENANT", "acme", "FHIRCTL_KEYSTORE_PASSPHRASE", "")
	if _, err := keygenKeystore(noPass, "k"); err == nil {
		t.Fatal("no passphrase accepted")
	}
	if _, err := loadAuditKey(noPass, "keystore:k"); err == nil {
		t.Fatal("no passphrase accepted on load")
	}
	bad := fileEnv(t, "FHIRCTL_TENANT", "BAD")
	if _, err := keygenKeystore(bad, "k"); err == nil {
		t.Fatal("bad tenant accepted")
	}
	if _, err := loadAuditKey(bad, "k.key"); err == nil {
		t.Fatal("bad tenant accepted on load")
	}
}

func TestLoadAuditKeyFile(t *testing.T) {
	t.Parallel()
	get := fileEnv(t, "FHIRCTL_TENANT", "acme")
	s, _ := scopeFrom(get)
	_ = os.WriteFile(filepath.Join(s.t.Keys(), "bad.key"), []byte("zz"), 0o600)
	_ = os.WriteFile(filepath.Join(s.t.Keys(), "short.key"), []byte("abcd"), 0o600)
	for p, want := range map[string]string{"bad.key": "not a fhirctl key", "short.key": "not a fhirctl key", "none.key": "", "../x.key": "outside tenant"} {
		if _, err := loadAuditKey(get, p); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestOpenKeystoreDefaultHome(t *testing.T) {
	t.Parallel()
	// No FHIRCTL_HOME: the file path is under the user's home. Opening does not
	// write anything; only Get or Set would.
	get := func(k string) string {
		return map[string]string{"FHIRCTL_KEYSTORE": "file", "FHIRCTL_KEYSTORE_PASSPHRASE": "p"}[k]
	}
	if _, err := openKeystore(get, nil); err != nil {
		t.Fatal(err)
	}
}

// Binary tests: drive the real program with the file keystore.

func tenantEnv(home string) []string {
	return []string{"FHIRCTL_HOME=" + home, "FHIRCTL_TENANT=acme", "FHIRCTL_KEYSTORE=file", "FHIRCTL_KEYSTORE_PASSPHRASE=test pass"}
}

func TestBinaryTenantExport(t *testing.T) {
	t.Parallel()
	s := seeded()
	defer s.Close()
	home := t.TempDir()
	env := tenantEnv(home)

	if out, code := runBin(t, env, "audit", "keygen", "--keystore", "signer"); code != 0 || !strings.Contains(out, "keystore:signer") {
		t.Fatalf("keygen %d: %s", code, out)
	}
	keys := filepath.Join(home, "tenants", "acme", "keys")
	if _, err := os.Stat(filepath.Join(keys, "signer.pub")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(keys, "signer.key")); err == nil {
		t.Fatal("private key file written")
	}

	out, code := runBin(t, env, "export", "--from", s.URL, "--types", "Patient", "--out", "run1",
		"--audit-log", "run1.log", "--audit-key", "keystore:signer")
	if code != 0 {
		t.Fatalf("export %d: %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(home, "tenants", "acme", "data", "run1", "Patient.ndjson")); err != nil {
		t.Fatalf("not under tenant folder: %v\n%s", err, out)
	}
	logPath := filepath.Join(home, "tenants", "acme", "audit", "run1.log")
	if out, code := runBin(t, nil, "audit", "verify", logPath, filepath.Join(keys, "signer.pub")); code != 0 || !strings.Contains(out, "OK:") {
		t.Fatalf("verify %d: %s", code, out)
	}

	other := filepath.Join(home, "tenants", "other")
	for _, args := range [][]string{
		{"export", "--from", s.URL, "--types", "Patient", "--out", "../other"},
		{"export", "--from", s.URL, "--types", "Patient", "--out", other},
		{"export", "--from", s.URL, "--types", "Patient", "--out", "ok", "--audit-log", "../../x.log", "--audit-key", "keystore:signer"},
		{"import", "--to", s.URL, "../other"},
		{"import", "--to", s.URL, "--checkpoint", "../ck.json", "run1"},
		{"protect", "run1", "../other"},
		{"audit", "keygen", "../k"},
	} {
		if out, code := runBin(t, env, args...); code != 1 || !strings.Contains(out, "outside tenant") {
			t.Errorf("%v: %d %s", args, code, out)
		}
	}
	if _, err := os.Stat(other); err == nil {
		t.Fatal("folder created outside the tenant")
	}
	if out, code := runBin(t, env, "import", "--to", s.URL, "run1"); code != 0 {
		t.Fatalf("import inside tenant %d: %s", code, out)
	}
	if out, code := runBin(t, env, "protect", "run1", "run1-safe"); code != 0 {
		t.Fatalf("protect inside tenant %d: %s", code, out)
	}
}

func TestBinaryKeystoreNoTenant(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := exec.Command(bin, "audit", "keygen", "--keystore", "k1")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "FHIRCTL_HOME="+dir, "FHIRCTL_TENANT=", "FHIRCTL_KEYSTORE=file", "FHIRCTL_KEYSTORE_PASSPHRASE=p")
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v: %s", err, buf.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "k1.pub")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "keystore.enc")); err != nil {
		t.Fatal("keystore file not in FHIRCTL_HOME:", err)
	}
	// Wrong passphrase is refused.
	out, code := runBin(t, []string{"FHIRCTL_HOME=" + dir, "FHIRCTL_TENANT=", "FHIRCTL_KEYSTORE=file", "FHIRCTL_KEYSTORE_PASSPHRASE=wrong"},
		"export", "--from", "http://127.0.0.1:1", "--types", "Patient", "--out", filepath.Join(dir, "o"),
		"--audit-log", filepath.Join(dir, "a.log"), "--audit-key", "keystore:k1")
	if code != 1 || !strings.Contains(out, "audit key") {
		t.Fatalf("%d: %s", code, out)
	}
}
