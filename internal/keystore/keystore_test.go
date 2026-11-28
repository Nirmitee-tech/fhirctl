package keystore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
)

type call struct {
	Name  string
	Args  []string
	Stdin string
}

// fakeRunner records every call and answers from a queue.
type fakeRunner struct {
	mu      sync.Mutex
	calls   []call
	results []Result
	err     error
}

func (f *fakeRunner) Run(name string, args []string, stdin []byte) (Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call{name, append([]string(nil), args...), string(stdin)})
	if f.err != nil {
		return Result{}, f.err
	}
	if len(f.results) == 0 {
		return Result{}, nil
	}
	r := f.results[0]
	f.results = f.results[1:]
	return r, nil
}

const secret = "s3cr3t-\x00-bytes\n"

var secretB64 = string(encode([]byte(secret)))

// noSecretInArgs fails if the secret, raw or encoded, appears in any argument.
func noSecretInArgs(t *testing.T, calls []call) {
	t.Helper()
	for _, c := range calls {
		for _, a := range c.Args {
			if strings.Contains(a, secretB64) || strings.Contains(a, "s3cr3t") {
				t.Fatalf("secret found in arguments of %s: %q", c.Name, a)
			}
		}
	}
}

func TestValidateName(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{"audit-key", "tenant.acme_audit", "A1"} {
		if err := ValidateName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "a b", "a/b", `a\b`, "-x;rm", "a'b", strings.Repeat("a", 129), "é"} {
		if ValidateName(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestMacKeychainArgs(t *testing.T) {
	t.Parallel()
	f := &fakeRunner{results: []Result{
		{},                                 // set
		{Stdout: []byte(secretB64 + "\n")}, // get
		{ExitCode: 44, Stderr: []byte("not found")}, // get missing
		{},             // delete
		{ExitCode: 44}, // delete missing
	}}
	k := &MacKeychain{Runner: f}
	if err := k.Set("audit-key", []byte(secret)); err != nil {
		t.Fatal(err)
	}
	got, err := k.Get("audit-key")
	if err != nil || string(got) != secret {
		t.Fatalf("get = %q, %v", got, err)
	}
	if _, err := k.Get("audit-key"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if err := k.Delete("audit-key"); err != nil {
		t.Fatal(err)
	}
	if err := k.Delete("audit-key"); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
	want := []call{
		{"security", []string{"add-generic-password", "-U", "-s", "fhirctl", "-a", "audit-key", "-l", "fhirctl audit-key", "-w"}, secretB64 + "\n" + secretB64 + "\n"},
		{"security", []string{"find-generic-password", "-s", "fhirctl", "-a", "audit-key", "-w"}, ""},
		{"security", []string{"find-generic-password", "-s", "fhirctl", "-a", "audit-key", "-w"}, ""},
		{"security", []string{"delete-generic-password", "-s", "fhirctl", "-a", "audit-key"}, ""},
		{"security", []string{"delete-generic-password", "-s", "fhirctl", "-a", "audit-key"}, ""},
	}
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("calls:\n got %#v\nwant %#v", f.calls, want)
	}
	noSecretInArgs(t, f.calls)
}

func TestSecretServiceArgs(t *testing.T) {
	t.Parallel()
	f := &fakeRunner{results: []Result{
		{},                                    // set
		{Stdout: []byte(secretB64)},           // get
		{ExitCode: 1},                         // get missing
		{},                                    // delete
		{ExitCode: 1, Stderr: []byte("dbus")}, // delete failing
	}}
	k := &SecretService{Runner: f}
	if err := k.Set("audit-key", []byte(secret)); err != nil {
		t.Fatal(err)
	}
	if got, err := k.Get("audit-key"); err != nil || string(got) != secret {
		t.Fatalf("get = %q, %v", got, err)
	}
	if _, err := k.Get("audit-key"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if err := k.Delete("audit-key"); err != nil {
		t.Fatal(err)
	}
	if err := k.Delete("audit-key"); err == nil || !strings.Contains(err.Error(), "dbus") {
		t.Fatalf("delete failure: %v", err)
	}
	attr := []string{"service", "fhirctl", "account", "audit-key"}
	want := []call{
		{"secret-tool", append([]string{"store", "--label=fhirctl audit-key"}, attr...), secretB64},
		{"secret-tool", append([]string{"lookup"}, attr...), ""},
		{"secret-tool", append([]string{"lookup"}, attr...), ""},
		{"secret-tool", append([]string{"clear"}, attr...), ""},
		{"secret-tool", append([]string{"clear"}, attr...), ""},
	}
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("calls:\n got %#v\nwant %#v", f.calls, want)
	}
	noSecretInArgs(t, f.calls)
}

func TestWindowsDPAPIArgs(t *testing.T) {
	t.Parallel()
	f := &fakeRunner{results: []Result{{}, {Stdout: []byte(secretB64)}, {ExitCode: 3}, {}}}
	dir := `C:\Users\o'neil\AppData\fhirctl`
	k := &WindowsDPAPI{Runner: f, Dir: dir}
	if err := k.Set("audit-key", []byte(secret)); err != nil {
		t.Fatal(err)
	}
	if got, err := k.Get("audit-key"); err != nil || string(got) != secret {
		t.Fatalf("get = %q, %v", got, err)
	}
	if _, err := k.Get("audit-key"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if err := k.Delete("audit-key"); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 4 {
		t.Fatalf("%d calls", len(f.calls))
	}
	quoted := psQuote(filepath.Join(dir, "audit-key.dpapi"))
	if !strings.Contains(quoted, "o''neil") {
		t.Fatalf("quote not escaped: %s", quoted)
	}
	for i, c := range f.calls {
		if c.Name != "powershell.exe" || len(c.Args) != 4 || !reflect.DeepEqual(c.Args[:3], []string{"-NoProfile", "-NonInteractive", "-Command"}) {
			t.Fatalf("call %d: %#v", i, c)
		}
		if !strings.HasPrefix(c.Args[3], psPrelude+"$p="+quoted+"; ") {
			t.Fatalf("call %d script: %s", i, c.Args[3])
		}
	}
	if f.calls[0].Stdin != secretB64 || !strings.Contains(f.calls[0].Args[3], "ProtectedData]::Protect(") {
		t.Fatalf("set call: %#v", f.calls[0])
	}
	if !strings.Contains(f.calls[1].Args[3], "Unprotect(") || !strings.Contains(f.calls[3].Args[3], "Remove-Item") {
		t.Fatal("get or delete script wrong")
	}
	noSecretInArgs(t, f.calls)
}

// TestOSBackendErrors covers every failure path of the three OS backends.
func TestOSBackendErrors(t *testing.T) {
	t.Parallel()
	backends := func(r Runner) []Keystore {
		return []Keystore{&MacKeychain{Runner: r}, &SecretService{Runner: r}, &WindowsDPAPI{Runner: r, Dir: "d"}}
	}
	for _, k := range backends(&fakeRunner{}) {
		if _, err := k.Get("bad name"); err == nil {
			t.Error("Get bad name")
		}
		if err := k.Set("bad name", nil); err == nil {
			t.Error("Set bad name")
		}
		if err := k.Delete("bad name"); err == nil {
			t.Error("Delete bad name")
		}
	}
	boom := errors.New("cannot start")
	for _, k := range backends(&fakeRunner{err: boom}) {
		if _, err := k.Get("a"); !errors.Is(err, boom) {
			t.Errorf("%T Get: %v", k, err)
		}
		if err := k.Set("a", nil); !errors.Is(err, boom) {
			t.Errorf("%T Set: %v", k, err)
		}
		if err := k.Delete("a"); !errors.Is(err, boom) {
			t.Errorf("%T Delete: %v", k, err)
		}
	}
	long := bytes.Repeat([]byte("e"), 500)
	for _, k := range backends(nil) {
		f := &fakeRunner{results: []Result{
			{ExitCode: 9, Stderr: long},
			{ExitCode: 9, Stderr: []byte("locked")},
			{ExitCode: 9, Stderr: []byte("locked")},
			{Stdout: []byte("!!not base64!!")},
		}}
		switch k := k.(type) {
		case *MacKeychain:
			k.Runner = f
		case *SecretService:
			k.Runner = f
		case *WindowsDPAPI:
			k.Runner = f
		}
		if _, err := k.Get("a"); err == nil || len(err.Error()) > 400 {
			t.Errorf("%T Get failure: %v", k, err)
		}
		if err := k.Set("a", nil); err == nil {
			t.Errorf("%T Set failure", k)
		}
		if err := k.Delete("a"); err == nil {
			t.Errorf("%T Delete failure", k)
		}
		if _, err := k.Get("a"); err == nil {
			t.Errorf("%T bad base64 accepted", k)
		}
	}
}

func TestExecRunner(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	r, err := ExecRunner{}.Run("sh", []string{"-c", "cat; echo err >&2; exit 7"}, []byte("in"))
	if err != nil || string(r.Stdout) != "in" || string(r.Stderr) != "err\n" || r.ExitCode != 7 {
		t.Fatalf("%+v %v", r, err)
	}
	if r, err := (ExecRunner{}).Run("sh", []string{"-c", "true"}, nil); err != nil || r.ExitCode != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := (ExecRunner{}).Run("fhirctl-no-such-tool", nil, nil); err == nil {
		t.Fatal("missing tool ran")
	}
	// The child has no controlling terminal, so tools cannot prompt on it.
	r, _ = ExecRunner{}.Run("sh", []string{"-c", "(exec 3</dev/tty) 2>/dev/null && echo has-tty || echo no-tty"}, nil)
	if !strings.Contains(string(r.Stdout), "no-tty") {
		t.Fatalf("child has a terminal: %q %q", r.Stdout, r.Stderr)
	}
	if _, err := (ExecRunner{Timeout: 50_000_000}).Run("sleep", []string{"5"}, nil); err == nil {
		t.Fatal("timeout not reported as an error")
	}
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func found(string) (string, error)   { return "/bin/tool", nil }
func missing(string) (string, error) { return "", errors.New("not found") }

func TestOpenSelectsBackend(t *testing.T) {
	t.Parallel()
	cfg := func() (string, error) { return "/cfg", nil }
	pass := env(map[string]string{PassphraseEnv: "pw"})
	cases := []struct {
		goos string
		look func(string) (string, error)
		env  func(string) string
		want string
	}{
		{"darwin", found, env(nil), "macos-keychain"},
		{"linux", found, env(nil), "secret-service"},
		{"freebsd", found, env(nil), "secret-service"},
		{"windows", found, env(nil), "windows-dpapi"},
		{"darwin", missing, pass, "encrypted-file"},
		{"linux", missing, pass, "encrypted-file"},
		{"plan9", found, pass, "encrypted-file"},
		{"darwin", found, env(map[string]string{BackendEnv: "file", PassphraseEnv: "pw"}), "encrypted-file"},
	}
	for _, c := range cases {
		ks, name, err := Open(Options{GOOS: c.goos, LookPath: c.look, Getenv: c.env, ConfigDir: cfg})
		if err != nil || name != c.want || ks == nil {
			t.Errorf("%s: got %s, %v; want %s", c.goos, name, err, c.want)
		}
		if w, ok := ks.(*WindowsDPAPI); ok && w.Dir != filepath.Join("/cfg", "fhirctl", "secrets") {
			t.Errorf("windows dir %s", w.Dir)
		}
		if f, ok := ks.(*File); ok && (f.Path != filepath.Join("/cfg", "fhirctl", "keystore.enc") || string(f.Passphrase) != "pw") {
			t.Errorf("file %+v", f)
		}
	}
	if _, _, err := Open(Options{GOOS: "linux", LookPath: missing, Getenv: env(nil)}); err == nil || !strings.Contains(err.Error(), PassphraseEnv) {
		t.Fatalf("no backend: %v", err)
	}
	cfgErr := func() (string, error) { return "", errors.New("no home") }
	if _, _, err := Open(Options{GOOS: "windows", LookPath: found, Getenv: env(nil), ConfigDir: cfgErr}); err == nil {
		t.Fatal("windows without config dir")
	}
	if _, _, err := Open(Options{GOOS: "linux", LookPath: missing, Getenv: pass, ConfigDir: cfgErr}); err == nil {
		t.Fatal("file without config dir")
	}
	ks, _, err := Open(Options{GOOS: "linux", LookPath: missing, Getenv: pass, FilePath: "/x/k.enc"})
	if err != nil || ks.(*File).Path != "/x/k.enc" {
		t.Fatalf("explicit path: %v", err)
	}
	ks, _, err = Open(Options{GOOS: "windows", LookPath: found, Getenv: env(nil), WindowsDir: `D:\s`})
	if err != nil || ks.(*WindowsDPAPI).Dir != `D:\s` {
		t.Fatalf("explicit windows dir: %v", err)
	}
	// Defaults fill in from the real system without panicking.
	_, _, _ = Open(Options{})
}

func newFile(t *testing.T, pass string) *File {
	t.Helper()
	return &File{Path: filepath.Join(t.TempDir(), "sub", "keystore.enc"), Passphrase: []byte(pass), Iterations: 1000}
}

func TestFileRoundTrip(t *testing.T) {
	t.Parallel()
	f := newFile(t, "correct horse")
	if _, err := f.Get("audit-key"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty: %v", err)
	}
	if err := f.Set("audit-key", []byte(secret)); err != nil {
		t.Fatal(err)
	}
	if err := f.Set("other", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if got, err := f.Get("audit-key"); err != nil || string(got) != secret {
		t.Fatalf("get = %q, %v", got, err)
	}
	fi, err := os.Stat(f.Path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	raw, _ := os.ReadFile(f.Path)
	if bytes.Contains(raw, []byte("s3cr3t")) || bytes.Contains(raw, []byte(secretB64)) || bytes.Contains(raw, []byte("audit-key")) {
		t.Fatal("plaintext secret or name in file")
	}
	if err := f.Delete("audit-key"); err != nil {
		t.Fatal(err)
	}
	if err := f.Delete("audit-key"); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
	if _, err := f.Get("audit-key"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if got, _ := f.Get("other"); string(got) != "x" {
		t.Fatal("other secret lost")
	}
	// A second File on the same path with the same passphrase reads it.
	g := &File{Path: f.Path, Passphrase: []byte("correct horse")}
	if got, err := g.Get("other"); err != nil || string(got) != "x" {
		t.Fatalf("reopen: %q %v", got, err)
	}
	entries, _ := os.ReadDir(filepath.Dir(f.Path))
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %d entries", len(entries))
	}
}

func TestFileWrongPassphraseAndTamper(t *testing.T) {
	t.Parallel()
	f := newFile(t, "right")
	if err := f.Set("k", []byte(secret)); err != nil {
		t.Fatal(err)
	}
	wrong := &File{Path: f.Path, Passphrase: []byte("wrong")}
	if _, err := wrong.Get("k"); !errors.Is(err, ErrBadPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if err := wrong.Set("k", []byte("overwrite")); !errors.Is(err, ErrBadPassphrase) {
		t.Fatalf("wrong passphrase set: %v", err)
	}
	if err := wrong.Delete("k"); !errors.Is(err, ErrBadPassphrase) {
		t.Fatalf("wrong passphrase delete: %v", err)
	}
	empty := &File{Path: f.Path}
	if _, err := empty.Get("k"); err == nil || !strings.Contains(err.Error(), PassphraseEnv) {
		t.Fatalf("empty passphrase: %v", err)
	}
	raw, _ := os.ReadFile(f.Path)
	edits := map[string]string{
		"lowered iterations": strings.Replace(string(raw), `"iter":1000`, `"iter":999`, 1),
		"zero iterations":    strings.Replace(string(raw), `"iter":1000`, `"iter":0`, 1),
		"short nonce":        strings.Replace(string(raw), `"nonce":"`, `"nonce":"AA`, 1),
		"changed ciphertext": strings.Replace(string(raw), `"ct":"`, `"ct":"AAAA`, 1),
		"not json":           "{",
		"other version":      strings.Replace(string(raw), `"v":1`, `"v":2`, 1),
	}
	for name, body := range edits {
		p := filepath.Join(t.TempDir(), "k.enc")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := (&File{Path: p, Passphrase: []byte("right")}).Get("k"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestFilePermissionAndIOErrors(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	f := newFile(t, "pw")
	if err := f.Set("k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.Path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Get("k"); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("loose mode accepted: %v", err)
	}
	if err := f.Set("bad name", nil); err == nil {
		t.Fatal("bad name set")
	}
	if _, err := f.Get("bad name"); err == nil {
		t.Fatal("bad name get")
	}
	if err := f.Delete("bad name"); err == nil {
		t.Fatal("bad name delete")
	}
	// A path whose parent is a file cannot be read or written.
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	g := &File{Path: filepath.Join(blocker, "k.enc"), Passphrase: []byte("pw"), Iterations: 1000}
	if err := g.Set("k", []byte("v")); err == nil {
		t.Fatal("write under a file succeeded")
	}
	// A read-only folder refuses the temp file.
	ro := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	h := &File{Path: filepath.Join(ro, "k.enc"), Passphrase: []byte("pw"), Iterations: 1000}
	if err := h.Set("k", []byte("v")); err == nil && os.Geteuid() != 0 {
		t.Fatal("write into read-only folder succeeded")
	}
	// A folder in place of the file cannot be read.
	d := &File{Path: t.TempDir(), Passphrase: []byte("pw")}
	if _, err := d.Get("k"); err == nil {
		t.Fatal("folder read as keystore")
	}
	// An unreadable file reports the error.
	u := newFile(t, "pw")
	if err := u.Set("k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(u.Path, 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Get("k"); err == nil && os.Geteuid() != 0 {
		t.Fatal("unreadable file read")
	}
}

func TestFileDecryptsToGarbage(t *testing.T) {
	t.Parallel()
	f := newFile(t, "pw")
	if err := f.Set("k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	// Re-encrypt contents that are not a JSON map, with the right passphrase.
	if err := f.write([]byte("not a map")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Get("k"); err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Fatalf("garbage contents: %v", err)
	}
}

func TestFileDefaultIterations(t *testing.T) {
	t.Parallel()
	f := &File{Path: filepath.Join(t.TempDir(), "k.enc"), Passphrase: []byte("pw")}
	if err := f.Set("k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(f.Path)
	if !bytes.Contains(raw, []byte(`"iter":600000`)) {
		t.Fatalf("default iterations not used: %s", raw[:40])
	}
}
