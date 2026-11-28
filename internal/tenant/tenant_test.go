package tenant

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func newRoot(t *testing.T) *Root {
	t.Helper()
	r, err := NewRoot(filepath.Join(t.TempDir(), "tenants"))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestValidateID(t *testing.T) {
	t.Parallel()
	good := []string{"a", "acme", "acme-health-2", "0", strings.Repeat("a", 63)}
	for _, id := range good {
		if err := ValidateID(id); err != nil {
			t.Errorf("%q refused: %v", id, err)
		}
	}
	bad := []string{"", strings.Repeat("a", 64), "Acme", "acme_x", "acme.x", "../x", "a/b", "-a", "a-", "a b", "é", "a\x00"}
	for _, id := range bad {
		if err := ValidateID(id); !errors.Is(err, ErrBadID) {
			t.Errorf("%q accepted: %v", id, err)
		}
	}
}

func TestCreateLayoutAndPermissions(t *testing.T) {
	t.Parallel()
	r := newRoot(t)
	ten, err := r.Create("acme")
	if err != nil {
		t.Fatal(err)
	}
	if ten.ID() != "acme" || ten.Dir() != filepath.Join(r.Dir(), "acme") {
		t.Fatalf("id=%s dir=%s", ten.ID(), ten.Dir())
	}
	for _, d := range []string{ten.Dir(), ten.Data(), ten.Keys(), ten.Audit()} {
		fi, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
			t.Errorf("%s has mode %v, want 0700", d, fi.Mode().Perm())
		}
	}
	// A loosened folder is tightened again on the next Create.
	if err := os.Chmod(ten.Data(), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Create("acme"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(ten.Data()); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
		t.Errorf("mode not reset: %v", fi.Mode().Perm())
	}
}

func TestCreateAndOpenErrors(t *testing.T) {
	t.Parallel()
	r := newRoot(t)
	if _, err := r.Create("BAD"); !errors.Is(err, ErrBadID) {
		t.Fatalf("create bad id: %v", err)
	}
	if _, err := r.Open("../etc"); !errors.Is(err, ErrBadID) {
		t.Fatalf("open bad id: %v", err)
	}
	if _, err := r.Open("ghost"); !errors.Is(err, ErrNoTenant) {
		t.Fatalf("open missing: %v", err)
	}
	// A tenant folder that is a symlink to elsewhere is refused.
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(r.Dir(), "evil")); err != nil {
		t.Skip("symlinks not available:", err)
	}
	if _, err := r.Open("evil"); !errors.Is(err, ErrEscape) {
		t.Fatalf("open symlinked tenant: %v", err)
	}
	if _, err := r.Create("evil"); !errors.Is(err, ErrEscape) {
		t.Fatalf("create symlinked tenant: %v", err)
	}
	// A plain file in place of a tenant folder is refused.
	if err := os.WriteFile(filepath.Join(r.Dir(), "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Open("file"); !errors.Is(err, ErrEscape) {
		t.Fatalf("open file tenant: %v", err)
	}
	// Create fails when the folder cannot be made.
	if _, err := r.Create("file"); err == nil {
		t.Fatal("create over a file succeeded")
	}
}

func TestNewRootErrors(t *testing.T) {
	t.Parallel()
	if _, err := NewRoot(""); err == nil {
		t.Fatal("empty root accepted")
	}
	f := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRoot(filepath.Join(f, "sub")); err == nil {
		t.Fatal("root under a file accepted")
	}
}

func TestResolveAllowed(t *testing.T) {
	t.Parallel()
	r := newRoot(t)
	ten, err := r.Create("acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ten.Data(), filepath.Join(ten.Dir(), "inner-link")); err != nil {
		t.Skip("symlinks not available:", err)
	}
	cases := map[string]string{
		"data/Patient.ndjson":         filepath.Join(ten.Data(), "Patient.ndjson"),
		"./keys/audit.key":            filepath.Join(ten.Keys(), "audit.key"),
		"data//x/./y.ndjson":          filepath.Join(ten.Data(), "x", "y.ndjson"),
		"audit":                       ten.Audit(),
		".":                           ten.Dir(),
		"new/deep/not/yet/there.json": filepath.Join(ten.Dir(), "new", "deep", "not", "yet", "there.json"),
		"inner-link/a.ndjson":         filepath.Join(ten.Data(), "a.ndjson"),
		"..data":                      filepath.Join(ten.Dir(), "..data"),
	}
	for in, want := range cases {
		got, err := ten.Resolve(in)
		if err != nil || got != want {
			t.Errorf("Resolve(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

// TestResolveRefusesEscapes tries every path trick we know and asserts each
// is refused with ErrEscape.
func TestResolveRefusesEscapes(t *testing.T) {
	t.Parallel()
	r := newRoot(t)
	acme, err := r.Create("acme")
	if err != nil {
		t.Fatal(err)
	}
	other, err := r.Create("other")
	if err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(other.Data(), "Patient.ndjson")
	if err := os.WriteFile(secret, []byte(`{"name":"Jane"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	links := map[string]string{
		"data/to-other":       other.Data(),                    // directory symlink to another tenant
		"data/to-secret":      secret,                          // file symlink to another tenant's file
		"data/to-root":        "/",                             // symlink to filesystem root
		"data/relative-up":    "../../other/data",              // relative symlink climbing out
		"data/to-outside":     outside,                         // symlink to an unrelated folder
		"data/dangling":       filepath.Join(outside, "nope"),  // dangling symlink
		"data/chain-a":        "chain-b",                       // chain of links ending outside
		"data/chain-b":        "../../other/data",              //
		"data/to-parent-self": filepath.Join(acme.Dir(), ".."), // symlink to the root folder
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(acme.Dir(), filepath.FromSlash(name))); err != nil {
			t.Skip("symlinks not available:", err)
		}
	}
	tricks := []string{
		"",
		"..",
		"../other/data/Patient.ndjson",
		"data/../../other/data/Patient.ndjson",
		"data/../..",
		"./../other",
		"data/./../../other",
		"a/b/../../../other",
		"/etc/passwd",
		"/" + secret,
		secret,
		"//server/share/x",
		`\\server\share\x`,
		`..\other\data`,
		`data\..\..\other`,
		"C:/Windows/system32",
		`C:\Windows`,
		"c:relative",
		"Z:",
		"data/\x00/x",
		"data/to-other/Patient.ndjson",
		"data/to-other",
		"data/to-secret",
		"data/to-root/etc/passwd",
		"data/relative-up/Patient.ndjson",
		"data/to-outside/new-file",
		"data/dangling",
		"data/dangling/child",
		"data/chain-a/Patient.ndjson",
		"data/to-parent-self/other/data/Patient.ndjson",
		"data/to-other/../../acme/data", // ".." after a link
	}
	for _, p := range tricks {
		got, err := acme.Resolve(p)
		if !errors.Is(err, ErrEscape) {
			t.Errorf("Resolve(%q) = %q, %v; want ErrEscape", p, got, err)
		}
	}
}

func TestWithin(t *testing.T) {
	t.Parallel()
	base := filepath.FromSlash("/r/acme")
	if !within(base, base) || !within(base, filepath.FromSlash("/r/acme/x")) {
		t.Fatal("inside path refused")
	}
	if within(base, filepath.FromSlash("/r/acme-2")) || within(base, filepath.FromSlash("/r")) {
		t.Fatal("sibling or parent accepted")
	}
	if within(base, "relative") {
		t.Fatal("relative path accepted")
	}
}
