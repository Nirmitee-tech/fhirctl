// Package tenant keeps each tenant's files in its own folder and refuses any
// path that would leave it.
//
// Layout: <root>/<tenant-id>/{data,keys,audit}, every folder at permission 0700.
//
// What Resolve catches: "..", absolute paths, Windows drive letters and UNC
// prefixes, backslashes, NUL bytes, and symlinks (at any depth of the existing
// part of the path) that point outside the tenant folder.
//
// What it does not catch: a symlink swapped in after Resolve returns and before
// the caller opens the file (a time-of-check to time-of-use race). It also does
// not stop another process running as the same OS user from reading the files.
// Folder permissions keep other OS users out; this package keeps one tenant's
// code path out of another tenant's folder.
package tenant

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Folder names inside each tenant folder.
const (
	DataDir  = "data"
	KeysDir  = "keys"
	AuditDir = "audit"
)

var subdirs = []string{DataDir, KeysDir, AuditDir}

// ErrBadID means a tenant ID broke the naming rule.
var ErrBadID = errors.New("tenant ID must be 1 to 63 characters of lowercase a-z, 0-9 and dashes, and must not start or end with a dash")

// ErrEscape means a path would leave the tenant folder.
var ErrEscape = errors.New("path leaves the tenant folder")

// ErrNoTenant means the tenant folder does not exist.
var ErrNoTenant = errors.New("tenant does not exist")

// ValidateID checks a tenant ID. Leading and trailing dashes are refused so
// IDs cannot look like command-line flags.
func ValidateID(id string) error {
	if len(id) < 1 || len(id) > 63 || id[0] == '-' || id[len(id)-1] == '-' {
		return fmt.Errorf("%w: %q", ErrBadID, id)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return fmt.Errorf("%w: %q", ErrBadID, id)
		}
	}
	return nil
}

// Root is the folder that holds one subfolder per tenant.
type Root struct {
	dir string // absolute, symlinks resolved
}

// NewRoot creates the root folder if needed and returns it.
func NewRoot(dir string) (*Root, error) {
	if dir == "" {
		return nil, errors.New("tenant root folder is empty; pass a folder path")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create tenant root: %w", err)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	return &Root{dir: real}, nil
}

// Dir returns the resolved root folder.
func (r *Root) Dir() string { return r.dir }

// Create makes the tenant folder and its data, keys and audit folders at 0700.
// It is safe to call again for a tenant that exists; permissions are reset.
func (r *Root) Create(id string) (*Tenant, error) {
	if err := ValidateID(id); err != nil {
		return nil, err
	}
	dir := filepath.Join(r.dir, id)
	if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: tenant folder %s is a symlink", ErrEscape, id)
	}
	for _, d := range append([]string{""}, subdirs...) {
		p := filepath.Join(dir, d)
		if err := os.MkdirAll(p, 0o700); err != nil {
			return nil, fmt.Errorf("create tenant folder: %w", err)
		}
		// MkdirAll is subject to the umask and leaves existing folders alone.
		if err := os.Chmod(p, 0o700); err != nil {
			return nil, err
		}
	}
	return r.Open(id)
}

// Open returns an existing tenant.
func (r *Root) Open(id string) (*Tenant, error) {
	if err := ValidateID(id); err != nil {
		return nil, err
	}
	dir := filepath.Join(r.dir, id)
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrNoTenant, id)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("%w: tenant folder %s is not a plain folder", ErrEscape, id)
	}
	return &Tenant{id: id, dir: dir}, nil
}

// Tenant is one tenant's folder.
type Tenant struct {
	id  string
	dir string
}

// ID returns the tenant ID.
func (t *Tenant) ID() string { return t.id }

// Dir returns the tenant folder.
func (t *Tenant) Dir() string { return t.dir }

// Data returns the tenant's data folder.
func (t *Tenant) Data() string { return filepath.Join(t.dir, DataDir) }

// Keys returns the tenant's keys folder.
func (t *Tenant) Keys() string { return filepath.Join(t.dir, KeysDir) }

// Audit returns the tenant's audit folder.
func (t *Tenant) Audit() string { return filepath.Join(t.dir, AuditDir) }

// Resolve turns a path relative to the tenant folder into an absolute path,
// or refuses it with ErrEscape. The target does not need to exist yet; the
// part of the path that does exist is checked with filepath.EvalSymlinks.
func (t *Tenant) Resolve(rel string) (string, error) {
	if err := checkLexical(rel); err != nil {
		return "", err
	}
	full := filepath.Join(t.dir, filepath.FromSlash(rel))
	if !within(t.dir, full) {
		return "", fmt.Errorf("%w: %q", ErrEscape, rel)
	}
	// Resolve the longest existing prefix, then re-attach the missing tail.
	existing, tail := full, ""
	for {
		if _, err := os.Lstat(existing); err == nil {
			break
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return "", fmt.Errorf("%w: %q", ErrEscape, rel)
		}
		tail = filepath.Join(filepath.Base(existing), tail)
		existing = parent
	}
	real, err := filepath.EvalSymlinks(existing)
	if err != nil {
		// A dangling symlink lands here: refuse, since we cannot see its target.
		return "", fmt.Errorf("%w: %q: %v", ErrEscape, rel, err)
	}
	if !within(t.dir, real) {
		return "", fmt.Errorf("%w: %q resolves to %s", ErrEscape, rel, real)
	}
	return filepath.Join(real, tail), nil
}

// checkLexical refuses path forms that are never allowed, on every OS, so a
// path accepted on Linux is also safe if the same config is used on Windows.
func checkLexical(rel string) error {
	bad := func(why string) error { return fmt.Errorf("%w: %q (%s)", ErrEscape, rel, why) }
	switch {
	case rel == "":
		return bad("empty path")
	case strings.ContainsRune(rel, 0):
		return bad("NUL byte")
	case strings.ContainsRune(rel, '\\'):
		return bad("backslash")
	case filepath.IsAbs(rel) || strings.HasPrefix(rel, "/"):
		return bad("absolute path")
	case filepath.VolumeName(rel) != "" || hasDriveLetter(rel):
		return bad("volume name")
	}
	for _, part := range strings.Split(rel, "/") {
		if part == ".." {
			return bad("parent folder")
		}
	}
	return nil
}

func hasDriveLetter(p string) bool {
	return len(p) >= 2 && p[1] == ':' && (p[0]|0x20 >= 'a' && p[0]|0x20 <= 'z')
}

func within(base, p string) bool {
	rel, err := filepath.Rel(base, p)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
