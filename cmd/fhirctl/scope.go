package main

// Tenant scope and keystore wiring for the commands.
//
// The tenant is chosen with environment variables (FHIRCTL_TENANT and
// FHIRCTL_HOME), not a flag. Every command then gets it without each flag set
// changing, a wrapper script or CI job sets it once for a whole session, and a
// command that someone adds later cannot forget to accept it.

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Nirmitee-tech/fhirctl/internal/keystore"
	"github.com/Nirmitee-tech/fhirctl/internal/tenant"
)

// keystorePrefix marks an --audit-key value that names a keystore entry.
const keystorePrefix = "keystore:"

// scope is the active tenant. A nil scope means no tenant is set, and paths
// are used exactly as given.
type scope struct{ t *tenant.Tenant }

// scopeFrom reads FHIRCTL_TENANT and FHIRCTL_HOME (default ~/.fhirctl) and
// creates the tenant folder under <home>/tenants if it does not exist yet.
func scopeFrom(get func(string) string) (*scope, error) {
	id := get("FHIRCTL_TENANT")
	if id == "" {
		return nil, nil
	}
	home := get("FHIRCTL_HOME")
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("find home folder for FHIRCTL_HOME: %w", err)
		}
		home = filepath.Join(h, ".fhirctl")
	}
	root, err := tenant.NewRoot(filepath.Join(home, "tenants"))
	if err != nil {
		return nil, err
	}
	t, err := root.Create(id)
	if err != nil {
		return nil, fmt.Errorf("FHIRCTL_TENANT: %w", err)
	}
	return &scope{t: t}, nil
}

// path places p inside the tenant's sub folder (tenant.DataDir, KeysDir or
// AuditDir). A relative path is joined to that folder. An absolute path is
// accepted only if it already points inside the tenant folder. Anything that
// leaves the tenant folder is refused.
func (s *scope) path(sub, p string) (string, error) {
	if s == nil || p == "" {
		return p, nil
	}
	rel := sub + "/" + filepath.ToSlash(p)
	if filepath.IsAbs(p) {
		r, err := filepath.Rel(s.t.Dir(), p)
		if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
			return "", s.refuse(p, tenant.ErrEscape)
		}
		rel = filepath.ToSlash(r)
	}
	full, err := s.t.Resolve(rel)
	if err != nil {
		return "", s.refuse(p, err)
	}
	return full, nil
}

func (s *scope) refuse(p string, err error) error {
	return fmt.Errorf("%q is outside tenant %q (%w). Use a path inside %s", p, s.t.ID(), err, s.t.Dir())
}

// inTenant rewrites each path in place for the tenant named in the
// environment. With no tenant set it changes nothing.
func inTenant(sub string, ps ...*string) error {
	s, err := scopeFrom(getenv)
	if err != nil {
		return err
	}
	for _, p := range ps {
		if *p, err = s.path(sub, *p); err != nil {
			return err
		}
	}
	return nil
}

// openKeystore picks the OS keystore, or the encrypted file when
// FHIRCTL_KEYSTORE=file. The file lives in the tenant's keys folder, or in
// FHIRCTL_HOME (default ~/.fhirctl) when no tenant is set.
func openKeystore(get func(string) string, s *scope) (keystore.Keystore, error) {
	path := filepath.Join(get("FHIRCTL_HOME"), "keystore.enc")
	switch {
	case s != nil:
		path = filepath.Join(s.t.Keys(), "keystore.enc")
	case get("FHIRCTL_HOME") == "":
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(h, ".fhirctl", "keystore.enc")
	}
	ks, _, err := keystore.Open(keystore.Options{Getenv: get, FilePath: path})
	return ks, err
}

// keystoreName checks a key name and, under a tenant, prefixes the tenant ID so
// two tenants never share an entry in the OS keychain.
func keystoreName(s *scope, name string) (string, error) {
	if err := keystore.ValidateName(name); err != nil {
		return "", err
	}
	if s != nil {
		name = s.t.ID() + "." + name
	}
	return name, keystore.ValidateName(name)
}

// keygenKeystore makes a signing key, stores the private half in the
// keystore under name, and writes only <name>.pub to disk. It refuses to
// replace a key that is already stored.
func keygenKeystore(get func(string) string, name string) (string, error) {
	s, err := scopeFrom(get)
	if err != nil {
		return "", err
	}
	entry, err := keystoreName(s, name)
	if err != nil {
		return "", err
	}
	pubPath, err := s.path(tenant.KeysDir, name+".pub")
	if err != nil {
		return "", err
	}
	ks, err := openKeystore(get, s)
	if err != nil {
		return "", err
	}
	if old, err := ks.Get(entry); err == nil {
		clear(old)
		return "", fmt.Errorf("keystore already holds a key named %q. Pick another name", name)
	} else if !errors.Is(err, keystore.ErrNotFound) {
		return "", err
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", err
	}
	defer clear(priv)
	if err := ks.Set(entry, priv); err != nil {
		return "", err
	}
	if err := os.WriteFile(pubPath, []byte(hex.EncodeToString(pub)), 0o644); err != nil {
		return "", err
	}
	return pubPath, nil
}

// loadAuditKey reads a signing key from a hex key file, or from the keystore
// when the value is keystore:NAME. Under a tenant a key file path must be
// inside the tenant's keys folder.
func loadAuditKey(get func(string) string, keyPath string) (ed25519.PrivateKey, error) {
	s, err := scopeFrom(get)
	if err != nil {
		return nil, err
	}
	var key []byte
	if name, ok := strings.CutPrefix(keyPath, keystorePrefix); ok {
		entry, err := keystoreName(s, name)
		if err != nil {
			return nil, err
		}
		ks, err := openKeystore(get, s)
		if err != nil {
			return nil, err
		}
		if key, err = ks.Get(entry); err != nil {
			return nil, fmt.Errorf("audit key %q: %w. Make one with 'fhirctl audit keygen --keystore %s'", name, err, name)
		}
	} else {
		if keyPath, err = s.path(tenant.KeysDir, keyPath); err != nil {
			return nil, err
		}
		kb, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, err
		}
		if key, err = hex.DecodeString(strings.TrimSpace(string(kb))); err != nil {
			key = nil
		}
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("audit key is not a fhirctl key. Make one with 'fhirctl audit keygen <name>'")
	}
	return ed25519.PrivateKey(key), nil
}
