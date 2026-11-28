package keystore

import (
	"bytes"
	"strings"
)

// MacKeychain stores secrets as generic passwords in the login keychain.
//
// Exposure: none in arguments. Set passes the secret on stdin, which
// `security add-generic-password -w` (with -w last) reads when it has no
// terminal; ExecRunner detaches the terminal for that reason. Get reads it
// from stdout. macOS may show a prompt asking to allow access the first time
// another program reads the item.
type MacKeychain struct{ Runner Runner }

const macNotFound = 44 // errSecItemNotFound exit status of `security`

// Get implements Keystore.
func (k *MacKeychain) Get(name string) ([]byte, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	r, err := k.Runner.Run("security", []string{"find-generic-password", "-s", Service, "-a", name, "-w"}, nil)
	if err != nil {
		return nil, err
	}
	defer clear(r.Stdout)
	switch r.ExitCode {
	case 0:
		return decode(r.Stdout)
	case macNotFound:
		return nil, ErrNotFound
	}
	return nil, failed("security find-generic-password", r)
}

// Set implements Keystore. It replaces an existing item (-U).
func (k *MacKeychain) Set(name string, secret []byte) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	enc := encode(secret)
	// The tool asks for the password twice: once, then to confirm.
	in := make([]byte, 0, 2*len(enc)+2)
	in = append(append(append(append(in, enc...), '\n'), enc...), '\n')
	defer clear(in)
	defer clear(enc)
	r, err := k.Runner.Run("security", []string{"add-generic-password", "-U", "-s", Service, "-a", name, "-l", Service + " " + name, "-w"}, in)
	if err != nil {
		return err
	}
	if r.ExitCode != 0 {
		return failed("security add-generic-password", r)
	}
	return nil
}

// Delete implements Keystore.
func (k *MacKeychain) Delete(name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	r, err := k.Runner.Run("security", []string{"delete-generic-password", "-s", Service, "-a", name}, nil)
	if err != nil {
		return err
	}
	if r.ExitCode != 0 && r.ExitCode != macNotFound {
		return failed("security delete-generic-password", r)
	}
	return nil
}

// SecretService stores secrets through the freedesktop Secret Service API
// (GNOME Keyring, KWallet) with `secret-tool`.
//
// Exposure: none in arguments. `secret-tool store` reads the secret from
// stdin and `secret-tool lookup` prints it to stdout. It needs an unlocked
// keyring and a D-Bus session, which headless servers often lack; use the
// file backend there.
type SecretService struct{ Runner Runner }

func attrs(name string) []string { return []string{"service", Service, "account", name} }

// Get implements Keystore.
func (k *SecretService) Get(name string) ([]byte, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	r, err := k.Runner.Run("secret-tool", append([]string{"lookup"}, attrs(name)...), nil)
	if err != nil {
		return nil, err
	}
	defer clear(r.Stdout)
	if r.ExitCode == 0 && len(r.Stdout) > 0 {
		return decode(r.Stdout)
	}
	// secret-tool exits 1 with no output when nothing matches.
	if len(bytes.TrimSpace(r.Stdout)) == 0 && len(bytes.TrimSpace(r.Stderr)) == 0 {
		return nil, ErrNotFound
	}
	return nil, failed("secret-tool lookup", r)
}

// Set implements Keystore. The Secret Service replaces an item with the same
// attributes.
func (k *SecretService) Set(name string, secret []byte) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	enc := encode(secret)
	defer clear(enc)
	r, err := k.Runner.Run("secret-tool", append([]string{"store", "--label=" + Service + " " + name}, attrs(name)...), enc)
	if err != nil {
		return err
	}
	if r.ExitCode != 0 {
		return failed("secret-tool store", r)
	}
	return nil
}

// Delete implements Keystore.
func (k *SecretService) Delete(name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	r, err := k.Runner.Run("secret-tool", append([]string{"clear"}, attrs(name)...), nil)
	if err != nil {
		return err
	}
	if r.ExitCode != 0 && len(bytes.TrimSpace(r.Stderr)) > 0 {
		return failed("secret-tool clear", r)
	}
	return nil
}

// psQuote quotes s as a PowerShell single-quoted string.
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
