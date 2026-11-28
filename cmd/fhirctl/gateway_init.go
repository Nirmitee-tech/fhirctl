package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Nirmitee-tech/fhirctl/internal/keystore"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
	"golang.org/x/term"
)

// Gateway setup commands. The gateway itself is not built yet; these
// commands make the deployment ID and the keys it will trust, so policies can
// be written, checked and signed now.

const gatewayUsage = `Usage:
  fhirctl gateway init --deployment NAME [--dir DIR] [--passphrase-fd N]
      Make a new deployment: a random deployment ID, the admin signing key
      (admin.key, passphrase-protected) and the config (gateway.json) in DIR.
  fhirctl gateway keygen --person PERSON_ID [--out FILE] [--passphrase-fd N]
      Make a signing key for a binder, approver or revoker. Prints the key ID
      and public key to put under persons in the policy.
  fhirctl gateway serve --stdio --dev ...
      Serve the read-only agent tools over stdio. Preview, synthetic data
      only; only --dev runs in this release (see gateway serve --help).
  fhirctl gateway bridge
      Run by the MCP client as the agent user. Connects stdio to the gateway
      socket. Takes no arguments. (Linux and macOS only.)

The passphrase is read from the terminal, or from --passphrase-fd N
(0 is standard input). Passphrases in the environment or on the command line
are refused. The gateway is a preview: serve runs with --dev only, and must never be used with PHI.
`

func cmdGateway(args []string, in io.Reader, out, errw io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(errw, gatewayUsage)
		return flag.ErrHelp
	}
	if err := refuseGatewayOn(runtime.GOOS, args[0], errw); err != nil {
		return err
	}
	switch args[0] {
	case "bridge":
		return gatewayBridge(args[1:], in, out, errw)
	case "init":
		return gatewayInit(args[1:], in, out, errw)
	case "keygen":
		return gatewayKeygen(args[1:], in, out, errw)
	case "serve":
		return gatewayServe(args[1:], in, out, errw)
	case "verify-log":
		return gatewayVerifyLog(args[1:], out, errw)
	case "report":
		return gatewayReport(args[1:], out, errw)
	case "export":
		return gatewayExport(args[1:], out, errw)
	case "prune":
		return gatewayPrune(args[1:], in, out, errw)
	case "checkpoint":
		return gatewayCheckpoint(args[1:], in, out, errw)
	case "attest":
		return gatewayAttest(args[1:], in, out, errw)
	case "bind":
		return gatewayBind(args[1:], in, out, errw)
	case "revoke":
		return gatewayRevoke(args[1:], in, out, errw)
	case "reload":
		return gatewayReload(args[1:], in, out, errw)
	case "inboxd":
		return gatewayInboxd(args[1:], in, out, errw)
	case "install":
		return gatewayInstall(args[1:], in, out, errw)
	case "doctor":
		return gatewayDoctor(args[1:], out, errw)
	default:
		fmt.Fprintf(errw, "fhirctl gateway %s is not available: it is not a gateway command. The gateway is a preview: serve runs with --dev only.\n\n%s", args[0], gatewayUsage)
		fmt.Fprintf(errw, "fhirctl gateway %s is not available: only init, keygen and bridge exist so far. The gateway itself is not built yet.\n\n%s", args[0], gatewayUsage)
		return flag.ErrHelp
	}
}

// readTerminal reads a passphrase from the terminal without echo. Tests have
// no terminal, so they reach only the refusal; the echo-off read itself is
// checked by hand.
func readTerminal(prompt string, errw io.Writer) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("no terminal to read the passphrase from; pass it on standard input with --passphrase-fd 0")
	}
	fmt.Fprint(errw, prompt)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(errw)
	return b, err
}

// readPassphrase reads a key passphrase from the terminal, or from file
// handle fd when fd >= 0. A new key asks twice on a terminal.
func readPassphrase(fd int, in io.Reader, errw io.Writer, newKey bool) ([]byte, error) {
	if _, set := os.LookupEnv(keystore.PassphraseEnv); set {
		return nil, fmt.Errorf("%s is set; signing keys never take a passphrase from the environment. Unset it and use the terminal or --passphrase-fd", keystore.PassphraseEnv)
	}
	if fd < 0 {
		p, err := readTerminal("Passphrase: ", errw)
		if err != nil || !newKey {
			return p, err
		}
		again, err := readTerminal("Same passphrase again: ", errw)
		if err != nil {
			return nil, err
		}
		if string(again) != string(p) {
			return nil, errors.New("the two passphrases differ")
		}
		return p, nil
	}
	r := in
	if fd > 0 {
		if runtime.GOOS == "windows" {
			return nil, errors.New("on Windows only --passphrase-fd 0 (standard input) is supported")
		}
		f := os.NewFile(uintptr(fd), "passphrase")
		if f == nil {
			return nil, fmt.Errorf("--passphrase-fd %d is not an open file handle", fd)
		}
		defer f.Close()
		r = f
	}
	if r == nil {
		return nil, errors.New("no input to read the passphrase from")
	}
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		return nil, fmt.Errorf("reading the passphrase from file handle %d: %v", fd, err)
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}

// writeNew writes a file that must not exist yet, readable only by the owner.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists; fhirctl never overwrites a key or config. Move it away first", path)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func gatewayInit(args []string, in io.Reader, out, errw io.Writer) error {
	fs := flag.NewFlagSet("gateway init", flag.ContinueOnError)
	fs.SetOutput(errw)
	name := fs.String("deployment", "", "a name for this deployment, such as clinic-lab")
	dir := fs.String("dir", ".", "folder for gateway.json and admin.key")
	pfd := fs.Int("passphrase-fd", -1, "read the passphrase from this file handle (0 is standard input)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || fs.NArg() != 0 {
		fmt.Fprint(errw, gatewayUsage)
		return flag.ErrHelp
	}
	cfgPath := filepath.Join(*dir, "gateway.json")
	keyPath := filepath.Join(*dir, "admin.key")
	for _, p := range []string{cfgPath, keyPath} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%s already exists; fhirctl never overwrites a key or config. Move it away first", p)
		}
	}
	pass, err := readPassphrase(*pfd, in, errw, true)
	if err != nil {
		return err
	}
	keyFile, pub, err := signed.NewKey(signed.RoleAdmin, "admin", pass, nil)
	if err != nil {
		return err
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	cfg := &signed.Config{Format: signed.ConfigFormat, DeploymentName: *name,
		DeploymentID: hex.EncodeToString(id), AdminKeySHA256: signed.KeyID(pub)}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	if err := writeNew(keyPath, keyFile); err != nil {
		return err
	}
	if err := writeNew(cfgPath, cfg.Marshal()); err != nil {
		return err
	}
	fmt.Fprintf(out, "Made deployment %q.\n  Deployment ID: %s\n  Admin key ID:  %s\n  Config:        %s\n  Admin key:     %s (passphrase-protected; keep it off the gateway host if you can)\n",
		*name, cfg.DeploymentID, cfg.AdminKeySHA256, cfgPath, keyPath)
	fmt.Fprintf(out, "Next: write a policy, run `fhirctl policy check FILE`, then `fhirctl policy sign FILE --config %s --key %s`.\n", cfgPath, keyPath)
	return nil
}

func gatewayKeygen(args []string, in io.Reader, out, errw io.Writer) error {
	fs := flag.NewFlagSet("gateway keygen", flag.ContinueOnError)
	fs.SetOutput(errw)
	person := fs.String("person", "", "the person ID this key belongs to, as named in the policy")
	path := fs.String("out", "", "key file to write (default PERSON_ID.key)")
	pfd := fs.Int("passphrase-fd", -1, "read the passphrase from this file handle (0 is standard input)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *person == "" || fs.NArg() != 0 {
		fmt.Fprint(errw, gatewayUsage)
		return flag.ErrHelp
	}
	if err := keystore.ValidateName(*person); err != nil {
		return fmt.Errorf("person ID: %v", err)
	}
	if *path == "" {
		*path = *person + ".key"
	}
	if _, err := os.Lstat(*path); err == nil {
		return fmt.Errorf("%s already exists; fhirctl never overwrites a key. Move it away first", *path)
	}
	pass, err := readPassphrase(*pfd, in, errw, true)
	if err != nil {
		return err
	}
	keyFile, pub, err := signed.NewKey(signed.RolePerson, *person, pass, nil)
	if err != nil {
		return err
	}
	if err := writeNew(*path, keyFile); err != nil {
		return err
	}
	kf, _ := signed.ReadKeyFile(keyFile)
	fmt.Fprintf(out, "Wrote %s for %s (passphrase-protected).\nAdd this under persons.%s.keys in the policy:\n", *path, *person, *person)
	fmt.Fprintf(out, "  {\"key_id\": %q, \"public_key\": %q}\n", signed.KeyID(pub), kf.PublicKey)
	return nil
}

// loadSigningKey opens a passphrase-protected key file. It refuses a file
// that other users can read (except on Windows, where mode bits mean
// nothing), and a key that is not passphrase-protected.
func loadSigningKey(path string, fd int, in io.Reader, errw io.Writer) (*signed.KeyFile, []byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if runtime.GOOS != "windows" {
		if err := signed.CheckMode(fi.Mode()); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	kf, err := signed.ReadKeyFile(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	pass, err := readPassphrase(fd, in, errw, false)
	if err != nil {
		return nil, nil, err
	}
	return kf, pass, nil
}
