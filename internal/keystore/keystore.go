// Package keystore stores small secrets, such as the audit signing key, in the
// operating system's credential store, with an encrypted-file fallback.
//
// Backends:
//   - macOS: the login keychain through the `security` command.
//   - Linux: the Secret Service (GNOME Keyring, KWallet) through `secret-tool`.
//   - Windows: a file per secret encrypted with DPAPI (current user scope)
//     through PowerShell. This is not Windows Credential Manager; see windows.go.
//   - File: one file encrypted with AES-256-GCM under a key derived from the
//     FHIRCTL_KEYSTORE_PASSPHRASE environment variable with PBKDF2-SHA256.
//
// The OS backends run their tool through a Runner, so tests can check the
// exact arguments. No backend puts a secret in command arguments, where other
// local users could see it in the process list; secrets go through stdin and
// come back through stdout.
package keystore

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Service is the service name every OS backend files secrets under.
const Service = "fhirctl"

// PassphraseEnv names the variable that holds the file backend's passphrase.
const PassphraseEnv = "FHIRCTL_KEYSTORE_PASSPHRASE"

// BackendEnv, when set to "file", forces the file backend.
const BackendEnv = "FHIRCTL_KEYSTORE"

// ErrNotFound means no secret is stored under that name.
var ErrNotFound = errors.New("secret not found in keystore")

// Keystore stores secrets by name. Delete of a missing name is not an error.
type Keystore interface {
	Get(name string) ([]byte, error)
	Set(name string, secret []byte) error
	Delete(name string) error
}

// ValidateName checks a secret name: 1 to 128 characters of letters, digits,
// dot, dash and underscore. The rule keeps names safe to pass as arguments
// and to use as file names.
func ValidateName(name string) error {
	if len(name) == 0 || len(name) > 128 {
		return fmt.Errorf("secret name must be 1 to 128 characters, got %d", len(name))
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') || name == "." || name == ".." {
			return fmt.Errorf("secret name %q may only use letters, digits, '.', '-' and '_'", name)
		}
	}
	return nil
}

// Result is what a command printed and how it exited.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Runner runs a command with stdin and returns its output. It returns an
// error only when the command could not run at all; a non-zero exit is
// reported in Result.ExitCode.
type Runner interface {
	Run(name string, args []string, stdin []byte) (Result, error)
}

// ExecRunner runs real commands. It detaches the child from the controlling
// terminal on Unix, so tools such as `security` read stdin instead of
// prompting on the terminal.
type ExecRunner struct {
	Timeout time.Duration // 0 means 30 seconds
}

// Run implements Runner.
func (e ExecRunner) Run(name string, args []string, stdin []byte) (Result, error) {
	timeout := e.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	detach(cmd)
	err := cmd.Run()
	res := Result{Stdout: out.Bytes(), Stderr: errb.Bytes()}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ctx.Err() == nil {
		res.ExitCode = ee.ExitCode()
		return res, nil
	}
	if err != nil {
		return res, fmt.Errorf("run %s: %w", name, err)
	}
	return res, nil
}

// encode turns a secret into text for stores that hold text. The caller
// should clear the result after use.
func encode(secret []byte) []byte {
	b := make([]byte, base64.StdEncoding.EncodedLen(len(secret)))
	base64.StdEncoding.Encode(b, secret)
	return b
}

func decode(text []byte) ([]byte, error) {
	text = bytes.TrimRight(text, "\r\n")
	b := make([]byte, base64.StdEncoding.DecodedLen(len(text)))
	n, err := base64.StdEncoding.Decode(b, text)
	if err != nil {
		return nil, fmt.Errorf("stored secret is not in the expected format: %w", err)
	}
	return b[:n], nil
}

func failed(tool string, r Result) error {
	msg := bytes.TrimSpace(r.Stderr)
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return fmt.Errorf("%s exited with code %d: %s", tool, r.ExitCode, msg)
}

// Options controls Open. Zero values use the real system.
type Options struct {
	GOOS       string                       // default runtime.GOOS
	LookPath   func(string) (string, error) // default exec.LookPath
	Getenv     func(string) string          // default os.Getenv
	Runner     Runner                       // default ExecRunner{}
	FilePath   string                       // default <user config dir>/fhirctl/keystore.enc
	WindowsDir string                       // default <user config dir>/fhirctl/secrets
	ConfigDir  func() (string, error)       // default os.UserConfigDir
}

// Open picks a backend: the OS store if its tool is installed, otherwise the
// encrypted file if a passphrase is set. Setting FHIRCTL_KEYSTORE=file forces
// the file backend. It returns the backend's name for logs.
func Open(o Options) (Keystore, string, error) {
	if o.GOOS == "" {
		o.GOOS = goos
	}
	if o.LookPath == nil {
		o.LookPath = exec.LookPath
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.Runner == nil {
		o.Runner = ExecRunner{}
	}
	if o.ConfigDir == nil {
		o.ConfigDir = os.UserConfigDir
	}
	if o.Getenv(BackendEnv) != "file" {
		switch o.GOOS {
		case "darwin":
			if _, err := o.LookPath("security"); err == nil {
				return &MacKeychain{Runner: o.Runner}, "macos-keychain", nil
			}
		case "linux", "freebsd", "openbsd", "netbsd":
			if _, err := o.LookPath("secret-tool"); err == nil {
				return &SecretService{Runner: o.Runner}, "secret-service", nil
			}
		case "windows":
			if _, err := o.LookPath("powershell.exe"); err == nil {
				dir := o.WindowsDir
				if dir == "" {
					cd, err := o.ConfigDir()
					if err != nil {
						return nil, "", err
					}
					dir = filepath.Join(cd, "fhirctl", "secrets")
				}
				return &WindowsDPAPI{Runner: o.Runner, Dir: dir}, "windows-dpapi", nil
			}
		}
	}
	pass := o.Getenv(PassphraseEnv)
	if pass == "" {
		return nil, "", fmt.Errorf("no OS keychain tool found for %s and %s is not set; install the keychain tool or set the passphrase to use the encrypted file", o.GOOS, PassphraseEnv)
	}
	path := o.FilePath
	if path == "" {
		cd, err := o.ConfigDir()
		if err != nil {
			return nil, "", err
		}
		path = filepath.Join(cd, "fhirctl", "keystore.enc")
	}
	return &File{Path: path, Passphrase: []byte(pass)}, "encrypted-file", nil
}
