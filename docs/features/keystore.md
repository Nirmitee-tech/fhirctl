# Keystore

fhirctl signs its audit log with a private key. That key has to live somewhere safer than a plain file. The keystore puts it in the operating system's own password store, and falls back to an encrypted file when there is none.

## How to use it

`fhirctl audit keygen --keystore NAME` stores the private signing key in the keystore and writes only `NAME.pub`. Sign a run with `--audit-key keystore:NAME`. Under a tenant the entry is stored as `<tenant>.NAME`.

## Where secrets go

| Machine | Where the secret is kept |
|---|---|
| macOS | The login keychain, through the built-in `security` tool. |
| Linux desktop | GNOME Keyring or KWallet, through `secret-tool` (package `libsecret-tools` on Debian and Ubuntu). |
| Windows | A file per secret, encrypted by Windows for the current user (DPAPI), through PowerShell. |
| Anything else, or a server without a keyring | One encrypted file, unlocked with a passphrase you set in `FHIRCTL_KEYSTORE_PASSPHRASE`. |

fhirctl picks the system store when its tool is installed. Set `FHIRCTL_KEYSTORE=file` to use the encrypted file even then.

The commands keep the encrypted file at `keystore.enc` in `FHIRCTL_HOME` (default `~/.fhirctl`), or in the tenant's `keys` folder when `FHIRCTL_TENANT` is set. The library on its own defaults to your user settings folder (`fhirctl/keystore.enc`). Only you can read the file (permission 0600), and fhirctl refuses to open it if other users can. The passphrase is stretched with PBKDF2 (600,000 rounds of SHA-256) into an AES-256-GCM key. Every save uses a new random salt.

## What is protected

- **Secrets on the command line.** No backend puts a secret in a command's arguments, where other users of the machine could see it in the process list. Secrets go to the tools through their input and come back through their output. The tests check the exact arguments of every command and fail if the secret appears in any of them.
- **The encrypted file at rest.** Without the passphrase the file cannot be read, and any change to it is detected.
- **A wrong passphrase.** It is refused with a clear message, and nothing is overwritten.

## What is not protected

- **The passphrase itself.** An environment variable can be read by other programs you run and by an administrator, and your shell may save it in its history. A short passphrase can be guessed by someone who copies the file; the stretching only slows them down.
- **Two fhirctl runs saving at the same moment** to the encrypted file. One of the two changes can be lost. There is no lock between separate runs.
- **Anyone logged in as you.** The keychain, the keyring and DPAPI all unlock for your login. They protect against other users and against a stolen disk, not against a program running as you. macOS may ask you to allow access the first time.
- **Windows Credential Manager.** The Windows backend uses DPAPI files instead, because Windows has no built-in command that reads a saved credential back. The protection is the same (only you, on this machine), but the secrets do not show in the Credential Manager window. This backend is checked with a fake PowerShell in tests and has not yet been run on a real Windows machine.
- **Linux servers without a desktop session.** `secret-tool` needs a running, unlocked keyring. Use the encrypted file there.

## For whoever builds this

- Commands: `cmd/fhirctl/scope.go` (`keygenKeystore`, `loadAuditKey`, `openKeystore`). Command tests force the file backend with `FHIRCTL_KEYSTORE=file` and never touch a real keychain.
- Package: `internal/keystore`. Interface `Keystore` with `Get`, `Set`, `Delete`; `Open(Options)` picks a backend and returns its name. Backends: `MacKeychain`, `SecretService`, `WindowsDPAPI`, `File`. Missing secrets return `keystore.ErrNotFound`; `Delete` of a missing name succeeds.
- Commands run through the `Runner` interface. `ExecRunner` detaches the child from the terminal (a new session on Unix) so `security add-generic-password -w` reads the secret from input instead of prompting.
- Secrets are base64 encoded in the OS stores, so binary keys survive.
- macOS: `add-generic-password -U -s fhirctl -a <name> -l "fhirctl <name>" -w` with the secret twice on input; `find-generic-password -s fhirctl -a <name> -w`; exit code 44 means not found.
- Linux: `secret-tool store --label=... service fhirctl account <name>` with the secret on input; `lookup` and `clear` with the same attributes.
- The key derivation uses `crypto/pbkdf2` from the Go standard library (Go 1.24 and later), so no extra dependency was added.
- Real keychain test: `go test -tags keychain ./internal/keystore` on a Mac. It adds and removes a throwaway item named `test-<random>`.
