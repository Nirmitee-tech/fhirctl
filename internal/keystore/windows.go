package keystore

import "path/filepath"

// WindowsDPAPI stores each secret in its own file under Dir, encrypted with
// the Windows Data Protection API in the current-user scope, driven through
// PowerShell.
//
// Why not Credential Manager: PowerShell has no built-in cmdlet to read a
// generic credential back (the CredentialManager module is a separate
// install), and cmdkey can add and delete credentials but cannot read the
// password. DPAPI gives the same protection model (only this Windows user on
// this machine can decrypt) with tools every Windows install has.
//
// Exposure: none in arguments. The secret goes to PowerShell on stdin and
// comes back on stdout; the path is the only value in the script.
//
// Tested here with a fake runner that checks the exact script and arguments.
// It has not been run against a real Windows machine in this repository's
// test suite.
type WindowsDPAPI struct {
	Runner Runner
	Dir    string
}

const psPrelude = "$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.Security; "

func (k *WindowsDPAPI) run(script string, stdin []byte) (Result, error) {
	return k.Runner.Run("powershell.exe", []string{"-NoProfile", "-NonInteractive", "-Command", psPrelude + script}, stdin)
}

func (k *WindowsDPAPI) path(name string) string { return filepath.Join(k.Dir, name+".dpapi") }

const winNotFound = 3

// Get implements Keystore.
func (k *WindowsDPAPI) Get(name string) ([]byte, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	script := "$p=" + psQuote(k.path(name)) + "; if (-not (Test-Path -LiteralPath $p)) { exit 3 }; " +
		"$b=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($p),$null,'CurrentUser'); " +
		"[Console]::Out.Write([Convert]::ToBase64String($b))"
	r, err := k.run(script, nil)
	if err != nil {
		return nil, err
	}
	defer clear(r.Stdout)
	switch r.ExitCode {
	case 0:
		return decode(r.Stdout)
	case winNotFound:
		return nil, ErrNotFound
	}
	return nil, failed("powershell DPAPI read", r)
}

// Set implements Keystore.
func (k *WindowsDPAPI) Set(name string, secret []byte) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	script := "$p=" + psQuote(k.path(name)) + "; " +
		"$b=[Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()); " +
		"$e=[Security.Cryptography.ProtectedData]::Protect($b,$null,'CurrentUser'); " +
		"New-Item -ItemType Directory -Force -Path (Split-Path -LiteralPath $p) | Out-Null; " +
		"[IO.File]::WriteAllBytes($p,$e)"
	enc := encode(secret)
	defer clear(enc)
	r, err := k.run(script, enc)
	if err != nil {
		return err
	}
	if r.ExitCode != 0 {
		return failed("powershell DPAPI write", r)
	}
	return nil
}

// Delete implements Keystore.
func (k *WindowsDPAPI) Delete(name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	script := "$p=" + psQuote(k.path(name)) + "; if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force }"
	r, err := k.run(script, nil)
	if err != nil {
		return err
	}
	if r.ExitCode != 0 {
		return failed("powershell DPAPI delete", r)
	}
	return nil
}
