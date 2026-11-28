package launch

import "errors"

// WindowsRefusal is the fixed message of R-P2.
const WindowsRefusal = "fhirctl gateway is not supported on Windows in this release. Its safety checks depend on file ownership and caller identity checks that are not built for Windows yet. Run the gateway on Linux or macOS. Other fhirctl commands work on Windows."

// MacPreview is printed to stderr by the gateway and doctor on macOS.
const MacPreview = "macOS support is a preview: startup checks are not yet tested with separate users on macOS"

// ErrWindows carries WindowsRefusal.
var ErrWindows = errors.New(WindowsRefusal)

// keyTools are the gateway subcommands that only make keys and config files.
// They ran on Windows before the gateway existed and keep doing so.
var keyTools = map[string]bool{"init": true, "keygen": true}

// RefuseOn returns ErrWindows when the gateway subcommand sub must not run on
// goos. Every gateway mode, doctor, install, bridge and anything added later
// is refused on Windows; only init and keygen run there.
func RefuseOn(goos, sub string) error {
	if goos == "windows" && !keyTools[sub] {
		return ErrWindows
	}
	return nil
}

// PreviewNotice returns the macOS preview line, or "" on other platforms.
func PreviewNotice(goos string) string {
	if goos == "darwin" {
		return MacPreview
	}
	return ""
}
