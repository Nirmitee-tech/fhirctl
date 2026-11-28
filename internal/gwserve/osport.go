package gwserve

import (
	"errors"
	"os/user"
	"runtime"
	"strconv"
)

// OS is every operating-system fact this package reads. Tests use a fake, so
// the fast suite never needs real users or root.
type OS interface {
	GOOS() string
	CurrentUser() (uid int, name string, err error)
}

// RealOS reads the running system.
type RealOS struct{}

// GOOS is runtime.GOOS.
func (RealOS) GOOS() string { return runtime.GOOS }

// CurrentUser is the user this process runs as.
func (RealOS) CurrentUser() (int, string, error) {
	u, err := user.Current()
	if err != nil {
		return 0, "", err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		uid = -1 // Windows has SIDs, not numbers; the platform check refuses it first
	}
	return uid, u.Username, nil
}

// WindowsMessage is the fixed refusal for every gateway mode on Windows.
const WindowsMessage = "fhirctl gateway is not supported on Windows in this release. Its safety checks depend on file ownership and caller identity checks that are not built for Windows yet. Run the gateway on Linux or macOS. Other fhirctl commands work on Windows."

// ErrPlatform is returned on Windows.
var ErrPlatform = errors.New(WindowsMessage)

// CheckPlatform refuses Windows.
func CheckPlatform(o OS) error {
	if o.GOOS() == "windows" {
		return ErrPlatform
	}
	return nil
}
