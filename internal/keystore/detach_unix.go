//go:build unix

package keystore

import (
	"os/exec"
	"syscall"
)

// detach starts the child in a new session with no controlling terminal, so
// password prompts read stdin instead of the user's terminal.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
