//go:build integration && unix

package integration

import (
	"os/exec"
	"syscall"
)

// detach puts the watchdog in its own process group so it outlives this process.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }
