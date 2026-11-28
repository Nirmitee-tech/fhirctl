//go:build integration && !unix

package integration

import "os/exec"

// detach does nothing here; the watchdog uses sh, which these systems may lack.
func detach(*exec.Cmd) {}
