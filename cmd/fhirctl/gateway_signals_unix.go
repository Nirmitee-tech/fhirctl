//go:build !windows

package main

import (
	"os/signal"
	"syscall"
)

// ignoreStopSignals makes a stdio session ignore the job-control signals
// sudo relays from the agent.
func ignoreStopSignals() { signal.Ignore(syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU) }
