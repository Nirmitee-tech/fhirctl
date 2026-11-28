//go:build windows

package gwrun

import "testing"

// The gateway runs only on Linux and macOS. Its tests use Unix sockets and
// the inbox folders' Unix modes, so on Windows they are skipped.
func TestWindowsRefused(t *testing.T) {
	t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
}
