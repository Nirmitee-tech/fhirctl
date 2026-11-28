//go:build !(linux || darwin)

package inboxd

// NewOS returns a seam whose every call fails: the gateway runs on Linux
// and macOS only (R-P2).
func NewOS() OS { return unsupported{} }
