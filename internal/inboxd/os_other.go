//go:build !(linux || darwin)

package inboxd

// NewOS returns a seam whose every call fails: the gateway runs on Linux
// and macOS only.
func NewOS() OS { return unsupported{} }
