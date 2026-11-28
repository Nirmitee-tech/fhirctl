package gwlog

import (
	"errors"
	"io/fs"
	"net"
)

// OS is every operating-system call this package makes beyond plain file
// reads and writes: peer credentials on the writer socket, file owner and
// flags, the current user ID, and the --dev writer lock. Fast tests use a
// fake; RealOS is the real one.
type OS interface {
	// PeerUID returns the user ID of the process on the other end of a
	// Unix socket connection (getpeereid on macOS, SO_PEERCRED on Linux).
	PeerUID(c net.Conn) (int, error)
	// Getuid returns the user ID of this process.
	Getuid() int
	// Stat describes a path without following a final symlink.
	Stat(path string) (FileInfo, error)
	// Lock takes an exclusive, non-blocking lock on path (flock). The
	// returned function releases it.
	Lock(path string) (func() error, error)
}

// FileInfo is what the checks need to know about a path.
type FileInfo struct {
	Mode       fs.FileMode
	UID        int
	AppendOnly bool // set append-only by the OS (sappnd, uappnd or chattr +a)
}

// ErrUnsupported means this OS has no way to do what was asked. The gateway
// refuses to run rather than run without the check.
var ErrUnsupported = errors.New("not supported on this operating system")

// ErrLocked means another process holds the lock.
var ErrLocked = errors.New("held by another process")
