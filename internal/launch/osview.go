package launch

import (
	"errors"
	"net"
)

// OS is every operating system call this package makes. RealOS is the only
// implementation outside tests.
type OS interface {
	Getuid() int
	Geteuid() int
	// Getenv reads one variable of this process.
	Getenv(name string) (string, bool)
	// Username returns the login name for a user ID.
	Username(uid int) (string, error)
	// Dial connects to a Unix socket.
	Dial(path string) (net.Conn, error)
	// Listen makes a Unix socket at path and sets its file mode.
	Listen(path string, mode uint32) (net.Listener, error)
	// PeerUID returns the user ID the kernel recorded for the other end of a
	// Unix socket connection at connect time.
	PeerUID(c net.Conn) (int, error)
	// Chdir changes the working directory of this process.
	Chdir(dir string) error
	// NoCoreDumps sets the core file size limit of this process to 0.
	NoCoreDumps() error
}

// ErrUnsupported is returned by RealOS on platforms without Unix sockets and
// peer credentials. The gateway refuses to start there before reaching it.
var ErrUnsupported = errors.New("this call is not supported on this platform")
