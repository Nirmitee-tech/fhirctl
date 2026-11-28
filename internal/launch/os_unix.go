//go:build linux || darwin

package launch

import (
	"errors"
	"net"
	"os"
	"os/user"
	"strconv"

	"golang.org/x/sys/unix"
)

type realOS struct{}

// RealOS returns the operating system implementation.
func RealOS() OS { return realOS{} }

func (realOS) Getuid() int                    { return os.Getuid() }
func (realOS) Geteuid() int                   { return os.Geteuid() }
func (realOS) Getenv(n string) (string, bool) { return os.LookupEnv(n) }

func (realOS) Username(uid int) (string, error) {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return "", err
	}
	return u.Username, nil
}

func (realOS) Dial(path string) (net.Conn, error) { return net.Dial("unix", path) }

func (realOS) Listen(path string, mode uint32) (net.Listener, error) {
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, os.FileMode(mode)); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func (realOS) PeerUID(c net.Conn) (int, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1, errors.New("not a Unix socket connection")
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return -1, err
	}
	uid := -1
	var perr error
	if err := rc.Control(func(fd uintptr) { uid, perr = peerUID(int(fd)) }); err != nil {
		return -1, err
	}
	if perr != nil {
		return -1, perr
	}
	return uid, nil
}

func (realOS) Chdir(dir string) error { return os.Chdir(dir) }

func (realOS) NoCoreDumps() error {
	return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
}
