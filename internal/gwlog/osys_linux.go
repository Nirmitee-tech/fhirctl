//go:build linux

package gwlog

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// PeerUID reads the peer's user ID with SO_PEERCRED.
func (RealOS) PeerUID(c net.Conn) (int, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1, fmt.Errorf("peer check needs a Unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1, err
	}
	uid := -1
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		var u *unix.Ucred
		u, gerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if gerr == nil {
			uid = int(u.Uid)
		}
	}); err != nil {
		return -1, err
	}
	return uid, gerr
}

// fsAppendFL is FS_APPEND_FL from linux/fs.h, set by chattr +a.
const fsAppendFL = 0x20

func appendOnly(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	flags, err := unix.IoctlGetUint32(int(f.Fd()), unix.FS_IOC_GETFLAGS)
	if err != nil {
		return false, fmt.Errorf("reading file flags of %s: %v", path, err)
	}
	return flags&fsAppendFL != 0, nil
}
