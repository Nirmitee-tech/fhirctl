//go:build darwin

package gwlog

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// PeerUID reads the peer's user ID with LOCAL_PEERCRED, which getpeereid uses.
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
		var x *unix.Xucred
		x, gerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if gerr == nil {
			uid = int(x.Uid)
		}
	}); err != nil {
		return -1, err
	}
	return uid, gerr
}

func appendOnly(path string) (bool, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return false, err
	}
	return st.Flags&(unix.SF_APPEND|unix.UF_APPEND) != 0, nil
}
