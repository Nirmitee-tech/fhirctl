//go:build darwin

package launch

import "golang.org/x/sys/unix"

// peerUID reads LOCAL_PEERCRED, the socket option the libc getpeereid call
// reads on macOS. The kernel records it at connect time.
func peerUID(fd int) (int, error) {
	c, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return -1, err
	}
	return int(c.Uid), nil
}
