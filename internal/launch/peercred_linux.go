//go:build linux

package launch

import "golang.org/x/sys/unix"

// peerUID reads SO_PEERCRED: the credentials of the process that connected,
// recorded by the kernel at connect time.
func peerUID(fd int) (int, error) {
	c, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return -1, err
	}
	return int(c.Uid), nil
}
