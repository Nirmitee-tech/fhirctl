//go:build !windows

package gwrun

import "syscall"

// FreeSpace is the free bytes an unprivileged user can use on the volume
// holding path.
func FreeSpace(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}
