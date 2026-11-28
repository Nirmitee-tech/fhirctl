//go:build !windows

package gwlog

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// RealOS is the operating system itself.
type RealOS struct{}

// Getuid returns the user ID of this process.
func (RealOS) Getuid() int { return os.Getuid() }

// Stat describes path without following a final symlink.
func (RealOS) Stat(path string) (FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return FileInfo{}, err
	}
	out := FileInfo{Mode: fi.Mode()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		out.UID = int(st.Uid)
	}
	if fi.Mode().IsRegular() {
		out.AppendOnly, err = appendOnly(path)
	}
	return out, err
}

// Lock takes an exclusive flock on path, creating it 0600 if needed.
func (RealOS) Lock(path string) (func() error, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return f.Close, nil
}
