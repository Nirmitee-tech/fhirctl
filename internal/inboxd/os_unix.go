//go:build linux || darwin

package inboxd

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Real is the OS implementation used by the service and the commands.
type Real struct {
	// run executes an absolute-path command and returns its output and
	// exit code. Tests replace it; nil means os/exec.
	run func(name string, args ...string) ([]byte, int, error)
}

// NewOS returns the real OS seam.
func NewOS() OS { return &Real{} }

func (r *Real) exec(name string, args ...string) ([]byte, int, error) {
	if r.run != nil {
		return r.run(name, args...)
	}
	out, err := exec.Command(name, args...).Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out, ee.ExitCode(), nil
	}
	if err != nil {
		return out, -1, err
	}
	return out, 0, nil
}

func toStat(st *syscall.Stat_t, fi fs.FileInfo) Stat {
	return Stat{Mode: fi.Mode(), UID: int(st.Uid), GID: int(st.Gid), Nlink: uint64(st.Nlink), Dev: uint64(st.Dev), Ino: st.Ino,
		MTime: fi.ModTime(), Size: st.Size}
}

// Names lists dir sorted.
func (r *Real) Names(dir string) ([]string, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	n, err := f.Readdirnames(-1)
	sort.Strings(n)
	return n, err
}

// Lstat stats without following.
func (r *Real) Lstat(path string) (Stat, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return Stat{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return Stat{}, ErrUnsupported
	}
	return toStat(st, fi), nil
}

// OpenRead opens with O_RDONLY|O_NOFOLLOW|O_NONBLOCK (and O_NOCTTY), so a
// symlink fails with ELOOP and a FIFO does not block.
func (r *Real) OpenRead(path string, limit int64) (Stat, []byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return Stat{}, nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return Stat{}, nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return Stat{}, nil, ErrUnsupported
	}
	s := toStat(st, fi)
	if !fi.Mode().IsRegular() {
		return s, nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	return s, data, err
}

// Rename moves an entry.
func (r *Real) Rename(from, to string) error { return os.Rename(from, to) }

// Remove unlinks.
func (r *Real) Remove(path string) error { return os.Remove(path) }

func tmpName(dir string) string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return filepath.Join(dir, ".tmp."+hex.EncodeToString(b))
}

func writeSynced(path string, data []byte, perm fs.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(perm) // explicit: umask 077 would leave 0600 (measured on macOS, 28 Nov 2026)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// LinkNew writes, fsyncs and links so an existing name is never replaced.
func (r *Real) LinkNew(dir, name string, data []byte, perm fs.FileMode) error {
	tmp := tmpName(dir)
	if err := writeSynced(tmp, data, perm); err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := os.Link(tmp, filepath.Join(dir, name)); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ErrExist
		}
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	_ = d.Sync() // some file systems refuse fsync on a directory
	return nil
}

// Replace writes through a temporary name and a rename.
func (r *Real) Replace(path string, data []byte, perm fs.FileMode) error {
	tmp := tmpName(filepath.Dir(path))
	if err := writeSynced(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// Append adds data to path with O_APPEND.
func (r *Real) Append(path string, data []byte, perm fs.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// GroupID looks a group up by name.
func (r *Real) GroupID(group string) (int, error) {
	g, err := user.LookupGroup(group)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(g.Gid)
}

// IsMember asks the OS membership call, never /etc/group.
func (r *Real) IsMember(uid int, group string) (bool, error) {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return false, err
	}
	return r.isMember(runtime.GOOS, u.Username, group)
}

func (r *Real) isMember(goos, username, group string) (bool, error) {
	if goos == "darwin" {
		out, code, err := r.exec("/usr/sbin/dseditgroup", "-o", "checkmember", "-m", username, group)
		switch {
		case err != nil:
			return false, err
		case code == 0 && bytes.HasPrefix(out, []byte("yes")):
			return true, nil
		case code == 67 || bytes.HasPrefix(out, []byte("no")):
			return false, nil
		}
		return false, fmt.Errorf("dseditgroup exited %d for %s in %s", code, username, group)
	}
	gid, err := r.GroupID(group)
	if err != nil {
		return false, err
	}
	out, code, err := r.exec("/usr/bin/id", "-G", username)
	if err != nil || code != 0 {
		return false, fmt.Errorf("id -G %s failed (exit %d): %v", username, code, err)
	}
	for _, f := range strings.Fields(string(out)) {
		if f == strconv.Itoa(gid) {
			return true, nil
		}
	}
	return false, nil
}

// ProcessHasGroup reads this process's group list (getgroups) and its
// effective group.
func (r *Real) ProcessHasGroup(gid int) (bool, error) {
	if os.Getegid() == gid {
		return true, nil
	}
	gs, err := os.Getgroups()
	if err != nil {
		return false, err
	}
	for _, g := range gs {
		if g == gid {
			return true, nil
		}
	}
	return false, nil
}

// UID is the real user ID.
func (r *Real) UID() int { return os.Getuid() }

// Lock takes an exclusive flock without waiting.
func (r *Real) Lock(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another fhirctl gateway inboxd holds %s: %w", path, err)
	}
	return func() { f.Close() }, nil
}

// Now is time.Now.
func (r *Real) Now() time.Time { return time.Now() }
