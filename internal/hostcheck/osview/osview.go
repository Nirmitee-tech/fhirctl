// Package osview is the one place the host checks touch the operating
// system: file metadata, extended attributes, users, commands run by
// absolute path, name resolution, interfaces and TCP connects. The checks in
// package hostcheck depend only on the OS interface, so fast tests run them
// against the fake in osviewfake without root or real users. Release builds
// use Real only.
package osview

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"time"
)

// FileInfo is what an lstat call returns, plus the link target for a
// symlink. Times and the inode are what install records and the gateway
// compares later.
type FileInfo struct {
	Mode    fs.FileMode
	UID     int
	GID     int
	Nlink   uint64
	Size    int64
	Inode   uint64
	ModTime time.Time
	CTime   time.Time
	Link    string // symlink target, set only for symlinks
}

// User is a local account.
type User struct {
	Name string
	UID  int
	GID  int
	Home string
}

// RunResult is the outcome of a command. Exit is the exit status; Err is set
// only when the command could not be started at all.
type RunResult struct {
	Stdout []byte
	Stderr []byte // dseditgroup prints "Group not found." here (measured on macOS 26.5)
	Exit   int
	Err    error
}

// Iface is a network interface and its addresses.
type Iface struct {
	Name  string
	Addrs []net.IP
}

// OS is everything the host checks read from the system.
type OS interface {
	GOOS() string
	Getuid() int
	Lstat(path string) (FileInfo, error)
	ReadFile(path string) ([]byte, error)
	ReadDirNames(path string) ([]string, error)
	Getxattr(path, name string) ([]byte, error)
	LookupUser(name string) (User, error)
	Getenv(name string) string
	Executable() (string, error)
	// Run starts a command by absolute path with a cleared environment.
	Run(ctx context.Context, name string, args ...string) RunResult
	Resolve(ctx context.Context, host string) ([]net.IP, error)
	Interfaces() ([]Iface, error)
	// Dial opens and closes a connection as the current process.
	Dial(ctx context.Context, network, addr string, timeout time.Duration) error
}

// Real reads the running system.
type Real struct{}

var _ OS = Real{}

// GOOS returns runtime.GOOS.
func (Real) GOOS() string { return runtime.GOOS }

// Getuid returns the real user ID of this process (-1 on Windows).
func (Real) Getuid() int { return os.Getuid() }

// Lstat reads file metadata without following a final symlink.
func (Real) Lstat(path string) (FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return FileInfo{}, err
	}
	out := FileInfo{Mode: fi.Mode(), Size: fi.Size(), ModTime: fi.ModTime()}
	fillSys(fi, &out)
	if fi.Mode()&fs.ModeSymlink != 0 {
		out.Link, err = os.Readlink(path)
		if err != nil {
			return FileInfo{}, err
		}
	}
	return out, nil
}

// ReadFile reads a whole file.
func (Real) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

// ReadDirNames lists a folder's entries, sorted.
func (Real) ReadDirNames(path string) ([]string, error) {
	es, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(es))
	for i, e := range es {
		names[i] = e.Name()
	}
	return names, nil
}

// Getxattr reads an extended attribute. It is used on Linux for POSIX ACLs.
func (Real) Getxattr(path, name string) ([]byte, error) { return getxattr(path, name) }

// LookupUser finds a local user by name.
func (Real) LookupUser(name string) (User, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return User{}, err
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err := errors.Join(err1, err2); err != nil {
		return User{}, err
	}
	return User{Name: u.Username, UID: uid, GID: gid, Home: u.HomeDir}, nil
}

// Getenv reads an environment variable.
func (Real) Getenv(name string) string { return os.Getenv(name) }

// Executable is the path of the running binary.
func (Real) Executable() (string, error) { return os.Executable() }

// Run starts a command with an empty environment apart from a fixed PATH and
// the C locale, so the output is in the form the parsers expect.
func (Real) Run(ctx context.Context, name string, args ...string) RunResult {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return RunResult{Stdout: out.Bytes(), Stderr: errOut.Bytes(), Exit: ee.ExitCode()}
	}
	if err != nil {
		return RunResult{Exit: -1, Err: err}
	}
	return RunResult{Stdout: out.Bytes(), Stderr: errOut.Bytes()}
}

// Resolve looks a host name up with the system resolver.
func (Real) Resolve(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, len(addrs))
	for i, a := range addrs {
		out[i] = a.IP
	}
	return out, nil
}

// Interfaces lists every interface with its addresses.
func (Real) Interfaces() ([]Iface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Iface, 0, len(ifs))
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		ifc := Iface{Name: i.Name}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				ifc.Addrs = append(ifc.Addrs, n.IP)
			}
		}
		out = append(out, ifc)
	}
	return out, nil
}

// Dial opens a connection and closes it at once.
func (Real) Dial(ctx context.Context, network, addr string, timeout time.Duration) error {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return err
	}
	return c.Close()
}
