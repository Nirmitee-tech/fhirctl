// Package osviewfake is a made-up operating system for fast tests of the
// host checks. Nothing here touches the real system. It is imported only by
// tests, so release binaries never contain it. What a fake test proves is
// the checks' decisions on these inputs; only runs on real machines with real
// users prove that the real OS calls return the same inputs.
package osviewfake

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview"
)

// OS is a fake system. Fill the maps, then hand it to the checks. It is safe
// for concurrent use once filled; Calls is guarded.
type OS struct {
	Name     string // GOOS, default "darwin"
	UID      int
	Files    map[string]osview.FileInfo
	Contents map[string][]byte
	Xattrs   map[string][]byte           // key: path + "\x00" + attribute name
	Denied   map[string]bool             // lstat of these paths fails with permission denied
	Cmds     map[string]osview.RunResult // key: command and arguments joined by spaces
	Users    map[string]osview.User
	Env      map[string]string
	DNS      map[string][]net.IP
	Ifaces   []osview.Iface
	Open     map[string]bool // "network addr" pairs that accept a connect
	Exe      string

	mu    sync.Mutex
	Calls []string // every command run, in order
}

var _ osview.OS = (*OS)(nil)

// New returns an empty fake macOS host where the current user is root.
func New() *OS {
	return &OS{Name: "darwin", Files: map[string]osview.FileInfo{}, Contents: map[string][]byte{},
		Xattrs: map[string][]byte{}, Denied: map[string]bool{}, Cmds: map[string]osview.RunResult{},
		Users: map[string]osview.User{}, Env: map[string]string{}, DNS: map[string][]net.IP{},
		Open: map[string]bool{}, Exe: "/usr/local/bin/fhirctl"}
}

// Dir adds a folder and returns the fake for chaining.
func (f *OS) Dir(p string, mode fs.FileMode, uid, gid int) *OS {
	f.Files[path.Clean(p)] = osview.FileInfo{Mode: fs.ModeDir | mode, UID: uid, GID: gid, Nlink: 2, Inode: f.inode()}
	return f
}

// File adds a regular file with contents.
func (f *OS) File(p string, mode fs.FileMode, uid, gid int, body string) *OS {
	p = path.Clean(p)
	f.Files[p] = osview.FileInfo{Mode: mode, UID: uid, GID: gid, Nlink: 1, Size: int64(len(body)), Inode: f.inode(),
		ModTime: time.Unix(1_700_000_000, 0), CTime: time.Unix(1_700_000_000, 0)}
	f.Contents[p] = []byte(body)
	return f
}

// Link adds a symlink.
func (f *OS) Link(p, target string, uid int) *OS {
	f.Files[path.Clean(p)] = osview.FileInfo{Mode: fs.ModeSymlink | 0o755, UID: uid, Nlink: 1, Link: target, Inode: f.inode()}
	return f
}

// Cmd sets the result of one command line.
func (f *OS) Cmd(out string, exit int, name string, args ...string) *OS {
	f.Cmds[strings.Join(append([]string{name}, args...), " ")] = osview.RunResult{Stdout: []byte(out), Exit: exit}
	return f
}

// User adds a local user.
func (f *OS) User(name string, uid, gid int, home string) *OS {
	f.Users[name] = osview.User{Name: name, UID: uid, GID: gid, Home: home}
	return f
}

func (f *OS) inode() uint64 { return uint64(len(f.Files) + 100) }

// GOOS returns the fake system name.
func (f *OS) GOOS() string {
	if f.Name == "" {
		return "darwin"
	}
	return f.Name
}

// Getuid returns the fake user ID of this process.
func (f *OS) Getuid() int { return f.UID }

// Lstat returns the fake metadata.
func (f *OS) Lstat(p string) (osview.FileInfo, error) {
	p = path.Clean(p)
	if f.Denied[p] {
		return osview.FileInfo{}, &fs.PathError{Op: "lstat", Path: p, Err: fs.ErrPermission}
	}
	fi, ok := f.Files[p]
	if !ok {
		return osview.FileInfo{}, &fs.PathError{Op: "lstat", Path: p, Err: fs.ErrNotExist}
	}
	return fi, nil
}

// ReadFile returns fake contents.
func (f *OS) ReadFile(p string) ([]byte, error) {
	p = path.Clean(p)
	if f.Denied[p] {
		return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
	}
	b, ok := f.Contents[p]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
	}
	return b, nil
}

// ReadDirNames lists fake entries directly under p.
func (f *OS) ReadDirNames(p string) ([]string, error) {
	p = path.Clean(p)
	fi, ok := f.Files[p]
	if !ok || !fi.Mode.IsDir() {
		return nil, &fs.PathError{Op: "readdir", Path: p, Err: fs.ErrNotExist}
	}
	var out []string
	for k := range f.Files {
		if path.Dir(k) == p && k != p {
			out = append(out, path.Base(k))
		}
	}
	sort.Strings(out)
	return out, nil
}

// Getxattr returns a fake attribute or "not found".
func (f *OS) Getxattr(p, name string) ([]byte, error) {
	if b, ok := f.Xattrs[path.Clean(p)+"\x00"+name]; ok {
		return b, nil
	}
	return nil, errors.New("no such attribute")
}

// LookupUser finds a fake user.
func (f *OS) LookupUser(name string) (osview.User, error) {
	u, ok := f.Users[name]
	if !ok {
		return osview.User{}, errors.New("unknown user " + name)
	}
	return u, nil
}

// Getenv reads the fake environment.
func (f *OS) Getenv(name string) string { return f.Env[name] }

// Executable returns the fake binary path.
func (f *OS) Executable() (string, error) {
	if f.Exe == "" {
		return "", errors.New("no executable path")
	}
	return f.Exe, nil
}

// Run returns the canned result, or "command not found" (exit 127).
func (f *OS) Run(_ context.Context, name string, args ...string) osview.RunResult {
	line := strings.Join(append([]string{name}, args...), " ")
	f.mu.Lock()
	f.Calls = append(f.Calls, line)
	f.mu.Unlock()
	if r, ok := f.Cmds[line]; ok {
		return r
	}
	return osview.RunResult{Exit: 127, Err: errors.New("fake: no result for " + line)}
}

// Resolve returns fake DNS answers; an IP literal resolves to itself.
func (f *OS) Resolve(_ context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	if ips, ok := f.DNS[host]; ok {
		return ips, nil
	}
	return nil, errors.New("fake: no such host " + host)
}

// Interfaces returns the fake interfaces.
func (f *OS) Interfaces() ([]osview.Iface, error) { return f.Ifaces, nil }

// Dial succeeds only for "network addr" pairs listed in Open.
func (f *OS) Dial(_ context.Context, network, addr string, _ time.Duration) error {
	if f.Open[network+" "+addr] {
		return nil
	}
	return errors.New("fake: connection refused")
}
