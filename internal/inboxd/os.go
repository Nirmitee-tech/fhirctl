// Package inboxd is the inbox service of the agent gateway (R-V54, R-V56,
// R-P10, R-P11, R-P17). It moves signed bindings and revoke entries that
// binders and revokers drop in two group-writable inbox folders into the
// protected binding folder and revoke store, writes a heartbeat after each
// poll, and gives sessions read-only views of those stores (the
// gwcore.BindingStore, RevokeChecker and Heartbeat ports).
//
// Every call that touches the operating system goes through the OS
// interface, so fast tests run against a fake with no root and no extra
// users. The real implementation is in os_unix.go; Windows gets a refusal.
package inboxd

import (
	"errors"
	"io/fs"
	"time"
)

// Stat is what the service needs to know about one directory entry.
type Stat struct {
	Mode  fs.FileMode // type bits and permissions, Go's encoding (fs.ModeSetgid, fs.ModeSticky)
	UID   int
	GID   int
	Nlink uint64
	Dev   uint64
	Ino   uint64
	MTime time.Time
	Size  int64
}

// ErrExist is returned by LinkNew when the target name already exists.
var ErrExist = fs.ErrExist

// ErrUnsupported is returned by every OS call on a platform without the
// checks the service depends on (Windows, R-P2).
var ErrUnsupported = errors.New("fhirctl gateway is not supported on Windows in this release. Its safety checks depend on file ownership and caller identity checks that are not built for Windows yet. Run the gateway on Linux or macOS. Other fhirctl commands work on Windows.")

// OS is the operating-system seam.
type OS interface {
	// Names lists the entry names in dir, sorted.
	Names(dir string) ([]string, error)
	// Lstat stats path without following a final symlink.
	Lstat(path string) (Stat, error)
	// OpenRead opens path with O_RDONLY|O_NOFOLLOW|O_NONBLOCK, stats the
	// open handle, and reads at most limit+1 bytes when it is a regular
	// file. It never creates or writes the file (R-P10).
	OpenRead(path string, limit int64) (Stat, []byte, error)
	// Rename moves an entry.
	Rename(from, to string) error
	// Remove unlinks an entry or removes an empty directory.
	Remove(path string) error
	// LinkNew writes data under a temporary name in dir, fsyncs it, sets
	// perm, and links it to name, failing with ErrExist when name exists.
	// It is only used in folders the gateway user owns alone.
	LinkNew(dir, name string, data []byte, perm fs.FileMode) error
	// Replace writes data to path through a temporary name and a rename,
	// with mode perm.
	Replace(path string, data []byte, perm fs.FileMode) error
	// Append adds data to the end of path, creating it with perm.
	Append(path string, data []byte, perm fs.FileMode) error
	// GroupID returns the numeric ID of a named group.
	GroupID(group string) (int, error)
	// IsMember reports whether user uid is a member of group, by the OS
	// membership call (R-N1): dseditgroup on macOS, id -G on Linux.
	IsMember(uid int, group string) (bool, error)
	// ProcessHasGroup reports whether this process holds gid (getgroups).
	ProcessHasGroup(gid int) (bool, error)
	// UID is this process's user ID.
	UID() int
	// Lock takes an exclusive, non-blocking lock on path for the life of
	// the returned release function.
	Lock(path string) (func(), error)
	// Now is the clock.
	Now() time.Time
}

// unsupported is the seam on platforms without the gateway (R-P2). It is in
// a portable file so its refusals are tested on every platform.
type unsupported struct{}

func (unsupported) Names(string) ([]string, error)                    { return nil, ErrUnsupported }
func (unsupported) Lstat(string) (Stat, error)                        { return Stat{}, ErrUnsupported }
func (unsupported) OpenRead(string, int64) (Stat, []byte, error)      { return Stat{}, nil, ErrUnsupported }
func (unsupported) Rename(string, string) error                       { return ErrUnsupported }
func (unsupported) Remove(string) error                               { return ErrUnsupported }
func (unsupported) LinkNew(string, string, []byte, fs.FileMode) error { return ErrUnsupported }
func (unsupported) Replace(string, []byte, fs.FileMode) error         { return ErrUnsupported }
func (unsupported) Append(string, []byte, fs.FileMode) error          { return ErrUnsupported }
func (unsupported) GroupID(string) (int, error)                       { return 0, ErrUnsupported }
func (unsupported) IsMember(int, string) (bool, error)                { return false, ErrUnsupported }
func (unsupported) ProcessHasGroup(int) (bool, error)                 { return false, ErrUnsupported }
func (unsupported) UID() int                                          { return -1 }
func (unsupported) Lock(string) (func(), error)                       { return nil, ErrUnsupported }
func (unsupported) Now() time.Time                                    { return time.Now() }
