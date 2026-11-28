package inboxd

import (
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// fakeOS is an in-memory OS for fast tests: no root, no extra users.
// Hard links share one *inode, so link counts behave as on disk.
type fakeOS struct {
	mu        sync.Mutex
	ents      map[string]*inode
	nextIno   uint64
	uid       int
	now       time.Time
	groups    map[string]int
	members   map[string]bool // "uid/group"
	procGIDs  map[int]bool
	locked    map[string]bool
	noRename  map[string]bool // paths that cannot be renamed (a member's directory)
	unread    map[string]bool // paths OpenRead refuses with EACCES
	failNames map[string]bool
	failWrite map[string]bool // directory or file paths whose writes fail
	opened    []string        // every OpenRead path, to prove sessions open no inbox file
}

type inode struct {
	mode  fs.FileMode
	uid   int
	gid   int
	data  []byte
	ino   uint64
	mtime time.Time
	nlink uint64
}

func newFake(uid int) *fakeOS {
	f := &fakeOS{ents: map[string]*inode{}, uid: uid, now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
		groups: map[string]int{GroupBinders: 501, GroupRevokers: 502}, members: map[string]bool{},
		procGIDs: map[int]bool{501: true, 502: true}, locked: map[string]bool{}, noRename: map[string]bool{},
		unread: map[string]bool{}, failNames: map[string]bool{}, failWrite: map[string]bool{}}
	f.mkdir("/", 0o755, 0, 0)
	return f
}

func (f *fakeOS) mkdir(p string, mode fs.FileMode, uid, gid int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextIno++
	f.ents[p] = &inode{mode: fs.ModeDir | mode, uid: uid, gid: gid, ino: f.nextIno, mtime: f.now, nlink: 1}
}

func (f *fakeOS) put(p string, data []byte, mode fs.FileMode, uid int) *inode {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextIno++
	n := &inode{mode: mode, uid: uid, data: append([]byte(nil), data...), ino: f.nextIno, mtime: f.now, nlink: 1}
	f.ents[p] = n
	return n
}

func (f *fakeOS) link(from, to string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.ents[from]
	n.nlink++
	f.ents[to] = n
}

func (f *fakeOS) exists(p string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.ents[p]
	return ok
}

func (f *fakeOS) read(p string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if n, ok := f.ents[p]; ok {
		return string(n.data)
	}
	return ""
}

func (f *fakeOS) advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
}

func (f *fakeOS) stat(n *inode) Stat {
	return Stat{Mode: n.mode, UID: n.uid, GID: n.gid, Nlink: n.nlink, Dev: 1, Ino: n.ino, MTime: n.mtime, Size: int64(len(n.data))}
}

func notExist(op, p string) error { return &fs.PathError{Op: op, Path: p, Err: fs.ErrNotExist} }

func (f *fakeOS) Names(dir string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNames[dir] {
		return nil, &fs.PathError{Op: "open", Path: dir, Err: fs.ErrPermission}
	}
	if _, ok := f.ents[dir]; !ok {
		return nil, notExist("open", dir)
	}
	var out []string
	for p := range f.ents {
		if p != dir && path.Dir(p) == dir {
			out = append(out, path.Base(p))
		}
	}
	sort.Strings(out)
	return out, nil
}

func (f *fakeOS) Lstat(p string) (Stat, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.ents[p]
	if !ok {
		return Stat{}, notExist("lstat", p)
	}
	return f.stat(n), nil
}

func (f *fakeOS) OpenRead(p string, limit int64) (Stat, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opened = append(f.opened, p)
	n, ok := f.ents[p]
	switch {
	case !ok:
		return Stat{}, nil, notExist("open", p)
	case n.mode&fs.ModeSymlink != 0:
		return Stat{}, nil, &fs.PathError{Op: "open", Path: p, Err: syscall.ELOOP}
	case f.unread[p]:
		return Stat{}, nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
	case !n.mode.IsRegular():
		return f.stat(n), nil, nil // O_NONBLOCK: a FIFO opens without blocking
	}
	d := n.data
	if int64(len(d)) > limit+1 {
		d = d[:limit+1]
	}
	return f.stat(n), append([]byte(nil), d...), nil
}

func (f *fakeOS) Rename(from, to string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.ents[from]
	if !ok {
		return notExist("rename", from)
	}
	if f.noRename[from] || f.failWrite[path.Dir(to)] {
		return &fs.PathError{Op: "rename", Path: from, Err: fs.ErrPermission}
	}
	delete(f.ents, from)
	f.ents[to] = n
	return nil
}

func (f *fakeOS) Remove(p string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.ents[p]
	if !ok {
		return notExist("remove", p)
	}
	if f.noRename[p] {
		return &fs.PathError{Op: "remove", Path: p, Err: fs.ErrPermission}
	}
	n.nlink--
	delete(f.ents, p)
	return nil
}

func (f *fakeOS) LinkNew(dir, name string, data []byte, perm fs.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := path.Join(dir, name)
	if f.failWrite[dir] {
		return &fs.PathError{Op: "link", Path: p, Err: fs.ErrPermission}
	}
	if _, ok := f.ents[p]; ok {
		return ErrExist
	}
	f.nextIno++
	f.ents[p] = &inode{mode: perm, uid: f.uid, data: append([]byte(nil), data...), ino: f.nextIno, mtime: f.now, nlink: 1}
	return nil
}

func (f *fakeOS) Replace(p string, data []byte, perm fs.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failWrite[p] || f.failWrite[path.Dir(p)] {
		return &fs.PathError{Op: "write", Path: p, Err: fs.ErrPermission}
	}
	f.nextIno++
	f.ents[p] = &inode{mode: perm, uid: f.uid, data: append([]byte(nil), data...), ino: f.nextIno, mtime: f.now, nlink: 1}
	return nil
}

func (f *fakeOS) Append(p string, data []byte, perm fs.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failWrite[p] {
		return &fs.PathError{Op: "write", Path: p, Err: fs.ErrPermission}
	}
	n, ok := f.ents[p]
	if !ok {
		f.nextIno++
		n = &inode{mode: perm, uid: f.uid, ino: f.nextIno, nlink: 1}
		f.ents[p] = n
	}
	n.data = append(n.data, data...)
	n.mtime = f.now
	return nil
}

func (f *fakeOS) GroupID(g string) (int, error) {
	if id, ok := f.groups[g]; ok {
		return id, nil
	}
	return 0, notExist("group", g)
}

func (f *fakeOS) IsMember(uid int, g string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.members[key(uid, g)], nil
}

func key(uid int, g string) string { return strings.Join([]string{itoa(uid), g}, "/") }

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

func (f *fakeOS) ProcessHasGroup(gid int) (bool, error) { return f.procGIDs[gid], nil }
func (f *fakeOS) UID() int                              { return f.uid }

func (f *fakeOS) Lock(p string) (func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.locked[p] {
		return nil, &fs.PathError{Op: "flock", Path: p, Err: syscall.EWOULDBLOCK}
	}
	f.locked[p] = true
	return func() {
		f.mu.Lock()
		delete(f.locked, p)
		f.mu.Unlock()
	}, nil
}

func (f *fakeOS) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}
