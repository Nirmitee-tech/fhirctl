package launch

import (
	"errors"
	"net"
	"sync"
)

// fakeOS is the fake OS view for fast tests. It lives in a test file, so it
// is never compiled into a release binary.
type fakeOS struct {
	uid, euid int
	env       map[string]string
	users     map[int]string
	peers     map[net.Conn]int // peer user ID per server-side connection
	peerErr   error
	dial      func(path string) (net.Conn, error)
	chdirErr  error
	coreErr   error

	mu      sync.Mutex
	chdirTo string
	noCore  bool
}

func (f *fakeOS) Getuid() int  { return f.uid }
func (f *fakeOS) Geteuid() int { return f.euid }
func (f *fakeOS) Getenv(n string) (string, bool) {
	v, ok := f.env[n]
	return v, ok
}
func (f *fakeOS) Username(uid int) (string, error) {
	if n, ok := f.users[uid]; ok {
		return n, nil
	}
	return "", errors.New("unknown user")
}
func (f *fakeOS) Dial(p string) (net.Conn, error) {
	if f.dial == nil {
		return nil, errors.New("no such file or directory")
	}
	return f.dial(p)
}
func (f *fakeOS) Listen(string, uint32) (net.Listener, error) { return nil, ErrUnsupported }
func (f *fakeOS) PeerUID(c net.Conn) (int, error) {
	if f.peerErr != nil {
		return -1, f.peerErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if uid, ok := f.peers[c]; ok {
		return uid, nil
	}
	return -1, errors.New("no peer credentials")
}
func (f *fakeOS) Chdir(d string) error {
	f.mu.Lock()
	f.chdirTo = d
	f.mu.Unlock()
	return f.chdirErr
}
func (f *fakeOS) NoCoreDumps() error {
	f.mu.Lock()
	f.noCore = true
	f.mu.Unlock()
	return f.coreErr
}

type agentSet map[string]bool

func (a agentSet) IsAgent(n string) bool { return a[n] }

type hostCheck struct {
	lt  string
	err error
}

func (h hostCheck) LauncherType() (string, error) { return h.lt, h.err }
