package gwlog

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

const testDep = "0123456789abcdef0123456789abcdef"

// fakeOS is the fake OS view used by fast tests.
type fakeOS struct {
	mu     sync.Mutex
	uid    int
	peer   int
	peerEr error
	stats  map[string]FileInfo
	locks  map[string]bool
}

func newFakeOS(uid int) *fakeOS {
	return &fakeOS{uid: uid, peer: uid, stats: map[string]FileInfo{}, locks: map[string]bool{}}
}

func (f *fakeOS) PeerUID(net.Conn) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.peer, f.peerEr
}
func (f *fakeOS) Getuid() int { return f.uid }
func (f *fakeOS) Stat(p string) (FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fi, ok := f.stats[p]
	if !ok {
		return fi, os.ErrNotExist
	}
	return fi, nil
}
func (f *fakeOS) Lock(p string) (func() error, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.locks[p] {
		return nil, ErrLocked
	}
	if p == "" {
		return nil, errors.New("no path")
	}
	f.locks[p] = true
	return func() error { f.mu.Lock(); delete(f.locks, p); f.mu.Unlock(); return nil }, nil
}

// flakyStore fails while fail is set.
type flakyStore struct {
	mu    sync.Mutex
	inner SecondStore
	fail  bool
	block chan struct{}
}

func (s *flakyStore) Append(r StoreRecord) error {
	s.mu.Lock()
	b := s.block
	s.block = nil
	failing := s.fail
	s.mu.Unlock()
	if b != nil {
		<-b
	}
	if failing {
		return errors.New("store unreachable")
	}
	return s.inner.Append(r)
}

func (s *flakyStore) set(fail bool) { s.mu.Lock(); s.fail = fail; s.mu.Unlock() }

type rig struct {
	dir      string
	logPath  string
	store    string
	audit    ed25519.PrivateKey
	auditPub ed25519.PublicKey
	admin    ed25519.PrivateKey
	adminIDs []string
	w        *Writer
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(nil)
	apub, apriv, _ := ed25519.GenerateKey(nil)
	r := &rig{dir: dir, logPath: filepath.Join(dir, "gateway.log"), store: filepath.Join(dir, "second.store"),
		audit: priv, auditPub: pub, admin: apriv, adminIDs: []string{signed.KeyID(apub)}}
	return r
}

func (r *rig) cfg(store SecondStore) Config {
	if store == nil {
		store = FileStore{Path: r.store}
	}
	return Config{LogPath: r.logPath, Store: store, AuditKey: r.audit, LogID: "log-1",
		DeploymentID: testDep, AdminKeyIDs: r.adminIDs}
}

func (r *rig) open(t *testing.T, store SecondStore) *Writer {
	t.Helper()
	w, err := Open(r.cfg(store))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Close)
	r.w = w
	return w
}

func (r *rig) verify() (VerifyResult, error) {
	lf, err := os.Open(r.logPath)
	if err != nil {
		return VerifyResult{}, err
	}
	defer lf.Close()
	sf, err := os.Open(r.store)
	if err != nil {
		return VerifyResult{}, err
	}
	defer sf.Close()
	return Verify(VerifyInput{Log: lf, Store: sf, LogID: "log-1", DeploymentID: testDep, AuditPub: r.auditPub, AdminKeyIDs: r.adminIDs})
}

func rec(agent, tool string, fields map[string]string) gwcore.LogRecord {
	return gwcore.LogRecord{Agent: agent, Person: "dr-lee", BindingID: "b1", Tool: tool, Decision: "allowed", Fields: fields}
}

func mustAppend(t *testing.T, w gwcore.LogWriter, r gwcore.LogRecord) {
	t.Helper()
	if err := w.Append(context.Background(), r); err != nil {
		t.Fatal(err)
	}
}

// shortDir makes a folder with a short path, since Unix socket paths are
// limited to about 104 bytes on macOS.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "gwl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met")
}
