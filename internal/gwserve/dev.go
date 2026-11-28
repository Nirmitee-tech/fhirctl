package gwserve

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
)

// The types in this file wire the gateway for --dev only. Each stands in for
// a part that milestone 1 builds elsewhere: the verified caller, the signed
// binding store, the revoke store, the inbox heartbeat and the single log
// writer. None of them is a security control, and the command refuses to use
// them outside --dev.

// DevIdentity reports the user this process runs as, with launcher "dev".
type DevIdentity struct{ OS OS }

// Caller implements gwcore.IdentitySource.
func (d DevIdentity) Caller(context.Context) (gwcore.Caller, error) {
	uid, name, err := d.OS.CurrentUser()
	if err != nil {
		return gwcore.Caller{}, err
	}
	return gwcore.Caller{UID: uid, Username: name, Launcher: "dev"}, nil
}

// StaticBinding returns one fixed binding, for any agent user.
type StaticBinding struct{ B gwcore.Binding }

// Current implements gwcore.BindingStore.
func (s StaticBinding) Current(string) (gwcore.Binding, error) { return s.B, nil }

// NeverRevoked reports nothing revoked.
type NeverRevoked struct{}

// Revoked implements gwcore.RevokeChecker.
func (NeverRevoked) Revoked(string, string) (bool, error) { return false, nil }

// FreshHeartbeat reports a heartbeat that is always new.
type FreshHeartbeat struct{}

// Age implements gwcore.Heartbeat.
func (FreshHeartbeat) Age() (time.Duration, error) { return 0, nil }

// FileLog appends records as JSON lines to one file, mode 0600. It is not
// hash-chained and has no second store.
type FileLog struct {
	mu sync.Mutex
	f  *os.File
}

// OpenFileLog opens or creates the log file.
func OpenFileLog(path string) (*FileLog, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	return &FileLog{f: f}, nil
}

// Append implements gwcore.LogWriter.
func (l *FileLog) Append(_ context.Context, r gwcore.LogRecord) error {
	b, _ := json.Marshal(r) // a LogRecord always encodes
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return errors.New("log is closed")
	}
	_, err := l.f.Write(append(b, '\n'))
	return err
}

// Close closes the file.
func (l *FileLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// FHIRUpstream adapts a fhir.Client to gwcore.Upstream.
type FHIRUpstream struct{ C *fhir.Client }

// Search implements gwcore.Upstream.
func (u FHIRUpstream) Search(ctx context.Context, t string, params map[string][]string, fn func(raw []byte) error) (int, error) {
	return u.C.Search(ctx, t, url.Values(params), func(raw json.RawMessage) error { return fn(raw) })
}

// Read implements gwcore.Upstream.
func (u FHIRUpstream) Read(ctx context.Context, t, id string) ([]byte, error) {
	return u.C.Read(ctx, t, id)
}
