package inboxd

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Exit codes and messages of bind, revoke, revoke --all, lift and reload
// after writing (R-V54 "Outcome").
const (
	ExitDelivered  = 0
	ExitNotYet     = 3
	ExitRefused    = 4
	DefaultWait    = 2 * time.Second
	outcomePoll    = 50 * time.Millisecond
	tmpPrefix      = ".tmp."
	pendingSuffix  = ".json"
	randomNameSize = 16
)

// WriteInbox drops data into an inbox folder the way R-V54 requires: a
// random .tmp. name created with O_CREAT|O_EXCL, the bytes written and
// synced, mode 0640 set on the open file whatever the umask, then a rename
// into place. It returns the final entry name.
func WriteInbox(dir string, data []byte) (string, error) {
	b := make([]byte, randomNameSize)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	name := hex.EncodeToString(b) + pendingSuffix
	tmp := filepath.Join(dir, tmpPrefix+hex.EncodeToString(b))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("cannot write to the inbox %s: %v. Check that you are in its group", dir, err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(InboxFileMode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(dir, name))
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	return name, nil
}

// Delivery is what the writer learned after writing.
type Delivery struct {
	Code    int    // ExitDelivered, ExitNotYet or ExitRefused
	Message string // the line to print
}

// WaitOutcome waits up to wait for inboxd's outcome of the entry name and
// returns the message and exit code of R-V54. what is "Binding" or
// "Revoke" (or "Lift", "Reload"). dev selects the --dev wording.
func WaitOutcome(l Layout, revoke bool, name, what string, wait time.Duration, dev bool) Delivery {
	p := filepath.Join(l.Outcome(revoke), NameHash(name))
	deadline := time.Now().Add(wait)
	for {
		b, err := os.ReadFile(p)
		if err == nil {
			out := strings.TrimSpace(string(b))
			if out == OutcomeCopied || out == OutcomeDuplicate {
				return Delivery{ExitDelivered, what + " delivered."}
			}
			return Delivery{ExitRefused, fmt.Sprintf("%s refused: %s. Write it again, and tell the admin.", what, out)}
		}
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(outcomePoll)
	}
	fi, err := os.Stat(l.Heartbeat())
	if err != nil || time.Since(fi.ModTime()) > StaleHeartbeat {
		if dev {
			return Delivery{ExitNotYet, what + " written, but the --dev gateway is not running. It will be applied when the gateway starts."}
		}
		return Delivery{ExitNotYet, what + " written, but the inbox service is not running. Tell the admin to check fhirctl gateway inboxd."}
	}
	return Delivery{ExitNotYet, what + " written, not yet picked up."}
}
