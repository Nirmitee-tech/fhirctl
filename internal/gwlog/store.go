package gwlog

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

// StoreRecord is one second-store line: the hash of one log entry, its
// sequence number and the log it belongs to, signed with the audit key.
type StoreRecord struct {
	LogID string    `json:"log_id"`
	Seq   int64     `json:"seq"`
	Hash  string    `json:"hash"`
	Time  time.Time `json:"time"`
	Sig   string    `json:"sig"`
}

const storeDomain = "fhirctl gateway second store v1\x00"

func storeMsg(r StoreRecord) []byte {
	r.Sig = ""
	b, _ := json.Marshal(r)
	s := sha256.Sum256(append([]byte(storeDomain), b...))
	return s[:]
}

func signStore(r *StoreRecord, key ed25519.PrivateKey) {
	r.Sig = hex.EncodeToString(ed25519.Sign(key, storeMsg(*r)))
}

// SecondStore takes one signed record per log entry. Append returns only once
// the record is durable (fsync for a file).
type SecondStore interface {
	Append(r StoreRecord) error
}

// FileStore is a second store in an append-only file. The file should be
// owned by another OS user and marked append-only by the OS (chflags sappnd
// on macOS, chattr +a on Linux); CheckStoreFile reports both.
type FileStore struct{ Path string }

// Append writes and fsyncs one line.
func (f FileStore) Append(r StoreRecord) error {
	b, _ := json.Marshal(r)
	fh, err := os.OpenFile(f.Path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return err
	}
	_, err = fh.Write(append(b, '\n'))
	if err == nil {
		err = fh.Sync()
	}
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	return err
}

// ReadStore returns, for one log, the hash recorded for each sequence number.
// It ignores lines that do not parse, records for another log, unsigned or
// wrongly signed records, and records out of sequence (each kept record has
// the next number after the last kept one, starting at 1).
func ReadStore(r io.Reader, logID string, pub ed25519.PublicKey) (map[int64]string, int64, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	got := map[int64]string{}
	var last int64
	for sc.Scan() {
		var rec StoreRecord
		if json.Unmarshal(sc.Bytes(), &rec) != nil || rec.LogID != logID || rec.Seq != last+1 {
			continue
		}
		sig, err := hex.DecodeString(rec.Sig)
		if err != nil || !ed25519.Verify(pub, storeMsg(rec), sig) {
			continue
		}
		got[rec.Seq] = rec.Hash
		last = rec.Seq
	}
	if err := sc.Err(); err != nil {
		return nil, 0, err
	}
	return got, last, nil
}

// CheckStoreFile is the doctor check for a file second store: the file must
// be append-only by the OS and owned by a user other than the gateway user.
// It does not prove who else can write the file; doctor's write checks
// cover that.
func CheckStoreFile(o OS, path string, gatewayUID int) error {
	fi, err := o.Stat(path)
	if err != nil {
		return fmt.Errorf("second store %s: %v", path, err)
	}
	if !fi.AppendOnly {
		return fmt.Errorf("second store %s is not append-only; run `chflags sappnd` (macOS) or `chattr +a` (Linux) on it as root", path)
	}
	if fi.UID == gatewayUID {
		return fmt.Errorf("second store %s is owned by the gateway user; give it to another user so the gateway cannot rewrite it", path)
	}
	return nil
}
