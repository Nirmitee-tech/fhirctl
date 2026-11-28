// Package audit writes a hash-chained, Ed25519-signed log.
//
// What the checks catch: editing, removing, reordering or inserting any record,
// and records signed with a different key. What they do not catch: deleting the
// newest records from the end of the file. To catch that, keep the last hash
// somewhere else (for example in the run report).
package audit

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Record is one audit entry.
type Record struct {
	Seq    int64             `json:"seq"`
	Time   time.Time         `json:"time"`
	Actor  string            `json:"actor"`
	Action string            `json:"action"`
	Detail map[string]string `json:"detail,omitempty"`
	Prev   string            `json:"prev"`
	Hash   string            `json:"hash"`
	Sig    string            `json:"sig"`
}

// Writer appends signed records to w. It is not safe for concurrent use.
type Writer struct {
	w    io.Writer
	key  ed25519.PrivateKey
	seq  int64
	prev string
	now  func() time.Time
}

// NewWriter starts a new log.
func NewWriter(w io.Writer, key ed25519.PrivateKey) *Writer {
	return &Writer{w: w, key: key, prev: "genesis", now: time.Now}
}

func body(r Record) []byte {
	r.Hash, r.Sig = "", ""
	b, _ := json.Marshal(r)
	return b
}

// Append writes one record.
func (a *Writer) Append(actor, action string, detail map[string]string) (Record, error) {
	a.seq++
	r := Record{Seq: a.seq, Time: a.now().UTC(), Actor: actor, Action: action, Detail: detail, Prev: a.prev}
	sum := sha256.Sum256(body(r))
	r.Hash = hex.EncodeToString(sum[:])
	r.Sig = hex.EncodeToString(ed25519.Sign(a.key, sum[:]))
	b, err := json.Marshal(r)
	if err != nil {
		return r, err
	}
	if _, err := a.w.Write(append(b, '\n')); err != nil {
		return r, err
	}
	a.prev = r.Hash
	return r, nil
}

// ErrTampered means the log failed verification.
var ErrTampered = errors.New("audit log failed verification")

// Verify checks every record. It returns the number of valid records and the last hash.
func Verify(r io.Reader, pub ed25519.PublicKey) (int, string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return 0, "", fmt.Errorf("public key must be %d bytes, got %d", ed25519.PublicKeySize, len(pub))
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	prev, n := "genesis", 0
	for sc.Scan() {
		var rec Record
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			return n, prev, fmt.Errorf("%w: record %d unreadable", ErrTampered, n+1)
		}
		if rec.Seq != int64(n+1) || rec.Prev != prev {
			return n, prev, fmt.Errorf("%w: chain broken at record %d", ErrTampered, n+1)
		}
		sum := sha256.Sum256(body(rec))
		sig, err := hex.DecodeString(rec.Sig)
		if hex.EncodeToString(sum[:]) != rec.Hash || err != nil || !ed25519.Verify(pub, sum[:], sig) {
			return n, prev, fmt.Errorf("%w: record %d hash or signature wrong", ErrTampered, n+1)
		}
		prev, n = rec.Hash, n+1
	}
	return n, prev, sc.Err()
}
