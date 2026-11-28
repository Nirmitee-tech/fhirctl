// Package gwlog is the gateway's signed log: the one log writer that inboxd
// hosts, the client every gateway process uses to reach it, the second store,
// verify, the access report, and prune with a signed checkpoint.
//
// The log is JSON lines. Each entry is hash-chained to the one before it and
// signed with the audit key. The hash of every entry also goes to a second
// store, which another OS user owns, before the writer answers.
//
// What verify catches: any edit, insertion, reordering or removal inside the
// log; a cut of the newest entries, when the second store is intact and out
// of the agent user's reach; a removed range with no admin-signed checkpoint.
// What it cannot catch: a rewrite by someone who holds the audit key and can
// also rewrite the second store, such as root.
//
// The gateway is a preview. It must not be used with PHI.
package gwlog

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

// Entry kinds.
const (
	KindCall       = "call"
	KindCheckpoint = "checkpoint"
)

// genesis is the previous hash of the first entry of a log.
const genesis = "genesis"

// entryDomain keeps log hashes apart from any other use of the audit key.
const entryDomain = "fhirctl gateway log entry v1\x00"

// Entry is one line of the gateway log.
type Entry struct {
	Seq       int64             `json:"seq"`
	Time      time.Time         `json:"time"`
	Kind      string            `json:"kind"`
	Agent     string            `json:"agent,omitempty"`
	Person    string            `json:"person,omitempty"`
	BindingID string            `json:"binding_id,omitempty"`
	Tool      string            `json:"tool"`
	Decision  string            `json:"decision"`
	Reason    string            `json:"reason,omitempty"`
	Fields    map[string]string `json:"fields,omitempty"`
	Prev      string            `json:"prev"`
	Hash      string            `json:"hash"`
	Sig       string            `json:"sig"`
}

func entryHash(e Entry) []byte {
	e.Hash, e.Sig = "", ""
	b, _ := json.Marshal(e) // only strings, ints, maps of strings and a time: cannot fail
	sum := sha256.Sum256(append([]byte(entryDomain), b...))
	return sum[:]
}

// seal fills Hash and Sig.
func seal(e *Entry, key ed25519.PrivateKey) {
	h := entryHash(*e)
	e.Hash = hex.EncodeToString(h)
	e.Sig = hex.EncodeToString(ed25519.Sign(key, h))
}

// check reports whether the entry's hash and signature are right.
func check(e Entry, pub ed25519.PublicKey) bool {
	h := entryHash(e)
	sig, err := hex.DecodeString(e.Sig)
	return err == nil && hex.EncodeToString(h) == e.Hash && ed25519.Verify(pub, h, sig)
}

// ErrUnreadable means a log line is not a log entry.
var ErrUnreadable = errors.New("log line could not be read")

// maxLine is the longest log or second-store line read back.
const maxLine = 1 << 20

// ReadEntries reads every entry of a log. It does not check the chain.
func ReadEntries(r io.Reader) ([]Entry, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	var out []Entry
	for line := 1; sc.Scan(); line++ {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return out, fmt.Errorf("%w: line %d", ErrUnreadable, line)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}
