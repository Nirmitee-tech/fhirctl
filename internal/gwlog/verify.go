package gwlog

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

// ErrTampered means the log failed verification.
var ErrTampered = errors.New("gateway log failed verification")

// VerifyInput names what verify reads.
type VerifyInput struct {
	Log          io.Reader
	Store        io.Reader // the second store
	LogID        string
	DeploymentID string
	AuditPub     ed25519.PublicKey
	AdminKeyIDs  []string
}

// Range is a removed range of sequence numbers.
type Range struct {
	From, To int64
	Count    int64
}

// VerifyResult is what a passing verify found.
type VerifyResult struct {
	Records     int
	FirstSeq    int64
	LastSeq     int64
	LastHash    string
	StoreLast   int64
	Checkpoints int
	Removed     *Range // the range the latest checkpoint removed, if any
	InForce     *Checkpoint
}

func fail(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrTampered}, a...)...)
}

// checkpointOf returns the checkpoint a checkpoint entry carries.
func checkpointOf(e Entry, in VerifyInput) (Checkpoint, error) {
	raw, err := base64.StdEncoding.DecodeString(e.Fields["checkpoint"])
	if err != nil {
		return Checkpoint{}, err
	}
	return OpenCheckpoint(raw, in.DeploymentID, in.AdminKeyIDs, in.AuditPub)
}

// Verify checks the chain, every signature, every checkpoint and the second
// store. With no valid second-store record it fails.
func Verify(in VerifyInput) (VerifyResult, error) {
	var res VerifyResult
	if len(in.AuditPub) != ed25519.PublicKeySize {
		return res, fmt.Errorf("audit public key must be %d bytes", ed25519.PublicKeySize)
	}
	entries, err := ReadEntries(in.Log)
	if err != nil {
		return res, fmt.Errorf("%w: %v", ErrTampered, err)
	}
	store, storeLast, err := ReadStore(in.Store, in.LogID, in.AuditPub)
	if err != nil {
		return res, err
	}
	if storeLast == 0 {
		return res, fail("the second store holds no valid record for log %s", in.LogID)
	}
	if len(entries) == 0 {
		return res, fail("the log is empty but the second store has %d records", storeLast)
	}
	// Every checkpoint must carry both signatures; the latest one says where
	// the remaining log starts.
	var latest *Checkpoint
	for _, e := range entries {
		if e.Kind != KindCheckpoint {
			continue
		}
		cp, err := checkpointOf(e, in)
		if err != nil {
			return res, fail("checkpoint at record %d: %v", e.Seq, err)
		}
		if cp.LogID != in.LogID {
			return res, fail("checkpoint at record %d is for log %s", e.Seq, cp.LogID)
		}
		res.Checkpoints++
		c := cp
		latest = &c
	}
	prev, next := genesis, int64(1)
	if first := entries[0]; first.Seq != 1 {
		if latest == nil || latest.LastRemovedSeq+1 != first.Seq {
			return res, fail("the log starts at record %d and no admin-signed checkpoint covers records before it", first.Seq)
		}
		prev, next = latest.LastRemovedHash, first.Seq
		res.Removed = &Range{From: 1, To: latest.LastRemovedSeq, Count: latest.LastRemovedSeq}
		res.InForce = latest
	}
	res.FirstSeq = next
	for _, e := range entries {
		if e.Seq != next || e.Prev != prev {
			return res, fail("chain broken at record %d", e.Seq)
		}
		if !check(e, in.AuditPub) {
			return res, fail("record %d hash or signature is wrong", e.Seq)
		}
		h, ok := store[e.Seq]
		if !ok {
			return res, fail("record %d is not in the second store", e.Seq)
		}
		if h != e.Hash {
			return res, fail("record %d differs from the second store", e.Seq)
		}
		prev, next = e.Hash, next+1
		res.Records++
	}
	res.LastSeq, res.LastHash, res.StoreLast = next-1, prev, storeLast
	if storeLast > res.LastSeq {
		return res, fail("the log was cut: it ends at record %d but the second store has records up to %d", res.LastSeq, storeLast)
	}
	return res, nil
}
