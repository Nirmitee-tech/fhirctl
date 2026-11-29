package gwlog

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
)

// ErrWriterDown means the writer cannot write the log or the second store.
// The gateway serves nothing while this is so (R-C5).
var ErrWriterDown = errors.New("the gateway log could not be written, so nothing was returned")

// ErrWriterClosed means the writer has stopped.
var ErrWriterClosed = errors.New("the gateway log writer has stopped")

// Config sets up the one log writer.
type Config struct {
	LogPath      string
	Store        SecondStore
	AuditKey     ed25519.PrivateKey
	LogID        string
	DeploymentID string
	AdminKeyIDs  []string
	Now          func() time.Time
	// Copy, when set, gets every signed log line after it is in the log and
	// the second store. It must not block (Syslog.Send).
	Copy func(line []byte)
}

type request struct {
	agent  string
	rec    *gwcore.LogRecord
	commit []byte
	done   chan reply
}

type reply struct {
	hash    string
	removed Range
	err     error
}

// Writer is the one log writer. One goroutine owns the chain: it takes
// records one at a time, round-robin across agents, so one agent's queue
// cannot hold back another agent's record by more than one record per other
// agent. It holds nothing any revoke loop needs.
type Writer struct {
	cfg     Config
	seq     int64
	prev    string
	pending *StoreRecord // second-store record not yet written
	broken  error        // the log file itself failed; nothing more is served
	reqs    chan request
	stop    chan struct{}
	stopped chan struct{}
}

// Open reads and checks the existing log (chain and signatures; the second
// store is checked by verify), then starts the writer goroutine.
func Open(cfg Config) (*Writer, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if len(cfg.AuditKey) != ed25519.PrivateKeySize || cfg.Store == nil || cfg.LogID == "" {
		return nil, errors.New("log writer needs an audit key, a second store and a log ID")
	}
	w := &Writer{cfg: cfg, prev: genesis, reqs: make(chan request), stop: make(chan struct{}), stopped: make(chan struct{})}
	f, err := os.Open(cfg.LogPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		entries, err := ReadEntries(f)
		f.Close()
		if err != nil {
			return nil, err
		}
		pub := cfg.AuditKey.Public().(ed25519.PublicKey)
		for i, e := range entries {
			if !check(e, pub) || (i > 0 && (e.Seq != w.seq+1 || e.Prev != w.prev)) {
				return nil, fmt.Errorf("%w: the existing log fails its check at record %d; run `fhirctl gateway verify-log`", ErrTampered, e.Seq)
			}
			w.seq, w.prev = e.Seq, e.Hash
		}
	}
	go w.loop()
	return w, nil
}

// Close stops the writer goroutine.
func (w *Writer) Close() {
	select {
	case <-w.stop:
	default:
		close(w.stop)
	}
	<-w.stopped
}

func (w *Writer) send(ctx context.Context, r request) reply {
	r.done = make(chan reply, 1)
	select {
	case w.reqs <- r:
	case <-w.stop:
		return reply{err: ErrWriterClosed}
	case <-ctx.Done():
		return reply{err: ctx.Err()}
	}
	select {
	case rep := <-r.done:
		return rep
	case <-ctx.Done():
		return reply{err: ctx.Err()}
	}
}

// Append writes one record through the writer. It implements
// gwcore.LogWriter for the --dev gateway, which hosts the writer itself.
func (w *Writer) Append(ctx context.Context, r gwcore.LogRecord) error {
	_, err := w.Write(ctx, r)
	return err
}

// Write writes one record and returns its hash.
func (w *Writer) Write(ctx context.Context, r gwcore.LogRecord) (string, error) {
	if err := CheckRecord(r); err != nil {
		return "", err
	}
	rep := w.send(ctx, request{agent: r.Agent, rec: &r})
	return rep.hash, rep.err
}

// PruneCommit checks a signed checkpoint and, in the writer goroutine, checks
// the log has not moved since prepare, appends the checkpoint record and
// removes the range, before it takes the next record.
func (w *Writer) PruneCommit(ctx context.Context, signedCP []byte) (Range, error) {
	rep := w.send(ctx, request{agent: "\x00prune", commit: signedCP})
	return rep.removed, rep.err
}

func (w *Writer) loop() {
	defer close(w.stopped)
	queues := map[string][]request{}
	var order []string // agents with queued records, in turn order
	enqueue := func(r request) {
		if len(queues[r.agent]) == 0 {
			order = append(order, r.agent)
		}
		queues[r.agent] = append(queues[r.agent], r)
	}
	for {
		if len(order) == 0 {
			select {
			case r := <-w.reqs:
				enqueue(r)
			case <-w.stop:
				return
			}
		}
		// Take whatever else has arrived, without waiting.
	drain:
		for {
			select {
			case r := <-w.reqs:
				enqueue(r)
			default:
				break drain
			}
		}
		agent := order[0]
		order = order[1:]
		r := queues[agent][0]
		queues[agent] = queues[agent][1:]
		if len(queues[agent]) > 0 {
			order = append(order, agent)
		} else {
			delete(queues, agent)
		}
		r.done <- w.handle(r)
	}
}

func (w *Writer) handle(r request) reply {
	if r.commit != nil {
		return w.commit(r.commit)
	}
	e := Entry{Kind: KindCall, Agent: r.rec.Agent, Person: r.rec.Person, BindingID: r.rec.BindingID,
		Tool: r.rec.Tool, Decision: r.rec.Decision, Reason: r.rec.Reason, Fields: r.rec.Fields}
	if !r.rec.Time.IsZero() {
		e.Time = r.rec.Time.UTC()
	}
	h, err := w.appendEntry(e)
	return reply{hash: h, err: err}
}

// appendEntry adds the chain fields, signs, appends and fsyncs the log, then
// writes the second-store record. A failed second-store write is retried
// before the next record; until it succeeds every record is refused.
func (w *Writer) appendEntry(e Entry) (string, error) {
	if w.broken != nil {
		return "", fmt.Errorf("%w: %v", ErrWriterDown, w.broken)
	}
	if w.pending != nil {
		if err := w.cfg.Store.Append(*w.pending); err != nil {
			return "", fmt.Errorf("%w: second store: %v", ErrWriterDown, err)
		}
		w.pending = nil
	}
	if e.Time.IsZero() {
		e.Time = w.cfg.Now().UTC()
	}
	e.Seq, e.Prev = w.seq+1, w.prev
	seal(&e, w.cfg.AuditKey)
	line, _ := json.Marshal(e)
	if err := appendLine(w.cfg.LogPath, line); err != nil {
		// The file may now hold part of a line. Serve nothing until a
		// restart re-reads and checks the log.
		w.broken = err
		return "", fmt.Errorf("%w: %v", ErrWriterDown, err)
	}
	w.seq, w.prev = e.Seq, e.Hash
	sr := StoreRecord{LogID: w.cfg.LogID, Seq: e.Seq, Hash: e.Hash, Time: e.Time}
	signStore(&sr, w.cfg.AuditKey)
	if err := w.cfg.Store.Append(sr); err != nil {
		w.pending = &sr
		return "", fmt.Errorf("%w: second store: %v", ErrWriterDown, err)
	}
	if w.cfg.Copy != nil {
		w.cfg.Copy(line)
	}
	return e.Hash, nil
}

func appendLine(path string, line []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (w *Writer) commit(data []byte) reply {
	pub := w.cfg.AuditKey.Public().(ed25519.PublicKey)
	cp, err := OpenCheckpoint(data, w.cfg.DeploymentID, w.cfg.AdminKeyIDs, pub)
	if err != nil {
		return reply{err: err}
	}
	if cp.LogID != w.cfg.LogID {
		return reply{err: fmt.Errorf("the checkpoint is for log %s, this log is %s", cp.LogID, w.cfg.LogID)}
	}
	if cp.LastLogSeq != w.seq || cp.LastLogHash != w.prev {
		return reply{err: ErrLogMoved}
	}
	if _, err := w.appendEntry(Entry{Kind: KindCheckpoint, Tool: "prune", Decision: "allowed",
		Reason: "admin-signed checkpoint", Fields: map[string]string{
			"checkpoint":   base64.StdEncoding.EncodeToString(data),
			"removed_from": fmt.Sprint(cp.FirstRemoved), "removed_to": fmt.Sprint(cp.LastRemovedSeq),
			"removed_before": cp.Before.Format(time.RFC3339Nano)}}); err != nil {
		return reply{err: err}
	}
	if err := w.removeThrough(cp.LastRemovedSeq); err != nil {
		// The checkpoint is in the log and the range is still there:
		// verify passes, and prune can run again.
		return reply{err: fmt.Errorf("the checkpoint was logged but removing the range failed: %v", err)}
	}
	return reply{removed: Range{From: cp.FirstRemoved, To: cp.LastRemovedSeq, Count: cp.Count}}
}

// removeThrough rewrites the log without records up to seq: a new file in
// the same folder, fsynced, then renamed over the old one.
func (w *Writer) removeThrough(seq int64) error {
	f, err := os.Open(w.cfg.LogPath)
	if err != nil {
		return err
	}
	entries, err := ReadEntries(f)
	f.Close()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(w.cfg.LogPath), ".prune-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	for _, e := range entries {
		if e.Seq > seq {
			b, _ := json.Marshal(e)
			if _, err := tmp.Write(append(b, '\n')); err != nil {
				tmp.Close()
				return err
			}
		}
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), w.cfg.LogPath)
}
