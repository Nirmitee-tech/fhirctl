package gwlog

import (
	"errors"
	"fmt"
	"path/filepath"
)

// DevWriter is the --dev log writer: the one gateway process writes the log
// itself while holding an exclusive lock on <log dir>/.writer.lock.
type DevWriter struct {
	*Writer
	unlock func() error
}

// OpenDev takes the writer lock, then opens the writer. A second --dev
// process on the same log gets a plain reason and must exit.
func OpenDev(o OS, cfg Config) (*DevWriter, error) {
	lock := filepath.Join(filepath.Dir(cfg.LogPath), ".writer.lock")
	unlock, err := o.Lock(lock)
	if errors.Is(err, ErrLocked) {
		return nil, fmt.Errorf("another --dev gateway is already writing %s (lock %s). Only one --dev process may use a log; stop the other one first", cfg.LogPath, lock)
	}
	if err != nil {
		return nil, fmt.Errorf("taking the log writer lock %s: %v", lock, err)
	}
	w, err := Open(cfg)
	if err != nil {
		unlock()
		return nil, err
	}
	return &DevWriter{Writer: w, unlock: unlock}, nil
}

// Close stops the writer and releases the lock.
func (d *DevWriter) Close() error {
	d.Writer.Close()
	return d.unlock()
}
