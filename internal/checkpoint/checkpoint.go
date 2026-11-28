// Package checkpoint stores run progress so a stopped run can resume.
// Saves are atomic: write a temp file, sync it, then rename over the old file.
package checkpoint

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// State is the saved progress of one run.
type State struct {
	RunID string `json:"runId"`
	// Done maps a source file to the highest line number L such that every line
	// up to and including L is finished.
	Done map[string]int64 `json:"done"`
	// Ahead lists finished lines above Done, which happens with parallel workers.
	Ahead map[string][]int64 `json:"ahead,omitempty"`
	// Rejected lists lines the server refused. They count as finished, so a
	// normal re-run skips them; an import with RetryRejected sends them again.
	Rejected map[string][]int64 `json:"rejected,omitempty"`
}

// Load reads a checkpoint. A missing file returns an empty state.
func Load(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &State{Done: map[string]int64{}, Ahead: map[string][]int64{}, Rejected: map[string][]int64{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	if s.Done == nil {
		s.Done = map[string]int64{}
	}
	if s.Ahead == nil {
		s.Ahead = map[string][]int64{}
	}
	if s.Rejected == nil {
		s.Rejected = map[string][]int64{}
	}
	return &s, nil
}

// Save writes the state atomically.
func Save(path string, s *State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ckpt-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
