package transfer

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// StateFile is the name of the incremental export state file in the output folder.
const StateFile = ".fhirctl-export-state.json"

// Overlap is subtracted from the server time before it is saved. A record
// written while the export was paging, or a server whose index lags its clock,
// can carry a lastUpdated a little before the time the server reported. Going
// back 5 minutes picks those records up on the next run. The cost is that
// records changed in those 5 minutes are exported twice, which is harmless:
// import writes by id, so the second copy replaces the first.
const Overlap = 5 * time.Minute

// ExportState records, for each server URL and type, the time to ask from next.
// It holds server URLs and times only, never patient data.
type ExportState struct {
	Version int                                     `json:"version"`
	Servers map[string]map[string]ExportStateRecord `json:"servers"`
}

// ExportStateRecord is the saved position for one server and type.
type ExportStateRecord struct {
	// Next is the server time minus Overlap. The next run asks for _lastUpdated=ge<Next>.
	Next time.Time `json:"next"`
	// ServerTime is the time the server reported when the export started.
	ServerTime time.Time `json:"serverTime"`
	Count      int       `json:"count"`
}

// ParseSince reads an RFC 3339 time (2026-11-01T08:00:00Z) or a date
// (2026-11-01) and returns the value to put after "ge" in _lastUpdated.
// A time without a zone is refused, because the server would guess the zone.
func ParseSince(v string) (string, error) {
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t.UTC().Format(time.RFC3339Nano), nil
	}
	if _, err := time.Parse(time.DateOnly, v); err == nil {
		return v, nil
	}
	return "", fmt.Errorf("--since %q is not a time. Use an RFC 3339 time with a zone, such as 2026-11-01T08:00:00Z, a date such as 2026-11-01, or 'last'", v)
}

// LoadExportState reads the state file in dir. A missing file gives an empty state.
func LoadExportState(dir string) (*ExportState, error) {
	st := &ExportState{Version: 1, Servers: map[string]map[string]ExportStateRecord{}}
	b, err := os.ReadFile(filepath.Join(dir, StateFile))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, fmt.Errorf("%s is damaged (%v). Delete it to export everything again", StateFile, err)
	}
	if st.Servers == nil {
		st.Servers = map[string]map[string]ExportStateRecord{}
	}
	return st, nil
}

// Get returns the saved record for a server and type.
func (s *ExportState) Get(server, resourceType string) (ExportStateRecord, bool) {
	r, ok := s.Servers[server][resourceType]
	return r, ok
}

// Set records a finished export of one type. serverTime must come from the server.
func (s *ExportState) Set(server, resourceType string, serverTime time.Time, count int) {
	if s.Servers[server] == nil {
		s.Servers[server] = map[string]ExportStateRecord{}
	}
	s.Servers[server][resourceType] = ExportStateRecord{
		Next: serverTime.Add(-Overlap).UTC(), ServerTime: serverTime.UTC(), Count: count,
	}
}

// Save writes the state to dir, replacing the old file in one step.
func (s *ExportState) Save(dir string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, StateFile+".*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(append(b, '\n'))
	cerr := tmp.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(tmp.Name(), 0o600)
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), filepath.Join(dir, StateFile))
	}
	if werr != nil {
		os.Remove(tmp.Name())
	}
	return werr
}
