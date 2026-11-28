// Package fhirtest is an in-memory FHIR server for fast, parallel tests.
// It supports type search with paging, read, PUT, and injected failures.
// PUT sets meta.lastUpdated to the server clock, and search honors
// _lastUpdated=ge<time> against each stored resource's meta.lastUpdated.
package fhirtest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Server is a fake FHIR server. Create it with New and close it with Close.
type Server struct {
	*httptest.Server
	mu     sync.Mutex
	store  map[string]map[string]json.RawMessage // type -> id -> resource
	failMu sync.RWMutex
	fail   func(r *http.Request) (status int, retryAfter string)
	// Token, when set, is the only bearer token accepted.
	Token    atomic.Value
	Puts     atomic.Int64
	Requests atomic.Int64
	PageSize int
}

// New starts a server.
func New() *Server {
	s := &Server{store: map[string]map[string]json.RawMessage{}, PageSize: 2}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// SetFail sets a function that returns a status to send instead of handling
// the request, or 0. It runs for each request and may keep its own counters.
// It is safe to call while requests are in flight.
func (s *Server) SetFail(f func(r *http.Request) (status int, retryAfter string)) {
	s.failMu.Lock()
	s.fail = f
	s.failMu.Unlock()
}

// Seed stores resources directly.
func (s *Server) Seed(resources ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range resources {
		var h struct{ ResourceType, ID string }
		_ = json.Unmarshal([]byte(r), &h)
		if s.store[h.ResourceType] == nil {
			s.store[h.ResourceType] = map[string]json.RawMessage{}
		}
		s.store[h.ResourceType][h.ID] = json.RawMessage(r)
	}
}

// Count returns how many resources of a type are stored.
func (s *Server) Count(t string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.store[t])
}

func outcome(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/fhir+json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"resourceType":"OperationOutcome","issue":[{"severity":"error","code":"processing","diagnostics":%q}]}`, msg)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.Requests.Add(1)
	if tok, _ := s.Token.Load().(string); tok != "" && r.Header.Get("Authorization") != "Bearer "+tok {
		outcome(w, 401, "token invalid")
		return
	}
	s.failMu.RLock()
	fail := s.fail
	s.failMu.RUnlock()
	if fail != nil {
		if code, ra := fail(r); code != 0 {
			if ra != "" {
				w.Header().Set("Retry-After", ra)
			}
			outcome(w, code, "injected failure")
			return
		}
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case r.Method == http.MethodGet && len(parts) == 1:
		s.search(w, r, parts[0])
	case r.Method == http.MethodGet && len(parts) == 2:
		s.mu.Lock()
		res, ok := s.store[parts[0]][parts[1]]
		s.mu.Unlock()
		if !ok {
			outcome(w, 404, "not found")
			return
		}
		w.Write(res)
	case r.Method == http.MethodPut && len(parts) == 2:
		var body json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			outcome(w, 400, "body is not JSON")
			return
		}
		var h struct{ ResourceType, ID string }
		_ = json.Unmarshal(body, &h)
		if h.ResourceType != parts[0] || h.ID != parts[1] {
			outcome(w, 400, "resourceType or id does not match the URL")
			return
		}
		var m map[string]any
		if json.Unmarshal(body, &m) != nil {
			outcome(w, 400, "body is not a JSON object")
			return
		}
		meta, _ := m["meta"].(map[string]any)
		if meta == nil {
			meta = map[string]any{}
		}
		meta["lastUpdated"] = time.Now().UTC().Format(time.RFC3339Nano)
		m["meta"] = meta
		body, _ = json.Marshal(m)
		s.Puts.Add(1)
		s.Seed(string(body))
		w.WriteHeader(200)
		w.Write(body)
	default:
		outcome(w, 405, "not supported by fhirtest")
	}
}

func (s *Server) search(w http.ResponseWriter, r *http.Request, t string) {
	var since time.Time
	if v := r.URL.Query().Get("_lastUpdated"); v != "" {
		var err error
		if since, err = parseGE(v); err != nil {
			outcome(w, 400, err.Error())
			return
		}
	}
	s.mu.Lock()
	ids := make([]string, 0, len(s.store[t]))
	for id, res := range s.store[t] {
		if !since.IsZero() && !updatedSince(res, since) {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	all := s.store[t]
	s.mu.Unlock()
	off, _ := strconv.Atoi(r.URL.Query().Get("_offset"))
	size := s.PageSize
	end := min(off+size, len(ids))
	type entry struct {
		Resource json.RawMessage `json:"resource"`
	}
	type link struct {
		Relation string `json:"relation"`
		URL      string `json:"url"`
	}
	b := struct {
		ResourceType string  `json:"resourceType"`
		Type         string  `json:"type"`
		Link         []link  `json:"link"`
		Entry        []entry `json:"entry"`
	}{ResourceType: "Bundle", Type: "searchset"}
	s.mu.Lock()
	for _, id := range ids[min(off, len(ids)):end] {
		b.Entry = append(b.Entry, entry{all[id]})
	}
	s.mu.Unlock()
	if end < len(ids) {
		q := r.URL.Query()
		q.Set("_offset", strconv.Itoa(end))
		// Build the link from the request, not s.URL: s.Server is assigned after the
		// listener starts, so reading it here would race with New.
		b.Link = append(b.Link, link{"next", fmt.Sprintf("http://%s/%s?%s", r.Host, t, q.Encode())})
	}
	w.Header().Set("Content-Type", "application/fhir+json")
	json.NewEncoder(w).Encode(b)
}

// parseGE reads "ge<time>". Only the ge prefix is supported.
func parseGE(v string) (time.Time, error) {
	rest, ok := strings.CutPrefix(v, "ge")
	if !ok {
		return time.Time{}, fmt.Errorf("fhirtest supports only _lastUpdated=ge<time>, got %q", v)
	}
	if t, err := time.Parse(time.RFC3339Nano, rest); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.DateOnly, rest); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("fhirtest cannot read the time in _lastUpdated=%q", v)
}

// updatedSince reports whether a resource's meta.lastUpdated is at or after t.
// A resource without meta.lastUpdated never matches.
func updatedSince(raw json.RawMessage, t time.Time) bool {
	var h struct {
		Meta struct {
			LastUpdated string `json:"lastUpdated"`
		} `json:"meta"`
	}
	if json.Unmarshal(raw, &h) != nil {
		return false
	}
	lu, err := time.Parse(time.RFC3339Nano, h.Meta.LastUpdated)
	return err == nil && !lu.Before(t)
}
