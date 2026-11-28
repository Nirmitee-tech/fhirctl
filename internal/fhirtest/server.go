// Package fhirtest is an in-memory FHIR server for fast, parallel tests.
//
// It supports type search with paging, read, version read, instance
// _history, PUT, POST create, FHIRPath Patch, If-Match with 412, a per-agent
// login, injected failures and injected OperationOutcome bodies. It records
// every request with its headers. Each write gives the resource a new
// versionId, sets meta.lastUpdated to the server clock, and returns the
// version in meta and in a weak ETag. Search honors _lastUpdated=ge<time>.
//
// New serves plain http with no token, which is what the existing command
// tests use. NewClosed serves TLS with a CA made for this one server and a
// required token, which is how gateway tests start it (see NewWith).
package fhirtest

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Request is one recorded request, captured before any check runs.
type Request struct {
	Method   string
	Path     string
	RawQuery string
	Header   http.Header
	Body     []byte
	// Agent is the agent whose login token the request carried, or "".
	Agent string
}

// SearchExtras changes the first page of a search result for one type.
type SearchExtras struct {
	// Extra resources are added to the first page as they are, for example
	// an Observation about another patient.
	Extra []string
	// Total, when not nil, is returned as Bundle.total.
	Total *int
	// Next, when set, is returned as the next link in place of the real one.
	Next string
}

// Options choose how a server is served. The zero value is open plain http.
type Options struct {
	// TLS serves https with a certificate signed by a CA made for this server.
	TLS bool
	// Token, when set, is the only shared bearer token accepted.
	Token string
	// ClientCert refuses a TLS handshake that has no client certificate
	// signed by this server's client CA. It needs TLS.
	ClientCert bool
}

type resource struct {
	versions []json.RawMessage // oldest first
}

// Server is a fake FHIR server. Create it with New, NewClosed or NewWith and
// close it with Close.
type Server struct {
	*httptest.Server
	mu     sync.Mutex
	store  map[string]map[string]*resource // type -> id -> versions
	nextID int
	failMu sync.RWMutex
	fail   func(r *http.Request) (status int, retryAfter string)
	outc   func(r *http.Request) (status int, body string)
	extras map[string]SearchExtras
	log    []Request
	agents map[string]agent  // client id -> agent
	tokens map[string]string // issued token -> agent name
	ca     *testCA
	// Token, when set, is the only shared bearer token accepted.
	Token    atomic.Value
	Puts     atomic.Int64
	Requests atomic.Int64
	PageSize int
}

type agent struct{ name, secret string }

// New starts an open server over plain http.
func New() *Server { return NewWith(Options{}) }

// NewClosed starts a server over TLS that answers 401 to any request without
// the token. This is the default for gateway tests.
func NewClosed(token string) *Server { return NewWith(Options{TLS: true, Token: token}) }

// NewWith starts a server with the given options. It panics if a certificate
// cannot be made, which only happens when the system random source fails.
func NewWith(o Options) *Server {
	s := &Server{
		store:    map[string]map[string]*resource{},
		extras:   map[string]SearchExtras{},
		agents:   map[string]agent{},
		tokens:   map[string]string{},
		PageSize: 2,
	}
	if o.Token != "" {
		s.Token.Store(o.Token)
	}
	// Assign s.Server before the listener starts so handlers never race with it.
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(s.handle))
	// Refused handshakes are expected in tests; keep them out of the output.
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	if !o.TLS {
		s.Start()
		return s
	}
	ca, err := newTestCA()
	if err != nil {
		panic("fhirtest: " + err.Error())
	}
	s.ca = ca
	s.TLS = &tls.Config{Certificates: []tls.Certificate{ca.server}, MinVersion: tls.VersionTLS12}
	if o.ClientCert {
		s.TLS.ClientAuth = tls.RequireAndVerifyClientCert
		s.TLS.ClientCAs = ca.clientPool
	}
	s.StartTLS()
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

// SetOutcome sets a function that picks requests to answer with a chosen
// status and OperationOutcome body. A status of 0 handles the request
// normally. An empty body sends a default OperationOutcome.
func (s *Server) SetOutcome(f func(r *http.Request) (status int, body string)) {
	s.failMu.Lock()
	s.outc = f
	s.failMu.Unlock()
}

// SetSearchExtras changes search results for one resource type. A zero value
// removes the change.
func (s *Server) SetSearchExtras(resourceType string, x SearchExtras) {
	s.mu.Lock()
	s.extras[resourceType] = x
	s.mu.Unlock()
}

// AddAgent registers a login for one agent. The agent gets its own token from
// POST /auth/token with client_id and client_secret, and requests carrying
// that token are recorded with the agent's name. Once any agent exists, a
// request needs the shared token or an agent token.
func (s *Server) AddAgent(name, clientID, secret string) {
	s.mu.Lock()
	s.agents[clientID] = agent{name, secret}
	s.mu.Unlock()
}

// Recorded returns a copy of every request received so far, oldest first.
func (s *Server) Recorded() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Request, len(s.log))
	for i, r := range s.log {
		r.Header = r.Header.Clone()
		r.Body = bytes.Clone(r.Body)
		out[i] = r
	}
	return out
}

// Seed stores resources as given. Seeding an id again adds a version. The
// version is meta.versionId when present, or the version count otherwise.
func (s *Server) Seed(resources ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range resources {
		var h struct{ ResourceType, ID string }
		_ = json.Unmarshal([]byte(r), &h)
		s.putLocked(h.ResourceType, h.ID, json.RawMessage(r))
	}
}

func (s *Server) putLocked(t, id string, body json.RawMessage) {
	if s.store[t] == nil {
		s.store[t] = map[string]*resource{}
	}
	res := s.store[t][id]
	if res == nil {
		res = &resource{}
		s.store[t][id] = res
	}
	res.versions = append(res.versions, body)
}

// Count returns how many resources of a type are stored.
func (s *Server) Count(t string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.store[t])
}

// Version returns the current versionId of a resource, or "" if absent.
func (s *Server) Version(t, id string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	res := s.store[t][id]
	if res == nil {
		return ""
	}
	return versionOf(res.versions[len(res.versions)-1], len(res.versions))
}

// versionOf reads meta.versionId, falling back to the version number n.
func versionOf(raw json.RawMessage, n int) string {
	var h struct {
		Meta struct {
			VersionID string `json:"versionId"`
		} `json:"meta"`
	}
	if json.Unmarshal(raw, &h) == nil && h.Meta.VersionID != "" {
		return h.Meta.VersionID
	}
	return strconv.Itoa(n)
}

func outcome(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/fhir+json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"resourceType":"OperationOutcome","issue":[{"severity":"error","code":"processing","diagnostics":%q}]}`, msg)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.Requests.Add(1)
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	agentName := ""
	authz := r.Header.Get("Authorization")
	s.mu.Lock()
	if tok, ok := strings.CutPrefix(authz, "Bearer "); ok {
		agentName = s.tokens[tok]
	}
	haveAgents := len(s.agents) > 0
	s.log = append(s.log, Request{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), body, agentName})
	s.mu.Unlock()
	if r.Method == http.MethodPost && r.URL.Path == "/auth/token" {
		s.login(w, r)
		return
	}
	tok, _ := s.Token.Load().(string)
	if (tok != "" || haveAgents) && agentName == "" && (tok == "" || authz != "Bearer "+tok) {
		outcome(w, 401, "token invalid")
		return
	}
	s.failMu.RLock()
	fail, outc := s.fail, s.outc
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
	if outc != nil {
		if code, b := outc(r); code != 0 {
			if b == "" {
				outcome(w, code, "injected outcome")
				return
			}
			w.Header().Set("Content-Type", "application/fhir+json")
			w.WriteHeader(code)
			io.WriteString(w, b)
			return
		}
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case r.Method == http.MethodGet && len(parts) == 1:
		s.search(w, r, parts[0])
	case r.Method == http.MethodGet && len(parts) == 2:
		s.read(w, parts[0], parts[1], "")
	case r.Method == http.MethodGet && len(parts) == 3 && parts[2] == "_history":
		s.history(w, parts[0], parts[1])
	case r.Method == http.MethodGet && len(parts) == 4 && parts[2] == "_history":
		s.read(w, parts[0], parts[1], parts[3])
	case r.Method == http.MethodPut && len(parts) == 2:
		s.write(w, r, parts[0], parts[1], body, nil)
	case r.Method == http.MethodPost && len(parts) == 1:
		s.write(w, r, parts[0], "", body, nil)
	case r.Method == http.MethodPatch && len(parts) == 2:
		s.write(w, r, parts[0], parts[1], nil, body)
	default:
		outcome(w, 405, "not supported by fhirtest")
	}
}

// login issues a token for one agent from a client_credentials form.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	s.mu.Lock()
	a, ok := s.agents[id]
	tok := ""
	if ok && secret == a.secret {
		s.nextID++
		tok = fmt.Sprintf("fhirtest-%s-%d", id, s.nextID)
		s.tokens[tok] = a.name
	}
	s.mu.Unlock()
	if tok == "" {
		outcome(w, 401, "client_id or client_secret is wrong")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, tok)
}

func writeResource(w http.ResponseWriter, code int, raw json.RawMessage, vid string) {
	w.Header().Set("Content-Type", "application/fhir+json")
	w.Header().Set("ETag", `W/"`+vid+`"`)
	w.WriteHeader(code)
	w.Write(raw)
}

func (s *Server) read(w http.ResponseWriter, t, id, vid string) {
	s.mu.Lock()
	res := s.store[t][id]
	var raw json.RawMessage
	if res != nil {
		if vid == "" {
			raw = res.versions[len(res.versions)-1]
			vid = versionOf(raw, len(res.versions))
		} else {
			for i, v := range res.versions {
				if versionOf(v, i+1) == vid {
					raw = v
				}
			}
		}
	}
	s.mu.Unlock()
	if raw == nil {
		outcome(w, 404, "not found")
		return
	}
	writeResource(w, 200, raw, vid)
}

func (s *Server) history(w http.ResponseWriter, t, id string) {
	type entry struct {
		FullURL  string          `json:"fullUrl"`
		Resource json.RawMessage `json:"resource"`
	}
	s.mu.Lock()
	res := s.store[t][id]
	var entries []entry
	if res != nil {
		for i := len(res.versions) - 1; i >= 0; i-- {
			entries = append(entries, entry{fmt.Sprintf("%s/%s/_history/%s", t, id, versionOf(res.versions[i], i+1)), res.versions[i]})
		}
	}
	s.mu.Unlock()
	if res == nil {
		outcome(w, 404, "not found")
		return
	}
	w.Header().Set("Content-Type", "application/fhir+json")
	json.NewEncoder(w).Encode(struct {
		ResourceType string  `json:"resourceType"`
		Type         string  `json:"type"`
		Total        int     `json:"total"`
		Entry        []entry `json:"entry"`
	}{"Bundle", "history", len(entries), entries})
}

// ifMatch reads an If-Match value such as W/"3" or "3".
func ifMatch(v string) string {
	return strings.Trim(strings.TrimPrefix(v, "W/"), `"`)
}

// write handles PUT (body, id), POST (body, no id) and PATCH (patch, id).
func (s *Server) write(w http.ResponseWriter, r *http.Request, t, id string, body, patch []byte) {
	var m map[string]any
	if patch == nil {
		if json.Unmarshal(body, &m) != nil || m == nil {
			outcome(w, 400, "body is not a JSON object")
			return
		}
		rt, _ := m["resourceType"].(string)
		bid, _ := m["id"].(string)
		if rt != t || (id != "" && bid != id) {
			outcome(w, 400, "resourceType or id does not match the URL")
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res := s.store[t][id]
	cur := ""
	if res != nil {
		cur = versionOf(res.versions[len(res.versions)-1], len(res.versions))
	}
	if im := r.Header.Get("If-Match"); im != "" && (res == nil || ifMatch(im) != cur) {
		outcome(w, 412, fmt.Sprintf("If-Match %s does not match the current version %q", im, cur))
		return
	}
	code := 200
	switch {
	case patch != nil:
		if res == nil {
			outcome(w, 404, "not found")
			return
		}
		if json.Unmarshal(res.versions[len(res.versions)-1], &m) != nil {
			outcome(w, 422, "stored resource is not a JSON object")
			return
		}
		if err := ApplyPatch(m, patch); err != nil {
			outcome(w, 422, err.Error())
			return
		}
	case id == "":
		code = 201
		for id == "" || s.store[t][id] != nil {
			s.nextID++
			id = strconv.Itoa(s.nextID)
		}
		m["id"] = id
		res = nil
	default:
		if res == nil {
			code = 201
		}
	}
	n := 1
	if res != nil {
		n = len(res.versions) + 1
	}
	vid := strconv.Itoa(n)
	meta, _ := m["meta"].(map[string]any)
	if meta == nil {
		meta = map[string]any{}
	}
	meta["versionId"] = vid
	meta["lastUpdated"] = time.Now().UTC().Format(time.RFC3339Nano)
	m["meta"] = meta
	out, _ := json.Marshal(m)
	s.Puts.Add(1)
	s.putLocked(t, id, out)
	w.Header().Set("Location", fmt.Sprintf("%s/%s/_history/%s", t, id, vid))
	writeResource(w, code, out, vid)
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
	cur := map[string]json.RawMessage{}
	ids := make([]string, 0, len(s.store[t]))
	for id, res := range s.store[t] {
		raw := res.versions[len(res.versions)-1]
		if !since.IsZero() && !updatedSince(raw, since) {
			continue
		}
		cur[id] = raw
		ids = append(ids, id)
	}
	x := s.extras[t]
	s.mu.Unlock()
	sort.Strings(ids)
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
		Total        *int    `json:"total,omitempty"`
		Link         []link  `json:"link"`
		Entry        []entry `json:"entry"`
	}{ResourceType: "Bundle", Type: "searchset", Total: x.Total}
	for _, id := range ids[min(off, len(ids)):end] {
		b.Entry = append(b.Entry, entry{cur[id]})
	}
	if off == 0 {
		for _, e := range x.Extra {
			b.Entry = append(b.Entry, entry{json.RawMessage(e)})
		}
	}
	switch {
	case x.Next != "":
		b.Link = append(b.Link, link{"next", x.Next})
	case end < len(ids):
		q := r.URL.Query()
		q.Set("_offset", strconv.Itoa(end))
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		b.Link = append(b.Link, link{"next", fmt.Sprintf("%s://%s/%s?%s", scheme, r.Host, t, q.Encode())})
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
