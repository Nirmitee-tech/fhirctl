package fhirtest

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type resp struct {
	code int
	hdr  http.Header
	body string
}

func do(t *testing.T, c *http.Client, method, u, body string, hdr ...string) resp {
	t.Helper()
	req, _ := http.NewRequest(method, u, strings.NewReader(body))
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	if c == nil {
		c = http.DefaultClient
	}
	r, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return resp{r.StatusCode, r.Header, string(b)}
}

func TestRecordsMethodPathQueryHeadersAndBody(t *testing.T) {
	t.Parallel()
	s := New()
	defer s.Close()
	do(t, nil, "GET", s.URL+"/Patient?name=a&_count=5", "", "X-Trace", "abc", "Authorization", "Bearer t")
	do(t, nil, "PUT", s.URL+"/Patient/p", `{"resourceType":"Patient","id":"p"}`)
	got := s.Recorded()
	if len(got) != 2 {
		t.Fatal(len(got))
	}
	g := got[0]
	if g.Method != "GET" || g.Path != "/Patient" || g.RawQuery != "name=a&_count=5" || g.Header.Get("X-Trace") != "abc" || g.Header.Get("Authorization") != "Bearer t" || g.Agent != "" {
		t.Fatalf("%+v", g)
	}
	if got[1].Method != "PUT" || !strings.Contains(string(got[1].Body), `"id":"p"`) {
		t.Fatalf("%+v", got[1])
	}
	// The copy is independent of the server's log.
	got[0].Header.Set("X-Trace", "changed")
	if s.Recorded()[0].Header.Get("X-Trace") != "abc" {
		t.Fatal("Recorded shares headers with the log")
	}
}

func TestVersionIDInMetaAndETag(t *testing.T) {
	t.Parallel()
	s := New()
	defer s.Close()
	r := do(t, nil, "PUT", s.URL+"/Patient/p", `{"resourceType":"Patient","id":"p","meta":{"versionId":"77"}}`)
	if r.code != 201 || r.hdr.Get("ETag") != `W/"1"` || !strings.Contains(r.body, `"versionId":"1"`) || r.hdr.Get("Location") != "Patient/p/_history/1" {
		t.Fatalf("%+v", r)
	}
	r = do(t, nil, "PUT", s.URL+"/Patient/p", `{"resourceType":"Patient","id":"p","gender":"male"}`)
	if r.code != 200 || r.hdr.Get("ETag") != `W/"2"` || s.Version("Patient", "p") != "2" {
		t.Fatalf("%+v", r)
	}
	r = do(t, nil, "GET", s.URL+"/Patient/p", "")
	if r.hdr.Get("ETag") != `W/"2"` || !strings.Contains(r.body, `"versionId":"2"`) {
		t.Fatalf("%+v", r)
	}
	// Seeded resources keep their own versionId, or get their version number.
	s.Seed(`{"resourceType":"Patient","id":"s","meta":{"versionId":"9"}}`, `{"resourceType":"Patient","id":"n"}`)
	if s.Version("Patient", "s") != "9" || s.Version("Patient", "n") != "1" || s.Version("Patient", "missing") != "" {
		t.Fatal("seed versions")
	}
}

func TestPostCreate(t *testing.T) {
	t.Parallel()
	s := New()
	defer s.Close()
	s.Seed(`{"resourceType":"Observation","id":"1"}`)
	r := do(t, nil, "POST", s.URL+"/Observation", `{"resourceType":"Observation","status":"final"}`, "Content-Type", "application/fhir+json")
	if r.code != 201 || r.hdr.Get("Location") != "Observation/2/_history/1" || !strings.Contains(r.body, `"id":"2"`) || s.Count("Observation") != 2 || s.Puts.Load() != 1 {
		t.Fatalf("%+v", r)
	}
	if r := do(t, nil, "POST", s.URL+"/Observation", `{"resourceType":"Patient"}`); r.code != 400 {
		t.Fatalf("type mismatch: %+v", r)
	}
	if r := do(t, nil, "POST", s.URL+"/Observation", `not json`); r.code != 400 {
		t.Fatalf("bad body: %+v", r)
	}
}

func TestPatchFHIRPath(t *testing.T) {
	t.Parallel()
	s := New()
	defer s.Close()
	s.Seed(`{"resourceType":"Patient","id":"p","gender":"male","name":[{"family":"A"}]}`)
	patch := `{"resourceType":"Parameters","parameter":[
	 {"name":"operation","part":[{"name":"type","valueCode":"replace"},{"name":"path","valueString":"Patient.gender"},{"name":"value","valueCode":"female"}]},
	 {"name":"operation","part":[{"name":"type","valueCode":"add"},{"name":"path","valueString":"Patient"},{"name":"name","valueString":"birthDate"},{"name":"value","valueDate":"2000-01-01"}]}]}`
	r := do(t, nil, "PATCH", s.URL+"/Patient/p", patch, "Content-Type", "application/fhir+json")
	if r.code != 200 || !strings.Contains(r.body, `"gender":"female"`) || !strings.Contains(r.body, `"birthDate":"2000-01-01"`) || r.hdr.Get("ETag") != `W/"2"` {
		t.Fatalf("%+v", r)
	}
	if r := do(t, nil, "PATCH", s.URL+"/Patient/none", patch); r.code != 404 {
		t.Fatalf("missing: %+v", r)
	}
	if r := do(t, nil, "PATCH", s.URL+"/Patient/p", `{"resourceType":"Bundle"}`); r.code != 422 {
		t.Fatalf("not Parameters: %+v", r)
	}
}

func TestPatchStoredNonObject(t *testing.T) {
	t.Parallel()
	s := New()
	defer s.Close()
	s.mu.Lock()
	s.putLocked("Basic", "b", []byte(`[1]`))
	s.mu.Unlock()
	if r := do(t, nil, "PATCH", s.URL+"/Basic/b", `{}`); r.code != 422 {
		t.Fatalf("%+v", r)
	}
}

func TestIfMatchAnd412(t *testing.T) {
	t.Parallel()
	s := New()
	defer s.Close()
	s.Seed(`{"resourceType":"Patient","id":"p"}`)
	body := `{"resourceType":"Patient","id":"p","active":true}`
	if r := do(t, nil, "PUT", s.URL+"/Patient/p", body, "If-Match", `W/"5"`); r.code != 412 || !strings.Contains(r.body, "OperationOutcome") {
		t.Fatalf("stale: %+v", r)
	}
	if s.Version("Patient", "p") != "1" {
		t.Fatal("a refused write changed the resource")
	}
	if r := do(t, nil, "PUT", s.URL+"/Patient/p", body, "If-Match", `W/"1"`); r.code != 200 {
		t.Fatalf("weak match: %+v", r)
	}
	if r := do(t, nil, "PUT", s.URL+"/Patient/p", body, "If-Match", `"2"`); r.code != 200 {
		t.Fatalf("strong form: %+v", r)
	}
	patch := `{"resourceType":"Parameters","parameter":[{"name":"operation","part":[{"name":"type","valueCode":"delete"},{"name":"path","valueString":"Patient.active"}]}]}`
	if r := do(t, nil, "PATCH", s.URL+"/Patient/p", patch, "If-Match", `W/"1"`); r.code != 412 {
		t.Fatalf("patch stale: %+v", r)
	}
	if r := do(t, nil, "PUT", s.URL+"/Patient/new", `{"resourceType":"Patient","id":"new"}`, "If-Match", `W/"1"`); r.code != 412 {
		t.Fatalf("If-Match on a missing resource: %+v", r)
	}
}

func TestHistory(t *testing.T) {
	t.Parallel()
	s := New()
	defer s.Close()
	for _, g := range []string{"male", "female", "other"} {
		do(t, nil, "PUT", s.URL+"/Patient/p", `{"resourceType":"Patient","id":"p","gender":"`+g+`"}`)
	}
	r := do(t, nil, "GET", s.URL+"/Patient/p/_history", "")
	var b struct {
		Type  string
		Total int
		Entry []struct {
			FullURL  string
			Resource struct{ Gender string }
		}
	}
	if err := json.Unmarshal([]byte(r.body), &b); err != nil || b.Type != "history" || b.Total != 3 || b.Entry[0].Resource.Gender != "other" || b.Entry[2].FullURL != "Patient/p/_history/1" {
		t.Fatalf("%v %s", err, r.body)
	}
	r = do(t, nil, "GET", s.URL+"/Patient/p/_history/1", "")
	if r.code != 200 || !strings.Contains(r.body, `"male"`) || r.hdr.Get("ETag") != `W/"1"` {
		t.Fatalf("%+v", r)
	}
	for _, u := range []string{"/Patient/p/_history/9", "/Patient/x/_history", "/Patient/x"} {
		if r := do(t, nil, "GET", s.URL+u, ""); r.code != 404 {
			t.Fatalf("%s: %+v", u, r)
		}
	}
	if r := do(t, nil, "DELETE", s.URL+"/Patient/p", ""); r.code != 405 {
		t.Fatalf("delete: %+v", r)
	}
}

func TestChosenOperationOutcome(t *testing.T) {
	t.Parallel()
	s := New()
	defer s.Close()
	custom := `{"resourceType":"OperationOutcome","issue":[{"severity":"error","code":"business-rule","diagnostics":"chosen"}]}`
	s.SetOutcome(func(r *http.Request) (int, string) {
		switch r.URL.Path {
		case "/Patient/a":
			return 422, custom
		case "/Patient/b":
			return 409, ""
		}
		return 0, ""
	})
	if r := do(t, nil, "GET", s.URL+"/Patient/a", ""); r.code != 422 || r.body != custom || r.hdr.Get("Content-Type") != "application/fhir+json" {
		t.Fatalf("%+v", r)
	}
	if r := do(t, nil, "GET", s.URL+"/Patient/b", ""); r.code != 409 || !strings.Contains(r.body, "injected outcome") {
		t.Fatalf("%+v", r)
	}
	if r := do(t, nil, "GET", s.URL+"/Patient/c", ""); r.code != 404 {
		t.Fatalf("other requests are handled normally: %+v", r)
	}
	// SetFail still works and runs first.
	s.SetFail(func(*http.Request) (int, string) { return 429, "3" })
	if r := do(t, nil, "GET", s.URL+"/Patient/a", ""); r.code != 429 || r.hdr.Get("Retry-After") != "3" {
		t.Fatalf("%+v", r)
	}
}

func TestSearchExtras(t *testing.T) {
	t.Parallel()
	s := New()
	defer s.Close()
	s.Seed(`{"resourceType":"Observation","id":"1","subject":{"reference":"Patient/a"}}`,
		`{"resourceType":"Observation","id":"2","subject":{"reference":"Patient/a"}}`,
		`{"resourceType":"Observation","id":"3","subject":{"reference":"Patient/a"}}`)
	total := 42
	s.SetSearchExtras("Observation", SearchExtras{
		Extra: []string{`{"resourceType":"Observation","id":"x","subject":{"reference":"Patient/other"}}`},
		Total: &total,
		Next:  "https://elsewhere.example/Observation?page=2",
	})
	r := do(t, nil, "GET", s.URL+"/Observation?patient=a", "")
	var b struct {
		Total int
		Link  []struct{ Relation, URL string }
		Entry []json.RawMessage
	}
	json.Unmarshal([]byte(r.body), &b)
	if b.Total != 42 || len(b.Entry) != 3 || !strings.Contains(string(b.Entry[2]), "Patient/other") || len(b.Link) != 1 || b.Link[0].URL != "https://elsewhere.example/Observation?page=2" {
		t.Fatalf("%s", r.body)
	}
	// Later pages get no extra resources.
	r = do(t, nil, "GET", s.URL+"/Observation?_offset=2", "")
	if strings.Contains(r.body, "Patient/other") {
		t.Fatal(r.body)
	}
	s.SetSearchExtras("Observation", SearchExtras{})
	if r := do(t, nil, "GET", s.URL+"/Observation", ""); strings.Contains(r.body, `"total"`) || !strings.Contains(r.body, "_offset=2") {
		t.Fatal(r.body)
	}
}

func TestReferenceForms(t *testing.T) {
	t.Parallel()
	s := New()
	defer s.Close()
	s.PageSize = 100
	forms := s.SeedReferenceForms("p1")
	want := map[string]string{
		"relative":         `"Patient/p1"`,
		"absolute-on-base": `"` + s.URL + `/Patient/p1"`,
		"relative-history": `"Patient/p1/_history/2"`,
		"absolute-history": `"` + s.URL + `/Patient/p1/_history/2"`,
		"other-base":       `"https://other.example/fhir/Patient/p1"`,
		"urn-uuid":         `"urn:uuid:`,
		"identifier-only":  `"type":"Patient","identifier"`,
		"contained":        `"contained":[{"resourceType":"Patient"`,
		"related-person":   `"RelatedPerson/rp1"`,
		"person":           `"Person/pe1"`,
	}
	if len(forms) != len(want) {
		t.Fatal(len(forms))
	}
	for _, f := range forms {
		if !json.Valid([]byte(f.Resource)) || !strings.Contains(f.Resource, want[f.Name]) {
			t.Fatalf("%s: %s", f.Name, f.Resource)
		}
		if r := do(t, nil, "GET", s.URL+"/Observation/"+f.ID, ""); r.code != 200 {
			t.Fatalf("%s not served", f.Name)
		}
	}
}

func TestLoginPerAgent(t *testing.T) {
	t.Parallel()
	s := New()
	defer s.Close()
	s.AddAgent("agent-a", "client-a", "secret-a")
	s.AddAgent("agent-b", "client-b", "secret-b")
	s.Seed(`{"resourceType":"Patient","id":"p"}`)
	if r := do(t, nil, "GET", s.URL+"/Patient/p", ""); r.code != 401 {
		t.Fatalf("no token: %+v", r)
	}
	token := func(id, secret string) (int, string) {
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {id}, "client_secret": {secret}}
		r := do(t, nil, "POST", s.URL+"/auth/token", form.Encode(), "Content-Type", "application/x-www-form-urlencoded")
		var b struct {
			AccessToken string `json:"access_token"`
		}
		json.Unmarshal([]byte(r.body), &b)
		return r.code, b.AccessToken
	}
	_, ta := token("client-a", "secret-a")
	_, tb := token("client-b", "secret-b")
	if ta == "" || tb == "" || ta == tb {
		t.Fatalf("%q %q", ta, tb)
	}
	if code, _ := token("client-a", "wrong"); code != 401 {
		t.Fatal(code)
	}
	if code, _ := token("nobody", ""); code != 401 {
		t.Fatal(code)
	}
	do(t, nil, "GET", s.URL+"/Patient/p", "", "Authorization", "Bearer "+ta)
	do(t, nil, "GET", s.URL+"/Patient/p", "", "Authorization", "Bearer "+tb)
	rec := s.Recorded()
	if rec[len(rec)-2].Agent != "agent-a" || rec[len(rec)-1].Agent != "agent-b" {
		t.Fatalf("%+v", rec[len(rec)-2:])
	}
}

func TestClosedServerTLSAndToken(t *testing.T) {
	t.Parallel()
	s := NewClosed("tok")
	defer s.Close()
	if !strings.HasPrefix(s.URL, "https://") || !strings.Contains(string(s.CAPEM()), "BEGIN CERTIFICATE") {
		t.Fatal(s.URL)
	}
	s.Seed(`{"resourceType":"Patient","id":"a"}`, `{"resourceType":"Patient","id":"b"}`, `{"resourceType":"Patient","id":"c"}`)
	c := s.Client()
	if r := do(t, c, "GET", s.URL+"/Patient/a", ""); r.code != 401 {
		t.Fatalf("closed by default: %+v", r)
	}
	if r := do(t, c, "GET", s.URL+"/Patient", "", "Authorization", "Bearer tok"); r.code != 200 || !strings.Contains(r.body, `"https://`) {
		t.Fatalf("next link keeps https: %+v", r)
	}
	// A client that does not pin this run's CA cannot connect.
	if _, err := http.Get(s.URL + "/Patient/a"); err == nil {
		t.Fatal("unpinned client connected")
	}
	// The pinned PEM works on its own, as a test config would use it.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(s.CAPEM())
	pc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	if r := do(t, pc, "GET", s.URL+"/Patient/a", "", "Authorization", "Bearer tok"); r.code != 200 {
		t.Fatalf("%+v", r)
	}
	// The open, plain http switch.
	o := NewWith(Options{})
	defer o.Close()
	if o.CAPEM() != nil || len(o.ClientCertificate().Certificate) != 0 || !strings.HasPrefix(o.URL, "http://") {
		t.Fatal("open server")
	}
	if r := do(t, o.Client(), "GET", o.URL+"/Patient/a", ""); r.code != 404 {
		t.Fatalf("%+v", r)
	}
}

func TestRequireClientCertificate(t *testing.T) {
	t.Parallel()
	s := NewWith(Options{TLS: true, ClientCert: true})
	defer s.Close()
	if _, err := s.Client().Get(s.URL + "/Patient"); err == nil {
		t.Fatal("handshake without a client certificate succeeded")
	}
	c := s.Client()
	c.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{s.ClientCertificate()}
	if r := do(t, c, "GET", s.URL+"/Patient", ""); r.code != 200 {
		t.Fatalf("%+v", r)
	}
}
