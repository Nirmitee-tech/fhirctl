package fhir

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/fhirtest"
)

func client(s *fhirtest.Server, auth TokenSource) *Client {
	c := New(s.URL, auth)
	var slept atomic.Int64
	c.Sleep = func(d time.Duration) { slept.Add(int64(d)) }
	return c
}

func seedPatients(s *fhirtest.Server, n int) {
	for i := 0; i < n; i++ {
		s.Seed(fmt.Sprintf(`{"resourceType":"Patient","id":"p%02d"}`, i))
	}
}

func TestSearchFollowsPages(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	seedPatients(s, 5) // page size 2 -> 3 pages
	var ids []string
	n, err := client(s, nil).Search(context.Background(), "Patient", nil, func(raw json.RawMessage) error {
		var h struct{ ID string }
		_ = json.Unmarshal(raw, &h)
		ids = append(ids, h.ID)
		return nil
	})
	if err != nil || n != 5 || len(ids) != 5 || s.Requests.Load() != 3 {
		t.Fatalf("n=%d err=%v ids=%v requests=%d", n, err, ids, s.Requests.Load())
	}
}

func TestRetryOn429WithRetryAfter(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	seedPatients(s, 1)
	var calls atomic.Int64
	s.SetFail(func(*http.Request) (int, string) {
		if calls.Add(1) == 1 {
			return 429, "7"
		}
		return 0, ""
	})
	c := client(s, nil)
	var waited time.Duration
	c.Sleep = func(d time.Duration) { waited += d }
	if _, err := c.Read(context.Background(), "Patient", "p00"); err != nil {
		t.Fatal(err)
	}
	if waited != 7*time.Second {
		t.Fatalf("did not honor Retry-After: waited %v", waited)
	}
}

func TestRetryOn503ThenSuccess(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	var calls atomic.Int64
	s.SetFail(func(*http.Request) (int, string) {
		if calls.Add(1) <= 2 {
			return 503, ""
		}
		return 0, ""
	})
	if err := client(s, nil).Put(context.Background(), []byte(`{"resourceType":"Patient","id":"a"}`)); err != nil {
		t.Fatal(err)
	}
	if s.Count("Patient") != 1 {
		t.Fatal("not written")
	}
}

func TestGivesUpAfterMaxRetries(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	s.SetFail(func(*http.Request) (int, string) { return 503, "" })
	c := client(s, nil)
	c.MaxRetries = 2
	var se *StatusError
	if _, err := c.Read(context.Background(), "Patient", "x"); !errors.As(err, &se) || se.Status != 503 {
		t.Fatalf("err=%v", err)
	}
	if s.Requests.Load() != 3 {
		t.Fatalf("requests=%d, want 3", s.Requests.Load())
	}
}

func Test400NotRetriedAndShowsOutcome(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	err := client(s, nil).Put(context.Background(), []byte(`{"resourceType":"Patient","id":"a","x":}`))
	if err == nil {
		t.Fatal("bad JSON accepted")
	}
	// A well-formed body whose id does not match the URL gets a 400 from the server.
	c := client(s, nil)
	_, err = c.do(context.Background(), http.MethodPut, s.URL+"/Patient/zzz", []byte(`{"resourceType":"Patient","id":"a"}`))
	var se *StatusError
	if !errors.As(err, &se) || se.Status != 400 || !strings.Contains(se.Message, "does not match") {
		t.Fatalf("err=%v", err)
	}
	if s.Requests.Load() != 1 {
		t.Fatalf("400 was retried: %d requests", s.Requests.Load())
	}
}

type countingToken struct {
	n      atomic.Int64
	tokens []string
}

func (c *countingToken) Token(_ context.Context, force bool) (string, error) {
	if force {
		c.n.Add(1)
	}
	return c.tokens[min(int(c.n.Load()), len(c.tokens)-1)], nil
}

func TestRefreshOn401(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	seedPatients(s, 1)
	s.Token.Store("new")
	ts := &countingToken{tokens: []string{"old", "new"}}
	if _, err := client(s, ts).Read(context.Background(), "Patient", "p00"); err != nil {
		t.Fatal(err)
	}
	if ts.n.Load() != 1 {
		t.Fatalf("refreshes=%d", ts.n.Load())
	}
}

func TestRefreshOnlyOnce(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	s.Token.Store("never")
	ts := &countingToken{tokens: []string{"a", "b"}}
	var se *StatusError
	if _, err := client(s, ts).Read(context.Background(), "Patient", "x"); !errors.As(err, &se) || se.Status != 401 {
		t.Fatalf("err=%v", err)
	}
}

func TestClientCredentials(t *testing.T) {
	t.Parallel()
	var calls atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("client_secret") != "s3" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprintf(w, `{"access_token":"tok%d","expires_in":3600}`, calls.Load())
	}))
	defer ts.Close()
	cc := &ClientCredentials{TokenURL: ts.URL, ClientID: "id", ClientSecret: "s3"}
	ctx := context.Background()
	a, _ := cc.Token(ctx, false)
	b, _ := cc.Token(ctx, false)
	c, _ := cc.Token(ctx, true)
	if a != "tok1" || b != "tok1" || c != "tok2" {
		t.Fatalf("a=%s b=%s c=%s", a, b, c)
	}
	bad := &ClientCredentials{TokenURL: ts.URL, ClientID: "id", ClientSecret: "wrong"}
	if _, err := bad.Token(ctx, false); err == nil || !strings.Contains(err.Error(), "Check the client ID") {
		t.Fatalf("err=%v", err)
	}
}

func TestPutNeedsID(t *testing.T) {
	t.Parallel()
	if err := New("http://unused", nil).Put(context.Background(), []byte(`{"resourceType":"Patient"}`)); err == nil {
		t.Fatal("want error")
	}
}

func TestStaticToken(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	seedPatients(s, 1)
	s.Token.Store("abc")
	if _, err := client(s, StaticToken("abc")).Read(context.Background(), "Patient", "p00"); err != nil {
		t.Fatal(err)
	}
}

func TestNetworkErrorRetriesThenFails(t *testing.T) {
	t.Parallel()
	c := New("http://127.0.0.1:1", nil)
	c.Sleep = func(time.Duration) {}
	c.MaxRetries = 1
	if _, err := c.Read(context.Background(), "Patient", "x"); err == nil {
		t.Fatal("want error")
	}
}

func TestSearchRejectsNonBundle(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("[]")) }))
	defer ts.Close()
	if _, err := New(ts.URL, nil).Search(context.Background(), "Patient", nil, func(json.RawMessage) error { return nil }); err == nil {
		t.Fatal("want error")
	}
}

func TestOutcomeTextFallback(t *testing.T) {
	t.Parallel()
	if got := outcomeText([]byte(strings.Repeat("x", 400))); len(got) != 303 {
		t.Fatalf("len=%d", len(got))
	}
	if got := outcomeText([]byte(`{"issue":[{"details":{"text":"bad code"}}]}`)); got != "bad code" {
		t.Fatalf("got %q", got)
	}
}

type headerSigner struct{ calls atomic.Int64 }

func (h *headerSigner) Sign(r *http.Request, body []byte) error {
	h.calls.Add(1)
	r.Header.Set("X-Signed", fmt.Sprint(len(body)))
	return nil
}

func TestSignerRunsOnEveryAttempt(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	var calls atomic.Int64
	s.SetFail(func(r *http.Request) (int, string) {
		if r.Header.Get("X-Signed") == "" {
			return 400, ""
		}
		if calls.Add(1) == 1 {
			return 503, ""
		}
		return 0, ""
	})
	c := client(s, nil)
	hs := &headerSigner{}
	c.Signer = hs
	if err := c.Put(context.Background(), []byte(`{"resourceType":"Patient","id":"a"}`)); err != nil {
		t.Fatal(err)
	}
	if hs.calls.Load() != 2 {
		t.Fatalf("signed %d times, want 2", hs.calls.Load())
	}
}

func TestSearchRefusesNextLinkToOtherHost(t *testing.T) {
	t.Parallel()
	var evilHits atomic.Int64
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		w.Write([]byte(`{"resourceType":"Bundle"}`))
	}))
	defer evil.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"resourceType":"Bundle","link":[{"relation":"next","url":%q}],"entry":[{"resource":{"resourceType":"Patient","id":"a"}}]}`, evil.URL+"/Patient?page=2&token=x")
	}))
	defer src.Close()
	c := New(src.URL, StaticToken("secret"))
	_, err := c.Search(context.Background(), "Patient", nil, func(json.RawMessage) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "different host") || strings.Contains(err.Error(), "token=x") {
		t.Fatalf("err=%v", err)
	}
	if evilHits.Load() != 0 {
		t.Fatal("credentials were sent to another host")
	}
}

func TestResponseSizeLimit(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("x", 2048)))
	}))
	defer ts.Close()
	c := New(ts.URL, nil)
	c.MaxResponse = 1024
	if _, err := c.Read(context.Background(), "Patient", "a"); err == nil || !strings.Contains(err.Error(), "larger than 1024 bytes") {
		t.Fatalf("err=%v", err)
	}
	c.MaxResponse = 4096
	if _, err := c.Read(context.Background(), "Patient", "a"); err != nil {
		t.Fatalf("under the limit: %v", err)
	}
}

func TestSameOrigin(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"https://h/fhir", "https://h/fhir/Patient?x", true},
		{"https://h/fhir", "https://H/other", true},
		{"https://h/fhir", "http://h/fhir", false},
		{"https://h/fhir", "https://h:8443/fhir", false},
		{"https://h/fhir", "https://evil/fhir", false},
		{"https://h/fhir", "::bad", false},
	} {
		if got := sameOrigin(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s = %v", c.a, c.b, got)
		}
	}
	if redactQuery("https://u:p@h/x?token=1") != "https://h/x" || redactQuery("::bad") != "(unparseable URL)" {
		t.Error("redactQuery")
	}
}

// A 409 on PUT (two writes of one client-assigned ID meeting) is retried, and
// the record is written. A 409 on any other method is not retried.
func TestRetryOn409ForPutOnly(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	var calls atomic.Int64
	s.SetFail(func(*http.Request) (int, string) {
		if calls.Add(1) == 1 {
			return 409, ""
		}
		return 0, ""
	})
	if err := client(s, nil).Put(context.Background(), []byte(`{"resourceType":"Patient","id":"a"}`)); err != nil {
		t.Fatal(err)
	}
	if s.Count("Patient") != 1 || s.Requests.Load() != 2 {
		t.Fatalf("count %d requests %d", s.Count("Patient"), s.Requests.Load())
	}
	g := fhirtest.New()
	defer g.Close()
	g.SetFail(func(*http.Request) (int, string) { return 409, "" })
	var se *StatusError
	if _, err := client(g, nil).Read(context.Background(), "Patient", "x"); !errors.As(err, &se) || se.Status != 409 || g.Requests.Load() != 1 {
		t.Fatalf("GET 409: %v, %d requests", err, g.Requests.Load())
	}
}
