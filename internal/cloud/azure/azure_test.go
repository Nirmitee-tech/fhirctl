package azure

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
)

var _ fhir.TokenSource = (*ClientCredentials)(nil)
var _ fhir.TokenSource = (*ManagedIdentity)(nil)

const fhirURL = "https://ws-fhir.fhir.azurehealthcareapis.com/"

func entraServer(t *testing.T, calls *atomic.Int32, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/tenant-1/oauth2/v2.0/token" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("content-type %q", r.Header.Get("Content-Type"))
		}
		_ = r.ParseForm()
		want := map[string]string{
			"grant_type": "client_credentials", "client_id": "app-1", "client_secret": "s3cret",
			"scope": "https://ws-fhir.fhir.azurehealthcareapis.com/.default",
		}
		for k, v := range want {
			if got := r.PostForm.Get(k); got != v {
				t.Errorf("%s = %q, want %q", k, got, v)
			}
		}
		if len(r.PostForm) != len(want) {
			t.Errorf("form = %v", r.PostForm)
		}
		n := calls.Add(1)
		fmt.Fprintf(w, body, n)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newCC(srv *httptest.Server) *ClientCredentials {
	return &ClientCredentials{TenantID: "tenant-1", ClientID: "app-1", ClientSecret: "s3cret", FHIRURL: fhirURL, Authority: srv.URL + "/"}
}

func TestClientCredentialsCacheForceExpiry(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := entraServer(t, &calls, `{"token_type":"Bearer","access_token":"e-%d","expires_in":3599}`)
	cc := newCC(srv)
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	cc.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	ctx := context.Background()
	if a, _ := cc.Token(ctx, false); a != "e-1" {
		t.Fatal(a)
	}
	if b, _ := cc.Token(ctx, false); b != "e-1" || calls.Load() != 1 {
		t.Fatalf("cache: %s calls %d", b, calls.Load())
	}
	if c, _ := cc.Token(ctx, true); c != "e-2" {
		t.Fatalf("force: %s", c)
	}
	mu.Lock()
	now = now.Add(3599*time.Second - 59*time.Second)
	mu.Unlock()
	if d, _ := cc.Token(ctx, false); d != "e-3" {
		t.Fatalf("expiry: %s", d)
	}
}

func TestClientCredentialsConcurrent(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := entraServer(t, &calls, `{"access_token":"e-%d","expires_in":3599}`)
	cc := newCC(srv)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if tok, err := cc.Token(context.Background(), false); err != nil || tok != "e-1" {
				t.Errorf("tok %q err %v", tok, err)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Errorf("calls = %d", calls.Load())
	}
}

func TestClientCredentialsErrors(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/empty") {
			fmt.Fprint(w, `{"expires_in":"x"}`)
			return
		}
		http.Error(w, `{"error":"invalid_client","error_description":"AADSTS7000215"}`, http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	cc := &ClientCredentials{TenantID: "t", ClientID: "c", ClientSecret: "bad", FHIRURL: fhirURL, Authority: srv.URL}
	_, err := cc.Token(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "status 401") || !strings.Contains(err.Error(), "AADSTS7000215") || !strings.Contains(err.Error(), "secret has not expired") {
		t.Errorf("err = %v", err)
	}
	cc2 := &ClientCredentials{TenantID: "t", ClientID: "c", ClientSecret: "x", FHIRURL: fhirURL, Authority: srv.URL + "/empty"}
	if _, err := cc2.Token(context.Background(), false); err == nil || !strings.Contains(err.Error(), "no access_token") {
		t.Errorf("err = %v", err)
	}
	if _, err := (&ClientCredentials{}).Token(context.Background(), false); err == nil ||
		!strings.Contains(err.Error(), "AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET, the FHIR service URL") {
		t.Errorf("err = %v", err)
	}
	cc3 := &ClientCredentials{TenantID: "t", ClientID: "c", ClientSecret: "x", FHIRURL: fhirURL, Authority: "http://127.0.0.1:1"}
	if _, err := cc3.Token(context.Background(), false); err == nil || !strings.Contains(err.Error(), "Entra ID token request") {
		t.Errorf("err = %v", err)
	}
	cc4 := &ClientCredentials{TenantID: "t", ClientID: "c", ClientSecret: "x", FHIRURL: fhirURL, Authority: "::bad"}
	if _, err := cc4.Token(context.Background(), false); err == nil {
		t.Error("want error for bad authority")
	}
}

func TestClientCredentialsDefaultAuthority(t *testing.T) {
	t.Parallel()
	hc := &http.Client{Transport: rt(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://login.microsoftonline.com/t/oauth2/v2.0/token" {
			t.Errorf("url = %s", r.URL)
		}
		return nil, fmt.Errorf("offline")
	})}
	cc := &ClientCredentials{TenantID: "t", ClientID: "c", ClientSecret: "x", FHIRURL: fhirURL, HTTP: hc}
	if _, err := cc.Token(context.Background(), false); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Errorf("err = %v", err)
	}
}

// t.Setenv cannot be combined with t.Parallel, so this checks the env readers
// only when the variables are unset in the environment running the tests.
func TestFromEnvUnset(t *testing.T) {
	t.Parallel()
	for _, k := range []string{"AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "IDENTITY_ENDPOINT", "IDENTITY_HEADER", "AZURE_AUTHORITY_HOST"} {
		if os.Getenv(k) != "" {
			t.Skipf("%s is set in this environment", k)
		}
	}
	if _, err := ClientCredentialsFromEnv(fhirURL); err == nil || !strings.Contains(err.Error(), "AZURE_TENANT_ID") {
		t.Errorf("err = %v", err)
	}
	m := ManagedIdentityFromEnv(fhirURL)
	if m.FHIRURL != fhirURL || m.IdentityEndpoint != "" || m.ClientID != "" {
		t.Errorf("m = %+v", m)
	}
}

func TestManagedIdentityIMDS(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Path != "/metadata/identity/oauth2/token" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Metadata") != "true" {
			t.Errorf("Metadata header = %q", r.Header.Get("Metadata"))
		}
		if q.Get("api-version") != "2018-02-01" || q.Get("resource") != "https://ws-fhir.fhir.azurehealthcareapis.com" || q.Get("client_id") != "uami-1" {
			t.Errorf("query = %v", q)
		}
		n := calls.Add(1)
		// IMDS sends the numbers as strings.
		fmt.Fprintf(w, `{"access_token":"i-%d","expires_in":"86399","expires_on":"1","token_type":"Bearer"}`, n)
	}))
	t.Cleanup(srv.Close)
	m := &ManagedIdentity{FHIRURL: fhirURL, ClientID: "uami-1", IMDSURL: srv.URL + "/metadata/identity/oauth2/token"}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if tok, err := m.Token(context.Background(), false); err != nil || tok != "i-1" {
				t.Errorf("tok %q err %v", tok, err)
			}
		}()
	}
	wg.Wait()
	if tok, _ := m.Token(context.Background(), true); tok != "i-2" {
		t.Errorf("force: %s", tok)
	}
}

func TestManagedIdentityAppService(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Header.Get("X-IDENTITY-HEADER") != "hdr-secret" || r.Header.Get("Metadata") != "" {
			t.Errorf("headers = %v", r.Header)
		}
		if q.Get("api-version") != "2019-08-01" || q.Get("resource") != "https://ws-fhir.fhir.azurehealthcareapis.com" || q.Get("client_id") != "uami-2" || q.Get("x") != "1" {
			t.Errorf("query = %v", q)
		}
		n := calls.Add(1)
		// App Service sends only expires_on, as a string of Unix seconds.
		fmt.Fprintf(w, `{"access_token":"a-%d","expires_on":"%d"}`, n, now.Unix()+600)
	}))
	t.Cleanup(srv.Close)
	m := &ManagedIdentity{FHIRURL: fhirURL, ClientID: "uami-2", IdentityEndpoint: srv.URL + "/msi/token?x=1", IdentityHeader: "hdr-secret",
		IMDSURL: "http://127.0.0.1:1/never", Now: func() time.Time { return now }}
	if tok, err := m.Token(context.Background(), false); err != nil || tok != "a-1" {
		t.Fatalf("tok %q err %v", tok, err)
	}
	if got := m.cache.exp.Sub(now); got != 540*time.Second {
		t.Errorf("cached for %v, want 540s", got)
	}
}

func TestShortAndMissingLifetime(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0)
	for body, want := range map[string]time.Duration{
		`{"access_token":"x","expires_in":60}`: 30 * time.Second,
		`{"access_token":"x"}`:                 240 * time.Second,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		m := &ManagedIdentity{FHIRURL: fhirURL, IMDSURL: srv.URL, Now: func() time.Time { return now }}
		if _, err := m.Token(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		if got := m.cache.exp.Sub(now); got != want {
			t.Errorf("%s: cached for %v, want %v", body, got, want)
		}
		srv.Close()
	}
}

func TestManagedIdentityErrors(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"invalid_request","error_description":"Identity not found"}`, http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	_, err := (&ManagedIdentity{FHIRURL: fhirURL, IMDSURL: srv.URL}).Token(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "Identity not found") || !strings.Contains(err.Error(), "client credentials") {
		t.Errorf("err = %v", err)
	}
	_, err = (&ManagedIdentity{FHIRURL: fhirURL, IdentityEndpoint: srv.URL, IdentityHeader: "h"}).Token(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "App Service") || !strings.Contains(err.Error(), "FHIR data role") {
		t.Errorf("err = %v", err)
	}
	if _, err := (&ManagedIdentity{}).Token(context.Background(), false); err == nil || !strings.Contains(err.Error(), "FHIR service URL") {
		t.Errorf("err = %v", err)
	}
	if _, err := (&ManagedIdentity{FHIRURL: fhirURL, IMDSURL: "::bad"}).Token(context.Background(), false); err == nil {
		t.Error("want error for bad IMDS URL")
	}
	hc := &http.Client{Transport: rt(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "169.254.169.254" {
			t.Errorf("host = %s", r.URL.Host)
		}
		return nil, fmt.Errorf("offline")
	})}
	if _, err := (&ManagedIdentity{FHIRURL: fhirURL, HTTP: hc}).Token(context.Background(), false); err == nil || !strings.Contains(err.Error(), "only reachable from inside Azure") {
		t.Errorf("err = %v", err)
	}
}

func TestFlexInt(t *testing.T) {
	t.Parallel()
	var f flexInt
	// Ordered on purpose: null and "" must leave the previous value unchanged.
	for _, c := range []struct {
		in   string
		want int64
	}{{`5`, 5}, {`"7"`, 7}, {`null`, 7}, {`""`, 7}} {
		if err := f.UnmarshalJSON([]byte(c.in)); err != nil || int64(f) != c.want {
			t.Errorf("%s: %d %v", c.in, f, err)
		}
	}
	if err := f.UnmarshalJSON([]byte(`"abc"`)); err == nil {
		t.Error("want error")
	}
}

type rt func(*http.Request) (*http.Response, error)

func (f rt) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
