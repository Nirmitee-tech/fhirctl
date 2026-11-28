package gcp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
)

var _ fhir.TokenSource = (*ServiceAccount)(nil)
var _ fhir.TokenSource = (*Metadata)(nil)

var (
	keyOnce sync.Once
	testKey *rsa.PrivateKey
)

func rsaKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		testKey = k
	})
	return testKey
}

func keyJSON(t *testing.T, tokenURI string, pkcs1 bool) []byte {
	t.Helper()
	k := rsaKey(t)
	var blk *pem.Block
	if pkcs1 {
		blk = &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}
	} else {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		blk = &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	}
	b, _ := json.Marshal(map[string]string{
		"type": "service_account", "client_email": "sa@proj.iam.gserviceaccount.com",
		"private_key": string(pem.EncodeToMemory(blk)), "private_key_id": "kid1", "token_uri": tokenURI,
	})
	return b
}

// saServer checks the exchange request, verifies the JWT and returns tokens tok-1, tok-2, ...
func saServer(t *testing.T, expiresIn int, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("method %s content-type %q", r.Method, r.Header.Get("Content-Type"))
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if g := r.PostForm.Get("grant_type"); g != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			t.Errorf("grant_type = %q", g)
		}
		if len(r.PostForm) != 2 {
			t.Errorf("unexpected form fields: %v", r.PostForm)
		}
		verifyJWT(t, r.PostForm.Get("assertion"), srv.URL+"/token")
		n := calls.Add(1)
		fmt.Fprintf(w, `{"access_token":"tok-%d","expires_in":%d,"token_type":"Bearer"}`, n, expiresIn)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func verifyJWT(t *testing.T, jwt, aud string) {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("assertion has %d parts", len(parts))
	}
	enc := base64.RawURLEncoding
	sig, err := enc.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&rsaKey(t).PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("signature does not verify: %v", err)
	}
	var hdr map[string]string
	hb, _ := enc.DecodeString(parts[0])
	_ = json.Unmarshal(hb, &hdr)
	if hdr["alg"] != "RS256" || hdr["typ"] != "JWT" || hdr["kid"] != "kid1" {
		t.Errorf("header = %v", hdr)
	}
	var c struct {
		Iss, Scope, Aud string
		Iat, Exp        int64
	}
	cb, _ := enc.DecodeString(parts[1])
	if err := json.Unmarshal(cb, &c); err != nil {
		t.Fatal(err)
	}
	if c.Iss != "sa@proj.iam.gserviceaccount.com" || c.Scope != Scope || c.Aud != aud {
		t.Errorf("claims = %+v", c)
	}
	if c.Exp-c.Iat != 3600 {
		t.Errorf("exp-iat = %d, want 3600", c.Exp-c.Iat)
	}
}

func newSA(t *testing.T, srv *httptest.Server, pkcs1 bool) *ServiceAccount {
	t.Helper()
	sa, err := ServiceAccountFromJSON(keyJSON(t, srv.URL+"/token", pkcs1))
	if err != nil {
		t.Fatal(err)
	}
	return sa
}

func TestServiceAccountTokenAndJWT(t *testing.T) {
	t.Parallel()
	for _, pkcs1 := range []bool{false, true} {
		var calls atomic.Int32
		srv := saServer(t, 3600, &calls)
		sa := newSA(t, srv, pkcs1)
		tok, err := sa.Token(context.Background(), false)
		if err != nil || tok != "tok-1" {
			t.Fatalf("pkcs1=%v: tok=%q err=%v", pkcs1, tok, err)
		}
	}
}

func TestServiceAccountCacheForceAndExpiry(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := saServer(t, 3600, &calls)
	sa := newSA(t, srv, false)
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	sa.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	ctx := context.Background()

	a, _ := sa.Token(ctx, false)
	b, _ := sa.Token(ctx, false)
	if a != "tok-1" || b != "tok-1" || calls.Load() != 1 {
		t.Fatalf("cache: %s %s calls=%d", a, b, calls.Load())
	}
	c, _ := sa.Token(ctx, true)
	if c != "tok-2" {
		t.Fatalf("force: %s", c)
	}
	mu.Lock()
	now = now.Add(3600*time.Second - 61*time.Second)
	mu.Unlock()
	if d, _ := sa.Token(ctx, false); d != "tok-2" {
		t.Fatalf("still valid before margin: %s", d)
	}
	mu.Lock()
	now = now.Add(2 * time.Second)
	mu.Unlock()
	if e, _ := sa.Token(ctx, false); e != "tok-3" {
		t.Fatalf("after expiry margin: %s", e)
	}
}

func TestShortLifetimeAndDefault(t *testing.T) {
	t.Parallel()
	for _, life := range []int{60, 0} {
		var calls atomic.Int32
		srv := saServer(t, life, &calls)
		sa := newSA(t, srv, false)
		now := time.Unix(1_700_000_000, 0)
		sa.Now = func() time.Time { return now }
		if _, err := sa.Token(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		want := 30 * time.Second // half of 60s
		if life == 0 {
			want = 300*time.Second - expiryMargin
		}
		if got := sa.cache.exp.Sub(now); got != want {
			t.Errorf("life %d: cached for %v, want %v", life, got, want)
		}
	}
}

func TestServiceAccountConcurrent(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := saServer(t, 3600, &calls)
	sa := newSA(t, srv, false)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := sa.Token(context.Background(), i%8 == 0); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if n := calls.Load(); n < 1 || n > 5 {
		t.Errorf("calls = %d, want 1 to 5", n)
	}
}

func TestServiceAccountErrors(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/empty" {
			fmt.Fprint(w, `{}`)
			return
		}
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	sa, _ := ServiceAccountFromJSON(keyJSON(t, srv.URL+"/token", false))
	_, err := sa.Token(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "status 400") || !strings.Contains(err.Error(), "invalid_grant") || !strings.Contains(err.Error(), "clock") {
		t.Errorf("err = %v", err)
	}
	sa2, _ := ServiceAccountFromJSON(keyJSON(t, srv.URL+"/empty", false))
	if _, err := sa2.Token(context.Background(), false); err == nil || !strings.Contains(err.Error(), "no access_token") {
		t.Errorf("err = %v", err)
	}
	sa3, _ := ServiceAccountFromJSON(keyJSON(t, "http://127.0.0.1:1/token", false))
	if _, err := sa3.Token(context.Background(), false); err == nil || !strings.Contains(err.Error(), "service-account token request") {
		t.Errorf("err = %v", err)
	}
	sa4, _ := ServiceAccountFromJSON(keyJSON(t, "::bad", false))
	if _, err := sa4.Token(context.Background(), false); err == nil {
		t.Error("want error for bad token_uri")
	}
	if _, err := (&ServiceAccount{}).Token(context.Background(), false); err == nil || !strings.Contains(err.Error(), "ServiceAccountFromFile") {
		t.Errorf("err = %v", err)
	}
}

func TestBadKeyFiles(t *testing.T) {
	t.Parallel()
	ecDER := func() string {
		// A PKCS8 EC key: valid PEM and DER, but not RSA.
		k, _ := ecdsaKey()
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}))
	}()
	cases := map[string]struct{ json, want string }{
		"not json":    {`{`, "not valid JSON"},
		"user creds":  {`{"type":"authorized_user"}`, "service_account"},
		"missing":     {`{"type":"service_account"}`, "missing client_email"},
		"not pem":     {`{"type":"service_account","client_email":"a","token_uri":"u","private_key":"nope"}`, "not PEM"},
		"garbage pem": {mk(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}))), "cannot be parsed"},
		"not rsa":     {mk(ecDER), "not an RSA key"},
	}
	for name, c := range cases {
		_, err := ServiceAccountFromJSON([]byte(c.json))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}

func mk(pk string) string {
	b, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "a", "token_uri": "u", "private_key": pk})
	return string(b)
}

func TestFromFileAndEnv(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	good := filepath.Join(dir, "key.json")
	if err := os.WriteFile(good, keyJSON(t, "https://oauth2.googleapis.com/token", false), 0o600); err != nil {
		t.Fatal(err)
	}
	sa, err := ServiceAccountFromFile(good)
	if err != nil || sa.Email != "sa@proj.iam.gserviceaccount.com" || sa.TokenURI != "https://oauth2.googleapis.com/token" {
		t.Fatalf("sa=%+v err=%v", sa, err)
	}
	if _, err := ServiceAccountFromFile(filepath.Join(dir, "missing.json")); err == nil || !strings.Contains(err.Error(), "GOOGLE_APPLICATION_CREDENTIALS") {
		t.Errorf("err = %v", err)
	}
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte("{"), 0o600)
	if _, err := ServiceAccountFromFile(bad); err == nil || !strings.Contains(err.Error(), bad) {
		t.Errorf("err = %v", err)
	}
}

// t.Setenv cannot be combined with t.Parallel, so this checks only the unset
// case, and skips when the variable is set in the environment running the tests.
// The set case is covered through ServiceAccountFromFile, which it calls.
func TestFromEnvUnset(t *testing.T) {
	t.Parallel()
	if os.Getenv("GOOGLE_APPLICATION_CREDENTIALS") != "" {
		t.Skip("GOOGLE_APPLICATION_CREDENTIALS is set in this environment")
	}
	if _, err := ServiceAccountFromEnv(); err == nil || !strings.Contains(err.Error(), "not set") {
		t.Errorf("err = %v", err)
	}
}

func TestMetadata(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/computeMetadata/v1/instance/service-accounts/default/token" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Metadata-Flavor") != "Google" {
			t.Errorf("Metadata-Flavor = %q", r.Header.Get("Metadata-Flavor"))
		}
		n := calls.Add(1)
		fmt.Fprintf(w, `{"access_token":"m-%d","expires_in":3599}`, n)
	}))
	t.Cleanup(srv.Close)
	m := &Metadata{BaseURL: srv.URL + "/"}
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if tok, err := m.Token(ctx, false); err != nil || tok != "m-1" {
				t.Errorf("tok=%q err=%v", tok, err)
			}
		}()
	}
	wg.Wait()
	if tok, _ := m.Token(ctx, true); tok != "m-2" {
		t.Errorf("force: %s", tok)
	}
	if calls.Load() != 2 {
		t.Errorf("calls = %d", calls.Load())
	}
}

func TestMetadataErrors(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	_, err := (&Metadata{BaseURL: srv.URL}).Token(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "status 404") || !strings.Contains(err.Error(), "GOOGLE_APPLICATION_CREDENTIALS") {
		t.Errorf("err = %v", err)
	}
	if _, err := (&Metadata{BaseURL: "::bad"}).Token(context.Background(), false); err == nil {
		t.Error("want error for bad base URL")
	}
	// Default base URL with a client that refuses to connect, so no real network call is made.
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "metadata.google.internal" {
			t.Errorf("host = %s", r.URL.Host)
		}
		return nil, fmt.Errorf("offline")
	})}
	if _, err := (&Metadata{HTTP: hc}).Token(context.Background(), false); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Errorf("err = %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFHIRBaseURL(t *testing.T) {
	t.Parallel()
	got, err := FHIRBaseURL("p1", "us-central1", "ds", "store")
	want := "https://healthcare.googleapis.com/v1/projects/p1/locations/us-central1/datasets/ds/fhirStores/store/fhir"
	if err != nil || got != want {
		t.Errorf("got %q err %v", got, err)
	}
	if _, err := FHIRBaseURL("p", "", "d", "s"); err == nil || !strings.Contains(err.Error(), "location is empty") {
		t.Errorf("err = %v", err)
	}
	if _, err := FHIRBaseURL("p", "l", "d/x", "s"); err == nil || !strings.Contains(err.Error(), "dataset") {
		t.Errorf("err = %v", err)
	}
}
