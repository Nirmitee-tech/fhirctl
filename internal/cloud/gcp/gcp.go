// Package gcp gets access tokens for the Google Cloud Healthcare API, from a
// service-account key file or from the metadata server, using only the
// standard library.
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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Scope is the OAuth scope the Cloud Healthcare API accepts.
const Scope = "https://www.googleapis.com/auth/cloud-platform"

// DefaultMetadataURL is the metadata server base seen from GCE, GKE and Cloud Run.
const DefaultMetadataURL = "http://metadata.google.internal"

// expiryMargin is how long before expiry a cached token is replaced.
const expiryMargin = 60 * time.Second

const jwtBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"

// FHIRBaseURL builds the Cloud Healthcare FHIR base URL for one FHIR store.
func FHIRBaseURL(project, location, dataset, fhirStore string) (string, error) {
	parts := map[string]string{"project": project, "location": location, "dataset": dataset, "fhirStore": fhirStore}
	for _, k := range []string{"project", "location", "dataset", "fhirStore"} {
		v := parts[k]
		if v == "" {
			return "", fmt.Errorf("gcp: %s is empty. Set the %s of your Cloud Healthcare FHIR store", k, k)
		}
		if strings.ContainsAny(v, "/?#") {
			return "", fmt.Errorf("gcp: %s %q must not contain '/', '?' or '#'", k, v)
		}
	}
	return fmt.Sprintf("https://healthcare.googleapis.com/v1/projects/%s/locations/%s/datasets/%s/fhirStores/%s/fhir",
		project, location, dataset, fhirStore), nil
}

// cache holds one token and its expiry. Callers hold mu while fetching, so
// concurrent callers wait for one request instead of sending many.
type cache struct {
	mu  sync.Mutex
	tok string
	exp time.Time
}

func (c *cache) get(ctx context.Context, force bool, now func() time.Time, fetch func(context.Context) (string, time.Duration, error)) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !force && c.tok != "" && now().Before(c.exp) {
		return c.tok, nil
	}
	tok, life, err := fetch(ctx)
	if err != nil {
		return "", err
	}
	if life <= 0 {
		life = 300 * time.Second
	}
	margin := expiryMargin
	if life <= 2*margin {
		margin = life / 2
	}
	c.tok, c.exp = tok, now().Add(life-margin)
	return tok, nil
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int64  `json:"expires_in"`
}

func doToken(hc *http.Client, req *http.Request, what, hint string) (string, time.Duration, error) {
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("gcp: %s: %w. %s", what, err, hint)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", 0, fmt.Errorf("gcp: %s: status %d: %s. %s", what, resp.StatusCode, strings.TrimSpace(string(b)), hint)
	}
	var out tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.AccessToken == "" {
		return "", 0, fmt.Errorf("gcp: %s: response has no access_token", what)
	}
	return out.AccessToken, time.Duration(out.ExpiresIn) * time.Second, nil
}

// ServiceAccount gets tokens by signing an RS256 JWT with a service-account
// key and exchanging it at the key's token_uri. Safe for concurrent use.
type ServiceAccount struct {
	Email    string
	TokenURI string
	Scope    string
	HTTP     *http.Client
	// Now is replaced in tests.
	Now func() time.Time

	key   *rsa.PrivateKey
	keyID string
	cache cache
}

type keyFile struct {
	Type         string `json:"type"`
	ClientEmail  string `json:"client_email"`
	PrivateKey   string `json:"private_key"`
	PrivateKeyID string `json:"private_key_id"`
	TokenURI     string `json:"token_uri"`
}

// ServiceAccountFromEnv reads the key file named by GOOGLE_APPLICATION_CREDENTIALS.
func ServiceAccountFromEnv() (*ServiceAccount, error) {
	p := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")
	if p == "" {
		return nil, errors.New("gcp: GOOGLE_APPLICATION_CREDENTIALS is not set. Set it to the path of a service-account JSON key file")
	}
	return ServiceAccountFromFile(p)
}

// ServiceAccountFromFile reads a service-account JSON key file.
func ServiceAccountFromFile(path string) (*ServiceAccount, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("gcp: read key file: %w. Check the path in GOOGLE_APPLICATION_CREDENTIALS", err)
	}
	sa, err := ServiceAccountFromJSON(b)
	if err != nil {
		return nil, fmt.Errorf("%w (file %s)", err, path)
	}
	return sa, nil
}

// ServiceAccountFromJSON parses the contents of a service-account key file.
func ServiceAccountFromJSON(b []byte) (*ServiceAccount, error) {
	var kf keyFile
	if err := json.Unmarshal(b, &kf); err != nil {
		return nil, fmt.Errorf("gcp: key file is not valid JSON: %v. Download a new JSON key for the service account", err)
	}
	if kf.Type != "service_account" {
		return nil, fmt.Errorf("gcp: key file type is %q, want \"service_account\". User credentials from gcloud auth are not supported; use a service-account key", kf.Type)
	}
	if kf.ClientEmail == "" || kf.PrivateKey == "" || kf.TokenURI == "" {
		return nil, errors.New("gcp: key file is missing client_email, private_key or token_uri. Download a new JSON key for the service account")
	}
	key, err := parseKey(kf.PrivateKey)
	if err != nil {
		return nil, err
	}
	return &ServiceAccount{Email: kf.ClientEmail, TokenURI: kf.TokenURI, Scope: Scope, key: key, keyID: kf.PrivateKeyID}, nil
}

func parseKey(s string) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode([]byte(s))
	if blk == nil {
		return nil, errors.New("gcp: private_key is not PEM. Download a new JSON key for the service account")
	}
	if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return rk, nil
		}
		return nil, errors.New("gcp: private_key is not an RSA key. Google service-account keys are RSA; download a new JSON key")
	}
	rk, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("gcp: private_key cannot be parsed: %v. Download a new JSON key for the service account", err)
	}
	return rk, nil
}

func (s *ServiceAccount) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Token returns a cached token, or a new one when force is true or the cached
// one is near expiry.
func (s *ServiceAccount) Token(ctx context.Context, force bool) (string, error) {
	return s.cache.get(ctx, force, s.now, s.fetch)
}

func (s *ServiceAccount) assertion() (string, error) {
	iat := s.now().Unix()
	hdr := map[string]string{"alg": "RS256", "typ": "JWT"}
	if s.keyID != "" {
		hdr["kid"] = s.keyID
	}
	scope := s.Scope
	if scope == "" {
		scope = Scope
	}
	claims := map[string]any{"iss": s.Email, "scope": scope, "aud": s.TokenURI, "iat": iat, "exp": iat + 3600}
	h, _ := json.Marshal(hdr)
	c, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", fmt.Errorf("gcp: sign assertion: %w", err)
	}
	return signing + "." + enc.EncodeToString(sig), nil
}

func (s *ServiceAccount) fetch(ctx context.Context) (string, time.Duration, error) {
	if s.key == nil {
		return "", 0, errors.New("gcp: service account has no key. Create it with ServiceAccountFromFile or ServiceAccountFromEnv")
	}
	a, err := s.assertion()
	if err != nil {
		return "", 0, err
	}
	form := url.Values{"grant_type": {jwtBearer}, "assertion": {a}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.TokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, fmt.Errorf("gcp: token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return doToken(s.HTTP, req, "service-account token request",
		"Check that the key is not deleted or disabled and that the machine clock is correct")
}

// Metadata gets tokens for the attached service account from the GCE metadata
// server. Safe for concurrent use.
type Metadata struct {
	// BaseURL defaults to DefaultMetadataURL.
	BaseURL string
	HTTP    *http.Client
	Now     func() time.Time

	cache cache
}

// Token returns a cached token, or a new one when force is true or the cached
// one is near expiry.
func (m *Metadata) Token(ctx context.Context, force bool) (string, error) {
	now := m.Now
	if now == nil {
		now = time.Now
	}
	return m.cache.get(ctx, force, now, m.fetch)
}

func (m *Metadata) fetch(ctx context.Context) (string, time.Duration, error) {
	base := m.BaseURL
	if base == "" {
		base = DefaultMetadataURL
	}
	u := strings.TrimRight(base, "/") + "/computeMetadata/v1/instance/service-accounts/default/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", 0, fmt.Errorf("gcp: metadata token request: %w", err)
	}
	req.Header.Set("Metadata-Flavor", "Google")
	hc := m.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	return doToken(hc, req, "metadata token request",
		"The metadata server is only reachable on Google Cloud (GCE, GKE, Cloud Run). Elsewhere, set GOOGLE_APPLICATION_CREDENTIALS to a key file")
}
