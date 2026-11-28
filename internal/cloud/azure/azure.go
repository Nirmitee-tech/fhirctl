// Package azure gets access tokens for Azure Health Data Services FHIR, with an
// Entra ID app registration (client credentials) or a managed identity, using
// only the standard library.
package azure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultAuthority is the Entra ID login host for the public cloud.
const DefaultAuthority = "https://login.microsoftonline.com"

// DefaultIMDSURL is the Azure Instance Metadata Service token endpoint.
const DefaultIMDSURL = "http://169.254.169.254/metadata/identity/oauth2/token"

// expiryMargin is how long before expiry a cached token is replaced.
const expiryMargin = 60 * time.Second

// Resource turns a FHIR service URL into the resource identifier Entra ID
// expects: the URL with no trailing slash.
func Resource(fhirURL string) string { return strings.TrimRight(fhirURL, "/") }

// cache holds one token and its expiry. Callers hold mu while fetching, so
// concurrent callers wait for one request instead of sending many.
type cache struct {
	mu  sync.Mutex
	tok string
	exp time.Time
}

func (c *cache) get(ctx context.Context, force bool, now func() time.Time, fetch func(context.Context) (string, time.Time, error)) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !force && c.tok != "" && now().Before(c.exp) {
		return c.tok, nil
	}
	tok, exp, err := fetch(ctx)
	if err != nil {
		return "", err
	}
	t := now()
	if !exp.After(t) {
		exp = t.Add(300 * time.Second)
	}
	margin := expiryMargin
	if life := exp.Sub(t); life <= 2*margin {
		margin = life / 2
	}
	c.tok, c.exp = tok, exp.Add(-margin)
	return tok, nil
}

// flexInt accepts a JSON number or a numeric string. Managed identity endpoints
// send expires_in and expires_on as strings.
type flexInt int64

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return err
	}
	*f = flexInt(n)
	return nil
}

type tokenResponse struct {
	AccessToken string  `json:"access_token"`
	ExpiresIn   flexInt `json:"expires_in"`
	ExpiresOn   flexInt `json:"expires_on"`
}

func doToken(hc *http.Client, req *http.Request, now time.Time, what, hint string) (string, time.Time, error) {
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("azure: %s: %w. %s", what, err, hint)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", time.Time{}, fmt.Errorf("azure: %s: status %d: %s. %s", what, resp.StatusCode, strings.TrimSpace(string(b)), hint)
	}
	var out tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.AccessToken == "" {
		return "", time.Time{}, fmt.Errorf("azure: %s: response has no access_token", what)
	}
	var exp time.Time
	switch {
	case out.ExpiresIn > 0:
		exp = now.Add(time.Duration(out.ExpiresIn) * time.Second)
	case out.ExpiresOn > 0:
		exp = time.Unix(int64(out.ExpiresOn), 0)
	}
	return out.AccessToken, exp, nil
}

func nowFn(f func() time.Time) func() time.Time {
	if f != nil {
		return f
	}
	return time.Now
}

// ClientCredentials signs in as an Entra ID app registration with a client
// secret. Safe for concurrent use.
type ClientCredentials struct {
	TenantID, ClientID, ClientSecret string
	// FHIRURL is the FHIR service URL; the scope sent is FHIRURL + "/.default".
	FHIRURL string
	// Authority defaults to DefaultAuthority. Set it for sovereign clouds or tests.
	Authority string
	HTTP      *http.Client
	Now       func() time.Time

	cache cache
}

// ClientCredentialsFromEnv reads AZURE_TENANT_ID, AZURE_CLIENT_ID and
// AZURE_CLIENT_SECRET, and AZURE_AUTHORITY_HOST when set.
func ClientCredentialsFromEnv(fhirURL string) (*ClientCredentials, error) {
	c := &ClientCredentials{
		TenantID: os.Getenv("AZURE_TENANT_ID"), ClientID: os.Getenv("AZURE_CLIENT_ID"),
		ClientSecret: os.Getenv("AZURE_CLIENT_SECRET"), FHIRURL: fhirURL, Authority: os.Getenv("AZURE_AUTHORITY_HOST"),
	}
	return c, c.check()
}

func (c *ClientCredentials) check() error {
	var missing []string
	if c.TenantID == "" {
		missing = append(missing, "AZURE_TENANT_ID")
	}
	if c.ClientID == "" {
		missing = append(missing, "AZURE_CLIENT_ID")
	}
	if c.ClientSecret == "" {
		missing = append(missing, "AZURE_CLIENT_SECRET")
	}
	if c.FHIRURL == "" {
		missing = append(missing, "the FHIR service URL")
	}
	if len(missing) > 0 {
		return fmt.Errorf("azure: missing %s. Set them from the app registration in the Entra ID portal", strings.Join(missing, ", "))
	}
	return nil
}

// Token returns a cached token, or a new one when force is true or the cached
// one is near expiry.
func (c *ClientCredentials) Token(ctx context.Context, force bool) (string, error) {
	now := nowFn(c.Now)
	return c.cache.get(ctx, force, now, func(ctx context.Context) (string, time.Time, error) {
		if err := c.check(); err != nil {
			return "", time.Time{}, err
		}
		auth := c.Authority
		if auth == "" {
			auth = DefaultAuthority
		}
		u := strings.TrimRight(auth, "/") + "/" + url.PathEscape(c.TenantID) + "/oauth2/v2.0/token"
		form := url.Values{
			"grant_type": {"client_credentials"}, "client_id": {c.ClientID},
			"client_secret": {c.ClientSecret}, "scope": {Resource(c.FHIRURL) + "/.default"},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
		if err != nil {
			return "", time.Time{}, fmt.Errorf("azure: token request: %w", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return doToken(c.HTTP, req, now(), "Entra ID token request",
			"Check the tenant ID, client ID and secret, that the secret has not expired, and that the FHIR URL is the service's own URL")
	})
}

// ManagedIdentity gets tokens for the identity attached to an Azure VM, AKS
// node, Container App, Function or App Service. Safe for concurrent use.
//
// When IdentityEndpoint and IdentityHeader are set (App Service and Functions
// set IDENTITY_ENDPOINT and IDENTITY_HEADER), it calls that endpoint. Otherwise
// it calls IMDS.
type ManagedIdentity struct {
	// FHIRURL is the FHIR service URL, sent as the resource.
	FHIRURL string
	// ClientID picks a user-assigned identity. Empty means the system-assigned one.
	ClientID string
	// IMDSURL defaults to DefaultIMDSURL.
	IMDSURL                          string
	IdentityEndpoint, IdentityHeader string
	HTTP                             *http.Client
	Now                              func() time.Time

	cache cache
}

// ManagedIdentityFromEnv reads IDENTITY_ENDPOINT, IDENTITY_HEADER and
// AZURE_CLIENT_ID (for a user-assigned identity) from the environment.
func ManagedIdentityFromEnv(fhirURL string) *ManagedIdentity {
	return &ManagedIdentity{
		FHIRURL: fhirURL, ClientID: os.Getenv("AZURE_CLIENT_ID"),
		IdentityEndpoint: os.Getenv("IDENTITY_ENDPOINT"), IdentityHeader: os.Getenv("IDENTITY_HEADER"),
	}
}

// Token returns a cached token, or a new one when force is true or the cached
// one is near expiry.
func (m *ManagedIdentity) Token(ctx context.Context, force bool) (string, error) {
	now := nowFn(m.Now)
	return m.cache.get(ctx, force, now, func(ctx context.Context) (string, time.Time, error) {
		if m.FHIRURL == "" {
			return "", time.Time{}, errors.New("azure: managed identity needs the FHIR service URL as the resource")
		}
		q := url.Values{"resource": {Resource(m.FHIRURL)}}
		var base, what, hint string
		hdr := http.Header{}
		if m.IdentityEndpoint != "" && m.IdentityHeader != "" {
			base, what = m.IdentityEndpoint, "App Service identity token request"
			q.Set("api-version", "2019-08-01")
			if m.ClientID != "" {
				q.Set("client_id", m.ClientID)
			}
			hdr.Set("X-IDENTITY-HEADER", m.IdentityHeader)
			hint = "Check that a managed identity is turned on for the app and has a FHIR data role on the service"
		} else {
			base, what = m.IMDSURL, "managed identity token request"
			if base == "" {
				base = DefaultIMDSURL
			}
			q.Set("api-version", "2018-02-01")
			if m.ClientID != "" {
				q.Set("client_id", m.ClientID)
			}
			hdr.Set("Metadata", "true")
			hint = "IMDS is only reachable from inside Azure. Check that a managed identity is attached and has a FHIR data role on the service; elsewhere, use client credentials"
		}
		sep := "?"
		if strings.Contains(base, "?") {
			sep = "&"
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+sep+q.Encode(), nil)
		if err != nil {
			return "", time.Time{}, fmt.Errorf("azure: %s: %w", what, err)
		}
		req.Header = hdr
		hc := m.HTTP
		if hc == nil {
			hc = &http.Client{Timeout: 10 * time.Second}
		}
		return doToken(hc, req, now(), what, hint)
	})
}
