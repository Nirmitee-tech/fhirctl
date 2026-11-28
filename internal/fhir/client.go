// Package fhir is a small FHIR R4 REST client built for bulk work: paging,
// retries with backoff, Retry-After, OAuth client credentials and token refresh.
package fhir

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TokenSource returns an access token. force asks for a new one.
type TokenSource interface {
	Token(ctx context.Context, force bool) (string, error)
}

// StaticToken always returns the same bearer token.
type StaticToken string

func (s StaticToken) Token(context.Context, bool) (string, error) { return string(s), nil }

// ClientCredentials gets tokens with the OAuth 2.0 client credentials grant.
type ClientCredentials struct {
	TokenURL, ClientID, ClientSecret, Scope string
	HTTP                                    *http.Client

	mu  sync.Mutex
	tok string
	exp time.Time
}

func (c *ClientCredentials) Token(ctx context.Context, force bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !force && c.tok != "" && time.Now().Before(c.exp) {
		return c.tok, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.ClientID}, "client_secret": {c.ClientSecret}}
	if c.Scope != "" {
		form.Set("scope", c.Scope)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.TokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", fmt.Errorf("token request: status %d: %s. Check the client ID, secret and scope", resp.StatusCode, b)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.AccessToken == "" {
		return "", errors.New("token response has no access_token")
	}
	if out.ExpiresIn <= 0 {
		out.ExpiresIn = 300
	}
	c.tok = out.AccessToken
	c.exp = time.Now().Add(time.Duration(out.ExpiresIn)*time.Second - 30*time.Second)
	return c.tok, nil
}

// DefaultMaxResponse is the largest response body accepted by default (256 MiB).
const DefaultMaxResponse = 256 << 20

// sameOrigin reports whether u has the same scheme and host (with port) as base.
func sameOrigin(base, u string) bool {
	b, err1 := url.Parse(base)
	x, err2 := url.Parse(u)
	return err1 == nil && err2 == nil && strings.EqualFold(b.Scheme, x.Scheme) && strings.EqualFold(b.Host, x.Host)
}

func redactQuery(u string) string {
	if x, err := url.Parse(u); err == nil {
		x.RawQuery, x.User = "", nil
		return x.String()
	}
	return "(unparseable URL)"
}

// RequestSigner signs a request just before it is sent, for example with AWS
// SigV4. body is the exact request body (nil for none). It runs on every attempt.
type RequestSigner interface {
	Sign(req *http.Request, body []byte) error
}

// Client talks to one FHIR server.
type Client struct {
	Base       string
	HTTP       *http.Client
	Auth       TokenSource   // nil means no bearer token
	Signer     RequestSigner // nil means no request signing
	MaxRetries int
	// MaxResponse caps one response body, in bytes. Zero means DefaultMaxResponse.
	MaxResponse int64
	// Sleep is replaced in tests so retries do not wait.
	Sleep func(time.Duration)
}

// New makes a client with safe defaults.
func New(base string, auth TokenSource) *Client {
	return &Client{
		Base:       strings.TrimRight(base, "/"),
		HTTP:       &http.Client{Timeout: 60 * time.Second},
		Auth:       auth,
		MaxRetries: 5,
		Sleep:      time.Sleep,
	}
}

// StatusError is a non-retryable or final server error.
type StatusError struct {
	Status  int
	Method  string
	URL     string
	Message string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s %s: status %d: %s", e.Method, e.URL, e.Status, e.Message)
}

func retryable(code int) bool { return code == 429 || code >= 500 }

func (c *Client) do(ctx context.Context, method, u string, body []byte) ([]byte, error) {
	refreshed := false
	for attempt := 0; ; attempt++ {
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, u, rd)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/fhir+json")
		if body != nil {
			req.Header.Set("Content-Type", "application/fhir+json")
		}
		if c.Auth != nil {
			tok, err := c.Auth.Token(ctx, false)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if c.Signer != nil {
			if err := c.Signer.Sign(req, body); err != nil {
				return nil, fmt.Errorf("sign request: %w", err)
			}
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			if ctx.Err() != nil || attempt >= c.MaxRetries {
				return nil, err
			}
			c.Sleep(backoff(attempt))
			continue
		}
		max := c.MaxResponse
		if max <= 0 {
			max = DefaultMaxResponse
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, max+1))
		if rerr == nil && int64(len(data)) > max {
			resp.Body.Close()
			return nil, fmt.Errorf("%s %s: response is larger than %d bytes. Use a smaller _count, or raise the limit", method, u, max)
		}
		resp.Body.Close()
		switch {
		case resp.StatusCode < 300 && rerr == nil:
			return data, nil
		case resp.StatusCode == 401 && c.Auth != nil && !refreshed:
			refreshed = true
			if _, err := c.Auth.Token(ctx, true); err != nil {
				return nil, err
			}
			continue
		case (retryable(resp.StatusCode) || rerr != nil) && attempt < c.MaxRetries:
			wait := backoff(attempt)
			if ra, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && ra >= 0 {
				wait = time.Duration(ra) * time.Second
			}
			c.Sleep(wait)
			continue
		}
		return nil, &StatusError{Status: resp.StatusCode, Method: method, URL: u, Message: outcomeText(data)}
	}
}

func backoff(attempt int) time.Duration {
	d := time.Duration(1<<min(attempt, 6)) * 200 * time.Millisecond
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1))
}

// outcomeText pulls the human message out of an OperationOutcome, or returns raw text.
func outcomeText(b []byte) string {
	var oo struct {
		Issue []struct {
			Diagnostics string `json:"diagnostics"`
			Details     struct {
				Text string `json:"text"`
			} `json:"details"`
		} `json:"issue"`
	}
	if json.Unmarshal(b, &oo) == nil && len(oo.Issue) > 0 {
		var msgs []string
		for _, i := range oo.Issue {
			if i.Diagnostics != "" {
				msgs = append(msgs, i.Diagnostics)
			} else if i.Details.Text != "" {
				msgs = append(msgs, i.Details.Text)
			}
		}
		if len(msgs) > 0 {
			return strings.Join(msgs, "; ")
		}
	}
	s := string(b)
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

// Search pages through a type search and calls fn for each resource.
func (c *Client) Search(ctx context.Context, resourceType string, params url.Values, fn func(raw json.RawMessage) error) (int, error) {
	if params == nil {
		params = url.Values{}
	}
	if params.Get("_count") == "" {
		params.Set("_count", "200")
	}
	next := c.Base + "/" + resourceType + "?" + params.Encode()
	n := 0
	for pages := 0; next != ""; pages++ {
		if pages > 1_000_000 {
			return n, errors.New("search paging did not end")
		}
		b, err := c.do(ctx, http.MethodGet, next, nil)
		if err != nil {
			return n, err
		}
		var bundle struct {
			Link []struct {
				Relation string `json:"relation"`
				URL      string `json:"url"`
			} `json:"link"`
			Entry []struct {
				Resource json.RawMessage `json:"resource"`
				Search   struct {
					Mode string `json:"mode"`
				} `json:"search"`
			} `json:"entry"`
		}
		if err := json.Unmarshal(b, &bundle); err != nil {
			return n, fmt.Errorf("search %s: response is not a Bundle: %w", resourceType, err)
		}
		for _, e := range bundle.Entry {
			if e.Search.Mode == "include" || len(e.Resource) == 0 {
				continue
			}
			if err := fn(e.Resource); err != nil {
				return n, err
			}
			n++
		}
		next = ""
		for _, l := range bundle.Link {
			if l.Relation == "next" {
				next = l.URL
			}
		}
		// The login header goes with every page request, so a next link must stay
		// on the server the user named. A server that points elsewhere is refused.
		if next != "" && !sameOrigin(c.Base, next) {
			return n, fmt.Errorf("search %s: the server's next-page link %q points to a different host than %s. Refusing to send credentials there", resourceType, redactQuery(next), c.Base)
		}
	}
	return n, nil
}

// Read gets one resource.
func (c *Client) Read(ctx context.Context, resourceType, id string) (json.RawMessage, error) {
	return c.do(ctx, http.MethodGet, c.Base+"/"+resourceType+"/"+url.PathEscape(id), nil)
}

// ErrNoID means a resource has no resourceType or id, so it cannot be written by PUT.
var ErrNoID = errors.New("resource needs resourceType and id to be written safely")

// Put creates or replaces a resource by its id. Writing the same resource twice is safe.
func (c *Client) Put(ctx context.Context, raw []byte) error {
	var h struct {
		ResourceType string `json:"resourceType"`
		ID           string `json:"id"`
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		return err
	}
	if h.ResourceType == "" || h.ID == "" {
		return ErrNoID
	}
	_, err := c.do(ctx, http.MethodPut, c.Base+"/"+h.ResourceType+"/"+url.PathEscape(h.ID), raw)
	return err
}
