// Package netcfg builds the HTTP client fhirctl uses to reach FHIR servers:
// proxies, custom CA bundles, mutual TLS, a TLS floor and an explicit,
// logged insecure mode for test labs. It uses only the standard library.
package netcfg

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// ForbidInsecureEnv names the variable that, set to "1", makes Insecure an error.
const ForbidInsecureEnv = "FHIRCTL_FORBID_INSECURE"

// InsecureWarning is the text passed to Logf when certificate checks are off.
const InsecureWarning = "WARNING: TLS certificate verification is OFF (insecure mode). " +
	"Anyone on the network path can read and change this traffic, including patient data. " +
	"Use this only in a test lab, never with real data."

// MinIdlePerHost is the floor for MaxIdleConnsPerHost, sized for parallel bulk work.
const MinIdlePerHost = 64

// Config describes how to reach a server. The zero value is usable: TLS 1.2
// or later, the system CA pool and proxies from the environment.
type Config struct {
	// Proxy is an explicit proxy URL. When empty, HTTPS_PROXY, HTTP_PROXY and
	// NO_PROXY (or their lower-case forms) are used.
	Proxy string
	// CAFile is a PEM bundle of extra trusted CAs, added to the system pool.
	CAFile string
	// CAReplace makes CAFile the only trusted pool instead of adding to the system pool.
	CAReplace bool
	// PinnedCA marks CAFile as a pin: it becomes the only trusted pool, is
	// never merged with the system pool, and insecure mode is refused. When
	// CASHA256 is set, the hex SHA-256 of the bytes read must equal it, so a
	// file swapped after the config was signed is refused.
	PinnedCA bool
	CASHA256 string
	// SPKIPins are hex SHA-256 values of the server leaf's public key. With
	// pins, every handshake (resumed ones too) must present a leaf whose key
	// matches one. With pins and no CAFile, Go's chain check is replaced by
	// the pin check alone: key, host name and validity dates.
	SPKIPins []string
	// ClientCert and ClientKey are PEM files for mutual TLS. Set both or neither.
	ClientCert, ClientKey string
	// MinTLS is "1.2" (the default) or "1.3".
	MinTLS string
	// Insecure skips certificate checks. It needs Logf and is refused when
	// FHIRCTL_FORBID_INSECURE=1.
	Insecure bool
	// Logf receives warnings. It is required when Insecure is set.
	Logf func(format string, args ...any)
	// Getenv reads environment variables. Nil means os.Getenv. Tests inject it.
	Getenv func(string) string

	// Timeouts. Zero means the default in parentheses.
	DialTimeout           time.Duration // 30s
	TLSHandshakeTimeout   time.Duration // 15s
	ResponseHeaderTimeout time.Duration // 120s; bulk servers can be slow to start a response
	IdleConnTimeout       time.Duration // 90s
	// MaxIdleConnsPerHost is raised to at least MinIdlePerHost.
	MaxIdleConnsPerHost int
}

// NewClient builds an *http.Client from cfg. It sets no overall Timeout,
// because bulk downloads can run for a long time; use request contexts.
func NewClient(cfg Config) (*http.Client, error) {
	tr, err := NewTransport(cfg)
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: tr}, nil
}

// NewTransport builds the *http.Transport behind NewClient.
func NewTransport(cfg Config) (*http.Transport, error) {
	getenv := cfg.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	tlsCfg, err := tlsConfig(cfg, getenv)
	if err != nil {
		return nil, err
	}
	proxy, err := proxyFunc(cfg.Proxy, getenv)
	if err != nil {
		return nil, err
	}
	idle := max(cfg.MaxIdleConnsPerHost, MinIdlePerHost)
	dialer := &net.Dialer{Timeout: or(cfg.DialTimeout, 30*time.Second), KeepAlive: 30 * time.Second}
	return &http.Transport{
		Proxy:                 proxy,
		DialContext:           dialer.DialContext,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true, // needed because TLSClientConfig is custom
		TLSHandshakeTimeout:   or(cfg.TLSHandshakeTimeout, 15*time.Second),
		ResponseHeaderTimeout: or(cfg.ResponseHeaderTimeout, 120*time.Second),
		IdleConnTimeout:       or(cfg.IdleConnTimeout, 90*time.Second),
		ExpectContinueTimeout: time.Second,
		MaxIdleConns:          idle * 4,
		MaxIdleConnsPerHost:   idle,
	}, nil
}

func or(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// TLSConfig builds the TLS settings NewTransport uses, for callers that dial
// TLS themselves.
func TLSConfig(cfg Config) (*tls.Config, error) {
	getenv := cfg.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	return tlsConfig(cfg, getenv)
}

func tlsConfig(cfg Config, getenv func(string) string) (*tls.Config, error) {
	tc := &tls.Config{}
	if (cfg.PinnedCA || len(cfg.SPKIPins) > 0) && cfg.Insecure {
		return nil, errors.New("a pinned server cannot use insecure mode; certificate checks stay on")
	}
	if cfg.PinnedCA && cfg.CAFile == "" {
		return nil, errors.New("a pinned CA needs a CA bundle file")
	}
	switch cfg.MinTLS {
	case "", "1.2":
		tc.MinVersion = tls.VersionTLS12
	case "1.3":
		tc.MinVersion = tls.VersionTLS13
	default:
		return nil, fmt.Errorf("minimum TLS version %q is not supported: use 1.2 or 1.3", cfg.MinTLS)
	}

	if cfg.Insecure {
		// This check only stops this process from turning checks off. It does
		// not stop someone who can also unset the variable.
		if getenv(ForbidInsecureEnv) == "1" {
			return nil, fmt.Errorf("insecure mode is refused because %s=1 is set on this machine. Trust the server's CA with the CA bundle option instead", ForbidInsecureEnv)
		}
		if cfg.Logf == nil {
			return nil, errors.New("insecure mode needs a logger so the warning is recorded; none was given")
		}
		cfg.Logf("%s", InsecureWarning)
		tc.InsecureSkipVerify = true //nolint:gosec // explicit, logged, test labs only
	}

	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA bundle: %w. Check the path and file permissions", err)
		}
		if cfg.CASHA256 != "" {
			h := sha256.Sum256(pem)
			if hex.EncodeToString(h[:]) != strings.ToLower(cfg.CASHA256) {
				return nil, fmt.Errorf("CA bundle %s does not match the pinned SHA-256 in the config. Put back the pinned file, or sign a config with the new hash", cfg.CAFile)
			}
		}
		pool := x509.NewCertPool()
		if !cfg.CAReplace && !cfg.PinnedCA {
			if sys, err := x509.SystemCertPool(); err == nil {
				pool = sys
			}
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("CA bundle %s has no valid PEM certificates. It must contain one or more BEGIN CERTIFICATE blocks", cfg.CAFile)
		}
		tc.RootCAs = pool
	} else if cfg.CAReplace {
		return nil, errors.New("replacing the CA pool needs a CA bundle file")
	}

	if (cfg.ClientCert == "") != (cfg.ClientKey == "") {
		return nil, errors.New("mutual TLS needs both a client certificate file and a client key file")
	}
	if cfg.ClientCert != "" {
		pair, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("load client certificate %s and key %s: %w. Both must be PEM files and the key must match the certificate", cfg.ClientCert, cfg.ClientKey, err)
		}
		tc.Certificates = []tls.Certificate{pair}
	}
	if len(cfg.SPKIPins) > 0 {
		if err := pinSPKI(tc, cfg.SPKIPins, cfg.CAFile == ""); err != nil {
			return nil, err
		}
	}
	return tc, nil
}

// pinSPKI adds the leaf key pin. VerifyConnection runs on every handshake,
// resumed ones included, and the client keeps no session cache. When
// replaceChain is set (pins and no CA file), Go's own chain check is turned
// off here and the pin check does the whole job.
func pinSPKI(tc *tls.Config, pins []string, replaceChain bool) error {
	want := map[string]bool{}
	for _, p := range pins {
		b, err := hex.DecodeString(p)
		if err != nil || len(b) != sha256.Size {
			return fmt.Errorf("SPKI pin %q is not a hex SHA-256 value", p)
		}
		want[hex.EncodeToString(b)] = true
	}
	tc.ClientSessionCache = nil
	tc.InsecureSkipVerify = replaceChain //nolint:gosec // replaced by the pin check below, never by the user-facing option
	tc.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("the server sent no certificate")
		}
		leaf := cs.PeerCertificates[0]
		h := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if !want[hex.EncodeToString(h[:])] {
			return errors.New("the server certificate's key does not match the pinned SPKI")
		}
		if replaceChain {
			if cs.ServerName == "" {
				// Go sends no server name for an IP address, so the name
				// cannot be checked here. Fail closed.
				return errors.New("a server pinned by SPKI alone must be reached by host name, not IP address, so its name can be checked")
			}
			if err := leaf.VerifyHostname(cs.ServerName); err != nil {
				return err
			}
			if now := time.Now(); now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
				return errors.New("the pinned server certificate is outside its validity dates")
			}
		}
		return nil
	}
	return nil
}

// proxyFunc reads the environment through getenv instead of using
// http.ProxyFromEnvironment, which caches the process environment once and
// cannot be tested in parallel.
func proxyFunc(explicit string, getenv func(string) string) (func(*http.Request) (*url.URL, error), error) {
	if explicit != "" {
		u, err := parseProxy(explicit)
		if err != nil {
			return nil, err
		}
		return http.ProxyURL(u), nil
	}
	env := func(k string) string {
		if v := getenv(k); v != "" {
			return v
		}
		return getenv(strings.ToLower(k))
	}
	var httpsP, httpP *url.URL
	var err error
	if v := env("HTTPS_PROXY"); v != "" {
		if httpsP, err = parseProxy(v); err != nil {
			return nil, fmt.Errorf("HTTPS_PROXY: %w", err)
		}
	}
	if v := env("HTTP_PROXY"); v != "" {
		if httpP, err = parseProxy(v); err != nil {
			return nil, fmt.Errorf("HTTP_PROXY: %w", err)
		}
	}
	noProxy := env("NO_PROXY")
	return func(r *http.Request) (*url.URL, error) {
		p := httpP
		if r.URL.Scheme == "https" {
			p = httpsP
		}
		if p == nil || bypass(noProxy, r.URL) {
			return nil, nil
		}
		return p, nil
	}, nil
}

func parseProxy(s string) (*url.URL, error) {
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("proxy %q is not a valid URL. Use a form like http://proxy.hospital.local:3128", s)
	}
	switch u.Scheme {
	case "http", "https", "socks5":
	default:
		return nil, fmt.Errorf("proxy scheme %q is not supported: use http, https or socks5", u.Scheme)
	}
	return u, nil
}

// bypass reports whether NO_PROXY matches the request host. Entries are
// comma-separated: "*" matches all; "host" matches the host and its
// subdomains; ".domain" matches the domain and subdomains; "host:port" also
// needs the port; an IP or CIDR matches addresses. It does not resolve names,
// so an IP entry does not match a host name that resolves to that IP.
func bypass(noProxy string, u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}
	ip := net.ParseIP(host)
	for _, e := range strings.Split(noProxy, ",") {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if e == "*" {
			return true
		}
		if _, cidr, err := net.ParseCIDR(e); err == nil {
			if ip != nil && cidr.Contains(ip) {
				return true
			}
			continue
		}
		if h, p, err := net.SplitHostPort(e); err == nil {
			if p != port {
				continue
			}
			e = h
		}
		if ip != nil {
			if eip := net.ParseIP(e); eip != nil && eip.Equal(ip) {
				return true
			}
			continue
		}
		e = strings.TrimPrefix(e, "*")
		if strings.HasPrefix(e, ".") {
			if strings.HasSuffix(host, e) || host == e[1:] {
				return true
			}
			continue
		}
		if host == e || strings.HasSuffix(host, "."+e) {
			return true
		}
	}
	return false
}
