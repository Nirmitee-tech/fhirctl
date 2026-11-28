package netcfg

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// pki is a throwaway CA with one server and one client certificate.
type pki struct {
	caPEM                 []byte
	caPool                *x509.CertPool
	server                tls.Certificate
	clientCert, clientKey string // file paths
	caFile, otherCAFile   string // file paths
	dir                   string
}

func newCA(t *testing.T, name string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func leaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, serial int64, usage x509.ExtKeyUsage) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "fhirctl-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

func write(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	ca, caKey, caPEM := newCA(t, "test CA")
	_, _, otherPEM := newCA(t, "unknown CA")
	sc, sk := leaf(t, ca, caKey, 2, x509.ExtKeyUsageServerAuth)
	cc, ck := leaf(t, ca, caKey, 3, x509.ExtKeyUsageClientAuth)
	srv, err := tls.X509KeyPair(sc, sk)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	dir := t.TempDir()
	return &pki{
		caPEM:       caPEM,
		caPool:      pool,
		server:      srv,
		dir:         dir,
		caFile:      write(t, dir, "ca.pem", caPEM),
		otherCAFile: write(t, dir, "other.pem", otherPEM),
		clientCert:  write(t, dir, "client.pem", cc),
		clientKey:   write(t, dir, "client.key", ck),
	}
}

// tlsServer starts an HTTPS server with the given TLS settings.
func tlsServer(t *testing.T, p *pki, mod func(*tls.Config)) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok "+r.Proto)
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{p.server}}
	if mod != nil {
		mod(s.TLS)
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func get(t *testing.T, c *http.Client, u string) (string, error) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func noEnv(string) string { return "" }

func mustClient(t *testing.T, cfg Config) *http.Client {
	t.Helper()
	if cfg.Getenv == nil {
		cfg.Getenv = noEnv
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func TestCustomCA(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	s := tlsServer(t, p, nil)

	t.Run("trusted CA accepted", func(t *testing.T) {
		t.Parallel()
		body, err := get(t, mustClient(t, Config{CAFile: p.caFile}), s.URL)
		if err != nil || !strings.HasPrefix(body, "ok") {
			t.Fatalf("want ok, got %q %v", body, err)
		}
	})
	t.Run("replace pool still trusts CA", func(t *testing.T) {
		t.Parallel()
		if _, err := get(t, mustClient(t, Config{CAFile: p.caFile, CAReplace: true}), s.URL); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("unknown CA rejected", func(t *testing.T) {
		t.Parallel()
		_, err := get(t, mustClient(t, Config{CAFile: p.otherCAFile, CAReplace: true}), s.URL)
		if err == nil || !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("want certificate error, got %v", err)
		}
	})
	t.Run("system pool only rejects test CA", func(t *testing.T) {
		t.Parallel()
		if _, err := get(t, mustClient(t, Config{}), s.URL); err == nil {
			t.Fatal("want error with system pool only")
		}
	})
}

func TestHTTP2(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Proto)
	}))
	s.EnableHTTP2 = true
	s.TLS = &tls.Config{Certificates: []tls.Certificate{p.server}}
	s.StartTLS()
	t.Cleanup(s.Close)
	body, err := get(t, mustClient(t, Config{CAFile: p.caFile}), s.URL)
	if err != nil || body != "HTTP/2.0" {
		t.Fatalf("want HTTP/2.0, got %q %v", body, err)
	}
}

func TestMutualTLS(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	s := tlsServer(t, p, func(c *tls.Config) {
		c.ClientAuth = tls.RequireAndVerifyClientCert
		c.ClientCAs = p.caPool
	})
	t.Run("with client cert", func(t *testing.T) {
		t.Parallel()
		c := mustClient(t, Config{CAFile: p.caFile, ClientCert: p.clientCert, ClientKey: p.clientKey})
		if _, err := get(t, c, s.URL); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("without client cert", func(t *testing.T) {
		t.Parallel()
		if _, err := get(t, mustClient(t, Config{CAFile: p.caFile}), s.URL); err == nil {
			t.Fatal("want handshake failure without client certificate")
		}
	})
}

func TestMinTLS(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	old := tlsServer(t, p, func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS10
		c.MaxVersion = tls.VersionTLS11
	})
	tls12 := tlsServer(t, p, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })

	t.Run("TLS 1.1 server rejected by default", func(t *testing.T) {
		t.Parallel()
		_, err := get(t, mustClient(t, Config{CAFile: p.caFile}), old.URL)
		if err == nil || !strings.Contains(err.Error(), "version") {
			t.Fatalf("want protocol version error, got %v", err)
		}
	})
	t.Run("TLS 1.2 server accepted by default", func(t *testing.T) {
		t.Parallel()
		if _, err := get(t, mustClient(t, Config{CAFile: p.caFile, MinTLS: "1.2"}), tls12.URL); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("TLS 1.2 server rejected when 1.3 asked", func(t *testing.T) {
		t.Parallel()
		if _, err := get(t, mustClient(t, Config{CAFile: p.caFile, MinTLS: "1.3"}), tls12.URL); err == nil {
			t.Fatal("want rejection of TLS 1.2 server under MinTLS 1.3")
		}
	})
	t.Run("bad version", func(t *testing.T) {
		t.Parallel()
		_, err := NewClient(Config{MinTLS: "1.1", Getenv: noEnv})
		if err == nil || !strings.Contains(err.Error(), "use 1.2 or 1.3") {
			t.Fatalf("got %v", err)
		}
	})
}

type logRec struct {
	mu   sync.Mutex
	msgs []string
}

func (l *logRec) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.msgs = append(l.msgs, strings.TrimSpace(fmt.Sprintf(f, a...)))
}

func TestInsecure(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	s := tlsServer(t, p, nil)

	t.Run("works and warns", func(t *testing.T) {
		t.Parallel()
		var l logRec
		c := mustClient(t, Config{Insecure: true, Logf: l.logf})
		if _, err := get(t, c, s.URL); err != nil {
			t.Fatal(err)
		}
		if len(l.msgs) != 1 || l.msgs[0] != InsecureWarning {
			t.Fatalf("want one warning, got %q", l.msgs)
		}
	})
	t.Run("refused under FHIRCTL_FORBID_INSECURE", func(t *testing.T) {
		t.Parallel()
		var l logRec
		env := func(k string) string {
			if k == ForbidInsecureEnv {
				return "1"
			}
			return ""
		}
		_, err := NewClient(Config{Insecure: true, Logf: l.logf, Getenv: env})
		if err == nil || !strings.Contains(err.Error(), ForbidInsecureEnv) {
			t.Fatalf("want refusal, got %v", err)
		}
		if len(l.msgs) != 0 {
			t.Fatalf("refused run must not log the warning, got %q", l.msgs)
		}
	})
	t.Run("needs logger", func(t *testing.T) {
		t.Parallel()
		_, err := NewClient(Config{Insecure: true, Getenv: noEnv})
		if err == nil || !strings.Contains(err.Error(), "logger") {
			t.Fatalf("got %v", err)
		}
	})
}

// fakeProxy records the absolute request URLs it is asked to forward.
func fakeProxy(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.String())
		mu.Unlock()
		io.WriteString(w, "via proxy")
	}))
	t.Cleanup(s.Close)
	return s, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), seen...) }
}

func TestProxy(t *testing.T) {
	t.Parallel()
	const target = "http://fhir.hospital.test/Patient?_count=1"

	t.Run("explicit", func(t *testing.T) {
		t.Parallel()
		px, seen := fakeProxy(t)
		body, err := get(t, mustClient(t, Config{Proxy: px.URL}), target)
		if err != nil || body != "via proxy" {
			t.Fatalf("got %q %v", body, err)
		}
		if s := seen(); len(s) != 1 || s[0] != target {
			t.Fatalf("proxy saw %q", s)
		}
	})
	t.Run("from HTTP_PROXY env", func(t *testing.T) {
		t.Parallel()
		px, seen := fakeProxy(t)
		env := map[string]string{"http_proxy": strings.TrimPrefix(px.URL, "http://")}
		c := mustClient(t, Config{Getenv: func(k string) string { return env[k] }})
		if body, err := get(t, c, target); err != nil || body != "via proxy" {
			t.Fatalf("got %q %v", body, err)
		}
		if len(seen()) != 1 {
			t.Fatal("proxy did not see the request")
		}
	})
	t.Run("env selection and NO_PROXY", func(t *testing.T) {
		t.Parallel()
		env := map[string]string{
			"HTTPS_PROXY": "http://secure-proxy:3128",
			"HTTP_PROXY":  "http://plain-proxy:3128",
			"NO_PROXY":    "internal.test, .corp.test,10.0.0.0/8,192.168.1.5,ehr.test:8443",
		}
		f, err := proxyFunc("", func(k string) string { return env[k] })
		if err != nil {
			t.Fatal(err)
		}
		cases := map[string]string{
			"https://fhir.example.com/":      "secure-proxy:3128",
			"http://fhir.example.com/":       "plain-proxy:3128",
			"https://internal.test/":         "",
			"https://a.internal.test/":       "",
			"https://corp.test/":             "",
			"https://x.corp.test/":           "",
			"https://10.1.2.3/":              "",
			"https://192.168.1.5/":           "",
			"https://192.168.1.6/":           "secure-proxy:3128",
			"https://ehr.test:8443/":         "",
			"https://ehr.test/":              "secure-proxy:3128",
			"https://notinternal.test/":      "secure-proxy:3128",
			"http://plain.example.com:8080/": "plain-proxy:3128",
		}
		for u, want := range cases {
			pu, _ := url.Parse(u)
			got, err := f(&http.Request{URL: pu})
			if err != nil {
				t.Fatal(err)
			}
			host := ""
			if got != nil {
				host = got.Host
			}
			if host != want {
				t.Errorf("%s: proxy %q, want %q", u, host, want)
			}
		}
	})
	t.Run("NO_PROXY star", func(t *testing.T) {
		t.Parallel()
		env := map[string]string{"HTTPS_PROXY": "http://p:1", "NO_PROXY": "*"}
		f, _ := proxyFunc("", func(k string) string { return env[k] })
		u, _ := url.Parse("https://anything.test/")
		if got, _ := f(&http.Request{URL: u}); got != nil {
			t.Fatalf("want direct, got %v", got)
		}
	})
	t.Run("no proxy configured", func(t *testing.T) {
		t.Parallel()
		f, _ := proxyFunc("", noEnv)
		u, _ := url.Parse("https://anything.test/")
		if got, _ := f(&http.Request{URL: u}); got != nil {
			t.Fatalf("want direct, got %v", got)
		}
	})
	t.Run("bad proxy values", func(t *testing.T) {
		t.Parallel()
		for _, cfg := range []Config{
			{Proxy: "ftp://proxy:21", Getenv: noEnv},
			{Proxy: "http://", Getenv: noEnv},
			{Getenv: func(k string) string {
				if k == "HTTPS_PROXY" {
					return "http://%zz"
				}
				return ""
			}},
			{Getenv: func(k string) string {
				if k == "HTTP_PROXY" {
					return "gopher://x"
				}
				return ""
			}},
		} {
			if _, err := NewClient(cfg); err == nil || !strings.Contains(err.Error(), "proxy") {
				t.Errorf("%+v: want proxy error, got %v", cfg.Proxy, err)
			}
		}
	})
}

func TestFileErrors(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	junk := write(t, p.dir, "junk.pem", []byte("this is not a certificate\n"))
	missing := filepath.Join(p.dir, "nope.pem")
	cases := []struct {
		name string
		cfg  Config
		want string
	}{
		{"missing CA", Config{CAFile: missing}, "read CA bundle"},
		{"bad CA PEM", Config{CAFile: junk}, "no valid PEM certificates"},
		{"replace without file", Config{CAReplace: true}, "needs a CA bundle file"},
		{"cert without key", Config{ClientCert: p.clientCert}, "both a client certificate"},
		{"key without cert", Config{ClientKey: p.clientKey}, "both a client certificate"},
		{"missing client cert", Config{ClientCert: missing, ClientKey: p.clientKey}, "load client certificate"},
		{"bad client PEM", Config{ClientCert: junk, ClientKey: p.clientKey}, "must be PEM files"},
		{"wrong key", Config{ClientCert: p.clientCert, ClientKey: junk}, "load client certificate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.cfg.Getenv = noEnv
			_, err := NewClient(tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestTransportDefaults(t *testing.T) {
	t.Parallel()
	tr, err := NewTransport(Config{Getenv: noEnv, MaxIdleConnsPerHost: 8})
	if err != nil {
		t.Fatal(err)
	}
	if tr.MaxIdleConnsPerHost < 64 {
		t.Errorf("MaxIdleConnsPerHost = %d, want >= 64", tr.MaxIdleConnsPerHost)
	}
	if !tr.ForceAttemptHTTP2 {
		t.Error("HTTP/2 not enabled")
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %x", tr.TLSClientConfig.MinVersion)
	}
	if tr.TLSHandshakeTimeout != 15*time.Second || tr.ResponseHeaderTimeout != 120*time.Second {
		t.Error("default timeouts not applied")
	}
	tr, _ = NewTransport(Config{Getenv: noEnv, MaxIdleConnsPerHost: 200, TLSHandshakeTimeout: time.Second})
	if tr.MaxIdleConnsPerHost != 200 || tr.TLSHandshakeTimeout != time.Second {
		t.Error("explicit values not kept")
	}
	// Nil Getenv falls back to the process environment without failing.
	if _, err := NewClient(Config{}); err != nil {
		t.Fatal(err)
	}
}
