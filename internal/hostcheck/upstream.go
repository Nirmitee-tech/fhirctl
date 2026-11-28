package hostcheck

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/netcfg"
)

// urlProblems is R-V41 and R-P6: outside --dev the upstream must be https
// with a pinned CA or SPKI, or reach socket (Linux only). It runs before any
// request is sent.
func urlProblems(goos string, s *Settings, dev bool) (problems, warnings []string) {
	u := s.Upstream
	if u.Reach == "socket" {
		if goos == "darwin" {
			problems = append(problems, "reach socket is refused on macOS: install cannot see the network inside the container VM. Put the upstream on another host and use reach authenticated.")
		}
		return problems, nil
	}
	pu, _ := url.Parse(u.BaseURL)
	switch pu.Scheme {
	case "http":
		if dev {
			return nil, []string{"In --dev the upstream may be readable directly by the agent user. Use only marked test data."}
		}
		return []string{fmt.Sprintf("The upstream %s uses plain http. Outside --dev the upstream must be https with a pinned CA or SPKI, because any local user can listen on a free loopback port and receive the gateway's login.", u.BaseURL)}, nil
	case "https":
	default:
		return []string{fmt.Sprintf("The upstream %s must use https.", u.BaseURL)}, nil
	}
	t := u.TLS
	if !dev && t.CAFile == "" && len(t.SPKISHA256) == 0 {
		problems = append(problems, fmt.Sprintf("The https upstream %s has no pinned CA (upstream.tls.ca_file) or SPKI (upstream.tls.spki_sha256). Pin one in the signed config.", u.BaseURL))
	}
	if t.CAFile != "" && t.CASHA256 == "" {
		problems = append(problems, "upstream.tls.ca_file needs upstream.tls.ca_sha256, the SHA-256 of the CA file, so a swapped file is refused.")
	}
	if (t.ClientCert == "") != (t.ClientKey == "") {
		problems = append(problems, "upstream.tls needs both client_cert and client_key, or neither.")
	}
	return problems, nil
}

// NetConfig is how the gateway reaches the upstream: the pinned CA only
// (never the system pool), the SPKI pins, the client certificate, and no
// proxy or setting from the environment.
func (s *Settings) NetConfig() netcfg.Config { return s.netcfg() }

func (s *Settings) netcfg() netcfg.Config {
	t := s.Upstream.TLS
	return netcfg.Config{CAFile: t.CAFile, PinnedCA: t.CAFile != "", CASHA256: t.CASHA256, SPKIPins: t.SPKISHA256,
		ClientCert: t.ClientCert, ClientKey: t.ClientKey, Getenv: func(string) string { return "" }}
}

// probeAnswer is what one probe connection saw.
type probeAnswer struct {
	Status    int
	Body      []byte
	Alert     int // TLS alert received, or -1
	Version   uint16
	PinPassed bool // the server certificate passed the pin before any alert
	Asked     bool // the server asked for a client certificate
	Handshake bool // the handshake completed
	Err       error
}

// alertOf returns the TLS alert number carried by err, or -1. Go reports a
// received alert as a *net.OpError with Op "remote error" whose Err is an
// unexported uint8 type, so the number is read by reflection.
func alertOf(err error) int {
	var ae tls.AlertError
	if errors.As(err, &ae) {
		return int(ae)
	}
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "remote error" && oe.Err != nil {
		if v := reflect.ValueOf(oe.Err); v.Kind() == reflect.Uint8 {
			return int(v.Uint())
		}
	}
	return -1
}

// errProxyAuth marks a 407 from the proxy.
var errProxyAuth = errors.New("proxy asked for authentication (407)")

// DialFunc opens a TCP connection. Tests use it to reach a local server under
// any host name; nil means a plain dialer with a 5 second limit.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func dialUpstream(ctx context.Context, dial DialFunc, proxy, addr string) (net.Conn, error) {
	if dial == nil {
		d := net.Dialer{Timeout: 5 * time.Second}
		dial = d.DialContext
	}
	if proxy == "" {
		return dial(ctx, "tcp", addr)
	}
	pu, err := url.Parse(proxy)
	if err != nil || pu.Host == "" {
		return nil, fmt.Errorf("proxy %q is not a URL", proxy)
	}
	c, err := dial(ctx, "tcp", pu.Host)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		c.Close()
		return nil, err
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		_ = c.SetDeadline(time.Time{})
		return c, nil
	case http.StatusProxyAuthRequired:
		c.Close()
		return nil, errProxyAuth
	}
	c.Close()
	return nil, fmt.Errorf("proxy %s refused the tunnel with status %d", pu.Host, resp.StatusCode)
}

// probeOnce sends one GET [base]/[type]?_count=1 with no Authorization, no
// cookies, a 5 second limit and no redirects. The client certificate, if
// any, is supplied only through GetClientCertificate, which returns it
// whatever CA names the server lists (measured with Go 1.26.5 on macOS,
// trial S11). cert nil sends an empty certificate.
func probeOnce(ctx context.Context, s *Settings, base *tls.Config, typ string, cert *tls.Certificate, dial DialFunc) probeAnswer {
	ans := probeAnswer{Alert: -1}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	u, _ := url.Parse(s.Upstream.BaseURL)
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	conn, err := dialUpstream(ctx, dial, s.Upstream.Proxy, net.JoinHostPort(host, port))
	if err != nil {
		ans.Err = err
		return ans
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	cfg := base.Clone()
	cfg.ServerName = host
	cfg.Certificates = nil
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		ans.Asked = true
		if cert == nil {
			return &tls.Certificate{}, nil
		}
		return cert, nil
	}
	inner := base.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.ServerName == "" {
			cs.ServerName = host // Go sends no server name for an IP address; we dialled host
		}
		if inner != nil {
			if err := inner(cs); err != nil {
				return err
			}
		}
		ans.PinPassed = true
		return nil
	}
	tc := tls.Client(conn, cfg)
	err = tc.HandshakeContext(ctx)
	ans.Version = tc.ConnectionState().Version
	if err != nil {
		ans.Alert, ans.Err = alertOf(err), err
		return ans
	}
	ans.Handshake = true
	path := strings.TrimRight(u.EscapedPath(), "/") + "/" + url.PathEscape(typ) + "?_count=1"
	req := "GET " + path + " HTTP/1.1\r\nHost: " + u.Host + "\r\nAccept: application/fhir+json\r\nConnection: close\r\nUser-Agent: fhirctl-probe\r\n\r\n"
	if _, err := io.WriteString(tc, req); err != nil {
		ans.Alert, ans.Err = alertOf(err), err
		return ans
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		ans.Alert, ans.Err = alertOf(err), err
		return ans
	}
	defer resp.Body.Close()
	ans.Status = resp.StatusCode
	ans.Body, _ = io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return ans
}

// nginxClosed is the nginx form of R-V53 (final): on the mTLS form only, a
// 400 whose body holds nginx's page for a missing or bad client certificate,
// and that is not FHIR JSON, counts as closed. The page texts are from
// knowledge (setup trial row S11), not measured here. It is a text match: it
// shows only that this request was refused, as a 401 or 403 does.
func nginxClosed(a probeAnswer) bool {
	if a.Status != http.StatusBadRequest {
		return false
	}
	if !bytes.Contains(a.Body, []byte("No required SSL certificate was sent")) && !bytes.Contains(a.Body, []byte("The SSL certificate error")) {
		return false
	}
	var r struct {
		ResourceType string `json:"resourceType"`
	}
	return json.Unmarshal(a.Body, &r) != nil || r.ResourceType == ""
}

func (a probeAnswer) failure(base string) string {
	if errors.Is(a.Err, errProxyAuth) {
		return "The proxy asked for authentication (407) on the upstream probe. Give the gateway a proxy that does not need a login for the upstream, or exempt the upstream."
	}
	if a.Err != nil {
		return fmt.Sprintf("The upstream probe to %s could not finish (%v). The probe passes only when the upstream refuses the request.", base, a.Err)
	}
	return fmt.Sprintf("The upstream at %s answered a request with no credentials (status %d). The agent user could read it directly. Turn on authentication in the upstream, or use reach socket on Linux (R-V53).", base, a.Status)
}

// probeUpstream is R-V53 for reach authenticated. It returns the problems,
// the warnings, and the form that passed for each type.
func probeUpstream(ctx context.Context, s *Settings, readFile func(string) ([]byte, error), dial DialFunc) (problems, warnings, forms []string) {
	base, err := netcfg.TLSConfig(s.netcfg())
	if err != nil {
		return []string{"Upstream TLS settings: " + err.Error()}, nil, nil
	}
	mtls := s.Upstream.TLS.ClientCert != ""
	var fake *tls.Certificate
	if mtls {
		fake, err = throwawayCert(readFile, s.Upstream.TLS.ClientCert, s.Upstream.TLS.ClientCAFile)
		if err != nil {
			return []string{"Could not build the throwaway client certificate for the probe: " + err.Error()}, nil, nil
		}
	}
	for _, typ := range s.probeTypes() {
		target := strings.TrimRight(s.Upstream.BaseURL, "/") + "/" + typ + "?_count=1"
		a := probeOnce(ctx, s, base, typ, nil, dial)
		switch {
		case a.Status == http.StatusUnauthorized || a.Status == http.StatusForbidden:
			forms = append(forms, typ+": refused-"+fmt.Sprint(a.Status))
		case mtls && a.PinPassed && (a.Alert == 116 || a.Alert == 42 || a.Alert == 40 && a.Version == tls.VersionTLS12):
			forms = append(forms, typ+": closed-by-mtls-handshake")
		case mtls && nginxClosed(a):
			forms = append(forms, typ+": closed-by-400")
		default:
			problems = append(problems, a.failure(target))
			continue
		}
		if !mtls {
			continue
		}
		b := probeOnce(ctx, s, base, typ, fake, dial)
		switch {
		case b.PinPassed && (b.Alert == 42 || b.Alert == 46 || b.Alert == 48 || b.Alert == 116):
			forms = append(forms, typ+": throwaway-refused-by-handshake")
		case b.Asked && b.Handshake && (b.Status == http.StatusUnauthorized || b.Status == http.StatusForbidden):
			forms = append(forms, typ+": throwaway-refused-"+fmt.Sprint(b.Status))
			warnings = append(warnings, "The upstream accepted a certificate from an unknown issuer at the TLS layer. It refused the request, but check that it does not grant access by certificate name.")
		case !b.Asked && (b.Status == http.StatusUnauthorized || b.Status == http.StatusForbidden):
			forms = append(forms, typ+": throwaway-refused-"+fmt.Sprint(b.Status))
		case nginxClosed(b):
			forms = append(forms, typ+": throwaway-closed-by-400")
		case b.Handshake && b.Err == nil && b.Status/100 == 2:
			problems = append(problems, "The upstream accepted a client certificate from an unknown issuer and served the request. Configure it to trust only the CA that issues gateway certificates, and not to grant access by certificate name alone.")
		default:
			problems = append(problems, b.failure(target)+" (throwaway client certificate)")
		}
	}
	return problems, dedupe(warnings), forms
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func firstCert(b []byte) (*x509.Certificate, error) {
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return nil, errors.New("no PEM certificate found")
		}
		if blk.Type == "CERTIFICATE" {
			return x509.ParseCertificate(blk.Bytes)
		}
	}
}

// throwawayCert makes a client certificate and key, never stored, that copy
// every text field of the configured client certificate: subject, issuer
// name, serial number, subject alternative names, key usage, extended key
// usage and authority key ID. It is signed by a second throwaway key under a
// throwaway issuer that copies the client CA's subject, serial and subject
// key ID when the CA is configured, else uses the configured issuer name. So
// only the keys, signatures and dates differ from the real certificate.
func throwawayCert(readFile func(string) ([]byte, error), certFile, caFile string) (*tls.Certificate, error) {
	b, err := readFile(certFile)
	if err != nil {
		return nil, err
	}
	real, err := firstCert(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", certFile, err)
	}
	issuerTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: real.Issuer, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: real.AuthorityKeyId,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	if caFile != "" {
		cb, err := readFile(caFile)
		if err != nil {
			return nil, err
		}
		ca, err := firstCert(cb)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", caFile, err)
		}
		issuerTpl.Subject, issuerTpl.SerialNumber, issuerTpl.SubjectKeyId = ca.Subject, ca.SerialNumber, ca.SubjectKeyId
	}
	issuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTpl, issuerTpl, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		return nil, err
	}
	issuer, _ := x509.ParseCertificate(issuerDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: real.SerialNumber, Subject: real.Subject, DNSNames: real.DNSNames,
		EmailAddresses: real.EmailAddresses, IPAddresses: real.IPAddresses, URIs: real.URIs, KeyUsage: real.KeyUsage,
		ExtKeyUsage: real.ExtKeyUsage, AuthorityKeyId: real.AuthorityKeyId,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, issuer, &leafKey.PublicKey, issuerKey)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der, issuerDER}, PrivateKey: leafKey}, nil
}
