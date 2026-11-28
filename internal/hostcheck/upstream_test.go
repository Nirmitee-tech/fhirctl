package hostcheck

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

func probeS(p *pki) *Settings {
	return &Settings{Upstream: Upstream{Reach: "authenticated", BaseURL: "https://" + upHost + "/fhir", TLS: UpstreamTLS{CAFile: p.caFile, CASHA256: p.caSHA}}}
}

func readOS(name string) ([]byte, error) { return osReadFile(name) }

// T91 and T95: the closed-upstream probe against real TLS servers on
// loopback, reached under the upstream's name.
func TestProbeStatuses(t *testing.T) {
	t.Parallel()
	p := newPKI(t, "probe")
	ctx := context.Background()
	cases := map[string]struct {
		h    http.HandlerFunc
		want string // "" means closed
	}{
		"401": {status(401), ""},
		"403": {status(403), ""},
		"200": {status(200), "status 200"},
		"404": {status(404), "status 404"},
		"redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/login", http.StatusFound)
		}, "status 302"},
		"Patient 401, Observation 200": {func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/Patient") {
				w.WriteHeader(401)
			}
		}, "/fhir/Observation?_count=1 answered a request with no credentials (status 200)"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var sawAuth bool
			dial := upstream(t, p, tls0, func(w http.ResponseWriter, r *http.Request) {
				sawAuth = sawAuth || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.URL.Query().Get("_count") != "1"
				tc.h(w, r)
			})
			s := probeS(p)
			s.Upstream.ProbeTypes = []string{"Patient", "Observation"}
			probs, _, forms := probeUpstream(ctx, s, readOS, dial)
			if sawAuth {
				t.Fatal("the probe sent credentials or no _count")
			}
			if tc.want == "" && (len(probs) != 0 || len(forms) != 2) || tc.want != "" && !strings.Contains(strings.Join(probs, "|"), tc.want) {
				t.Fatalf("want %q, got %q %q", tc.want, probs, forms)
			}
		})
	}
}

// T95: a certificate that does not match the pin, and one from a CA that is
// not the pinned one, both fail. An SPKI pin passes.
func TestProbePins(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p, other := newPKI(t, "pin"), newPKI(t, "other")
	dial := upstream(t, p, tls0, status(401))
	s := probeS(other)
	if probs, _, _ := probeUpstream(ctx, s, readOS, dial); len(probs) != 1 || !strings.Contains(probs[0], "could not finish") {
		t.Fatal(probs)
	}
	s = probeS(p)
	s.Upstream.TLS = UpstreamTLS{SPKISHA256: []string{p.spki}}
	if probs, _, _ := probeUpstream(ctx, s, readOS, dial); len(probs) != 0 {
		t.Fatal(probs)
	}
	// By IP address (Linux on-host form): the probe checks the name it dialled.
	s.Upstream.BaseURL = "https://127.0.0.1:8443/fhir"
	if probs, _, _ := probeUpstream(ctx, s, readOS, dial); len(probs) != 0 {
		t.Fatal(probs)
	}
	s.Upstream.BaseURL = "https://10.0.0.9/fhir"
	if probs, _, _ := probeUpstream(ctx, s, readOS, dial); len(probs) != 1 || !strings.Contains(probs[0], "10.0.0.9") {
		t.Fatal(probs)
	}
	s = probeS(p)
	s.Upstream.TLS = UpstreamTLS{SPKISHA256: []string{other.spki}}
	if probs, _, _ := probeUpstream(ctx, s, readOS, dial); len(probs) != 1 || !strings.Contains(probs[0], "pinned SPKI") {
		t.Fatal(probs)
	}
	s.Upstream.TLS = UpstreamTLS{CAFile: p.caFile, CASHA256: other.caSHA}
	if probs, _, _ := probeUpstream(ctx, s, readOS, dial); len(probs) != 1 || !strings.Contains(probs[0], "does not match the pinned SHA-256") {
		t.Fatal(probs)
	}
}

// T91 and T98: the mutual TLS forms.
func TestProbeMTLS(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newPKI(t, "mtls")
	mtls := func() *Settings {
		s := probeS(p)
		s.Upstream.TLS.ClientCert, s.Upstream.TLS.ClientKey = p.clientCrt, p.clientKey
		return s
	}
	// A server that trusts only its own CA refuses both handshakes: closed.
	dial := upstream(t, p, tls.RequireAndVerifyClientCert, status(200))
	probs, warns, forms := probeUpstream(ctx, mtls(), readOS, dial)
	if len(probs) != 0 || len(warns) != 0 || strings.Join(forms, ",") != "Patient: closed-by-mtls-handshake,Patient: throwaway-refused-by-handshake" {
		t.Fatal(probs, warns, forms)
	}
	// The same with the client CA configured, so the throwaway issuer copies it.
	s := mtls()
	s.Upstream.TLS.ClientCAFile = p.caFile
	if probs, _, _ := probeUpstream(ctx, s, readOS, dial); len(probs) != 0 {
		t.Fatal(probs)
	}
	// A server that accepts any certificate and serves: open, named.
	dial = upstream(t, p, tls.RequireAnyClientCert, status(200))
	if probs, _, _ := probeUpstream(ctx, mtls(), readOS, dial); len(probs) != 1 || !strings.Contains(probs[0], "unknown issuer and served") {
		t.Fatal(probs)
	}
	// Accepts any certificate at TLS, refuses the request: passes with a warning.
	dial = upstream(t, p, tls.RequestClientCert, func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(401)
	})
	probs, warns, _ = probeUpstream(ctx, mtls(), readOS, dial)
	if len(probs) != 0 || len(warns) != 1 || !strings.Contains(warns[0], "check that it does not grant access by certificate name") {
		t.Fatal(probs, warns)
	}
	// nginx form: 400 with its page for a missing or bad certificate.
	dial = upstream(t, p, tls.RequestClientCert, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			io.WriteString(w, "<html><center>The SSL certificate error</center></html>")
			return
		}
		io.WriteString(w, "<html><center>No required SSL certificate was sent</center></html>")
	})
	if probs, _, forms := probeUpstream(ctx, mtls(), readOS, dial); len(probs) != 0 || !strings.Contains(strings.Join(forms, ","), "closed-by-400") {
		t.Fatal(probs, forms)
	}
	// The nginx text inside FHIR JSON does not count.
	dial = upstream(t, p, tls.RequestClientCert, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		io.WriteString(w, `{"resourceType":"OperationOutcome","text":"No required SSL certificate was sent"}`)
	})
	if probs, _, _ := probeUpstream(ctx, mtls(), readOS, dial); len(probs) != 1 {
		t.Fatal(probs)
	}
	// Without mTLS configured, the nginx page is a failure.
	if probs, _, _ := probeUpstream(ctx, probeS(p), readOS, dial); len(probs) != 1 {
		t.Fatal(probs)
	}
	// A broken client certificate path.
	s = mtls()
	s.Upstream.TLS.ClientCert = p.caFile + ".missing"
	if probs, _, _ := probeUpstream(ctx, s, readOS, dial); len(probs) != 1 {
		t.Fatal(probs)
	}
}

func TestThrowawayCertCopiesFields(t *testing.T) {
	t.Parallel()
	p := newPKI(t, "copy")
	c, err := throwawayCert(readOS, p.clientCrt, p.caFile)
	if err != nil {
		t.Fatal(err)
	}
	real, _ := firstCert(mustRead(t, p.clientCrt))
	leaf, _ := firstCertDER(c.Certificate[0])
	if leaf.Subject.String() != real.Subject.String() || leaf.Issuer.String() != real.Issuer.String() || leaf.SerialNumber.Cmp(real.SerialNumber) != 0 ||
		string(leaf.RawSubjectPublicKeyInfo) == string(real.RawSubjectPublicKeyInfo) {
		t.Fatal("fields not copied, or the key was")
	}
	if _, err := throwawayCert(readOS, p.clientCrt, p.clientCrt+".none"); err == nil {
		t.Fatal("want error")
	}
	if _, err := throwawayCert(readOS, p.clientKey, ""); err == nil {
		t.Fatal("a key file is not a certificate")
	}
	if _, err := throwawayCert(readOS, p.clientCrt, p.clientKey); err == nil {
		t.Fatal("want error")
	}
}

// T91: a proxy that asks for a login fails with its own message; a proxy
// that tunnels passes.
func TestProbeProxy(t *testing.T) {
	t.Parallel()
	p := newPKI(t, "proxy")
	ctx := context.Background()
	up := upstream(t, p, tls0, status(401))
	proxy := func(code int) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					req, err := http.ReadRequest(bufio.NewReader(c))
					if err != nil || req.Method != http.MethodConnect {
						return
					}
					io.WriteString(c, "HTTP/1.1 "+http.StatusText(code)[:0]+itoa(code)+" x\r\n\r\n")
					if code != 200 {
						return
					}
					u, err := up(ctx, "tcp", "")
					if err != nil {
						return
					}
					defer u.Close()
					go io.Copy(u, c)
					io.Copy(c, u)
				}(c)
			}
		}()
		return "http://" + l.Addr().String()
	}
	s := probeS(p)
	s.Upstream.Proxy = proxy(407)
	if probs, _, _ := probeUpstream(ctx, s, readOS, nil); len(probs) != 1 || !strings.Contains(probs[0], "proxy asked for authentication (407)") {
		t.Fatal(probs)
	}
	s.Upstream.Proxy = proxy(502)
	if probs, _, _ := probeUpstream(ctx, s, readOS, nil); len(probs) != 1 || !strings.Contains(probs[0], "refused the tunnel") {
		t.Fatal(probs)
	}
	s.Upstream.Proxy = proxy(200)
	if probs, _, _ := probeUpstream(ctx, s, readOS, nil); len(probs) != 0 {
		t.Fatal(probs)
	}
	s.Upstream.Proxy = "::bad"
	if probs, _, _ := probeUpstream(ctx, s, readOS, nil); len(probs) != 1 {
		t.Fatal(probs)
	}
	s.Upstream.Proxy = "http://127.0.0.1:1"
	if probs, _, _ := probeUpstream(ctx, s, readOS, nil); len(probs) != 1 {
		t.Fatal(probs)
	}
}

// T95 and T66: the URL rules run before any request.
func TestURLRules(t *testing.T) {
	t.Parallel()
	mk := func(u string, tlsc UpstreamTLS) *Settings {
		return &Settings{Upstream: Upstream{Reach: "authenticated", BaseURL: u, TLS: tlsc}}
	}
	cases := []struct {
		s    *Settings
		goos string
		dev  bool
		want string
	}{
		{mk("http://localhost:8080/fhir", UpstreamTLS{}), "darwin", false, "plain http"},
		{mk("http://127.0.0.1:8080/fhir", UpstreamTLS{}), "linux", false, "plain http"},
		{mk("http://127.0.0.1:8080/fhir", UpstreamTLS{}), "linux", true, ""},
		{mk("ftp://x/fhir", UpstreamTLS{}), "linux", false, "must use https"},
		{mk("https://x/fhir", UpstreamTLS{}), "linux", false, "no pinned CA"},
		{mk("https://x/fhir", UpstreamTLS{CAFile: "/ca"}), "linux", false, "ca_sha256"},
		{mk("https://x/fhir", UpstreamTLS{SPKISHA256: []string{"a"}, ClientCert: "/c"}), "linux", false, "both client_cert and client_key"},
		{mk("https://x/fhir", UpstreamTLS{SPKISHA256: []string{"a"}}), "linux", false, ""},
		{&Settings{Upstream: Upstream{Reach: "socket"}}, "darwin", false, "refused on macOS"},
		{&Settings{Upstream: Upstream{Reach: "socket"}}, "linux", false, ""},
	}
	for i, tc := range cases {
		p, _ := urlProblems(tc.goos, tc.s, tc.dev)
		if tc.want == "" && len(p) != 0 || tc.want != "" && !strings.Contains(strings.Join(p, "|"), tc.want) {
			t.Errorf("%d: want %q, got %q", i, tc.want, p)
		}
	}
}

func TestAlertOf(t *testing.T) {
	t.Parallel()
	if alertOf(tls.AlertError(42)) != 42 || alertOf(io.EOF) != -1 || alertOf(&net.OpError{Op: "remote error", Err: io.EOF}) != -1 {
		t.Fatal("alertOf")
	}
}
