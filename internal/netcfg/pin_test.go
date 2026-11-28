package netcfg

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// A pinned CA is the only trusted pool: never merged with the system pool.
func TestPinnedCAOnly(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	h := sha256.Sum256(p.caPEM)
	tc, err := TLSConfig(Config{CAFile: p.caFile, PinnedCA: true, CASHA256: hex.EncodeToString(h[:]), Getenv: noEnv})
	if err != nil {
		t.Fatal(err)
	}
	if !tc.RootCAs.Equal(p.caPool) {
		t.Fatal("the pinned pool holds more than the pinned CA")
	}
	s := tlsServer(t, p, nil)
	if _, err := get(t, mustClient(t, Config{CAFile: p.caFile, PinnedCA: true}), s.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := get(t, mustClient(t, Config{CAFile: p.otherCAFile, PinnedCA: true}), s.URL); err == nil {
		t.Fatal("a server from another CA passed the pin")
	}
	for name, cfg := range map[string]Config{
		"hash mismatch": {CAFile: p.caFile, PinnedCA: true, CASHA256: strings.Repeat("0", 64)},
		"insecure":      {CAFile: p.caFile, PinnedCA: true, Insecure: true, Logf: t.Logf},
		"no file":       {PinnedCA: true},
		"bad spki":      {SPKIPins: []string{"zz"}},
		"spki insecure": {SPKIPins: []string{strings.Repeat("0", 64)}, Insecure: true, Logf: t.Logf},
	} {
		cfg.Getenv = noEnv
		if _, err := TLSConfig(cfg); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func spkiOf(t *testing.T, c tls.Certificate) string {
	t.Helper()
	x, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(x.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(h[:])
}

func TestSPKIPin(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	s := tlsServer(t, p, nil)
	pin := spkiOf(t, p.server)
	// Pin alone: Go's chain check is replaced, so the private CA needs no pool.
	byName := strings.Replace(s.URL, "127.0.0.1", "localhost", 1)
	if _, err := get(t, mustClient(t, Config{SPKIPins: []string{pin}}), byName); err != nil {
		t.Fatal(err)
	}
	// By IP address the name cannot be checked, so it fails closed.
	if _, err := get(t, mustClient(t, Config{SPKIPins: []string{pin}}), s.URL); err == nil || !strings.Contains(err.Error(), "not IP address") {
		t.Fatalf("want IP refusal, got %v", err)
	}
	// Pin with CA: both checks run.
	if _, err := get(t, mustClient(t, Config{CAFile: p.caFile, PinnedCA: true, SPKIPins: []string{pin}}), s.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := get(t, mustClient(t, Config{SPKIPins: []string{strings.Repeat("ab", 32)}}), byName); err == nil || !strings.Contains(err.Error(), "pinned SPKI") {
		t.Fatalf("want pin error, got %v", err)
	}
	// Wrong host name under a pin alone.
	tc, _ := TLSConfig(Config{SPKIPins: []string{pin}, Getenv: noEnv})
	x, _ := x509.ParseCertificate(p.server.Certificate[0])
	if err := tc.VerifyConnection(tls.ConnectionState{ServerName: "wrong.example", PeerCertificates: []*x509.Certificate{x}}); err == nil {
		t.Fatal("host name not checked")
	}
	if err := tc.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Fatal("no certificate accepted")
	}
	old := *x
	old.NotAfter = time.Now().Add(-time.Hour)
	name := "127.0.0.1"
	if len(x.DNSNames) > 0 {
		name = x.DNSNames[0]
	}
	if err := tc.VerifyConnection(tls.ConnectionState{ServerName: name, PeerCertificates: []*x509.Certificate{&old}}); err == nil || !strings.Contains(err.Error(), "validity") {
		t.Fatalf("dates not checked: %v", err)
	}
}
