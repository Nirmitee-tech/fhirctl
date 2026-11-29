package fhirtest

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"testing"
)

// The key PEM and the SPKI pin match the certificate the server presents.
func TestServerKeyAndPin(t *testing.T) {
	t.Parallel()
	s := NewWith(Options{TLS: true})
	defer s.Close()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(s.CAPEM())
	c, err := tls.Dial("tcp", s.Listener.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	leaf := c.ConnectionState().PeerCertificates[0]
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if got := s.ServerSPKISHA256(); got != hex.EncodeToString(sum[:]) {
		t.Fatalf("pin %s", got)
	}
	if _, err := tls.X509KeyPair(pemCert(leaf.Raw), s.ServerKeyPEM()); err != nil {
		t.Fatalf("key does not match the certificate: %v", err)
	}
	plain := New()
	defer plain.Close()
	if plain.ServerKeyPEM() != nil || plain.ServerSPKISHA256() != "" {
		t.Fatal("plain http server returned key material")
	}
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
