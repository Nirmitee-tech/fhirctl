package fhirtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"time"
)

// testCA is a CA made for one server. It signs the server certificate and,
// separately, client certificates. Nothing is written to disk.
type testCA struct {
	cert       *x509.Certificate
	key        *ecdsa.PrivateKey
	server     tls.Certificate
	client     tls.Certificate
	clientPool *x509.CertPool
}

func newTestCA() (*testCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fhirtest CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	ca := &testCA{cert: cert, key: key, clientPool: x509.NewCertPool()}
	ca.clientPool.AddCert(cert)
	if ca.server, err = ca.issue(2, x509.ExtKeyUsageServerAuth); err != nil {
		return nil, err
	}
	if ca.client, err = ca.issue(3, x509.ExtKeyUsageClientAuth); err != nil {
		return nil, err
	}
	return ca, nil
}

func (ca *testCA) issue(serial int64, usage x509.ExtKeyUsage) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "fhirtest"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// CAPEM returns the PEM of the CA that signed this server's certificate, for
// pinning in a test config. It is nil for a plain http server.
func (s *Server) CAPEM() []byte {
	if s.ca == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.ca.cert.Raw})
}

// ClientCertificate returns a client certificate the server accepts when it
// was started with Options.ClientCert. It is empty for a plain http server.
func (s *Server) ClientCertificate() tls.Certificate {
	if s.ca == nil {
		return tls.Certificate{}
	}
	return s.ca.client
}

// Client returns an HTTP client for this server. Over TLS it trusts only this
// server's CA and sends no client certificate.
func (s *Server) Client() *http.Client {
	if s.ca == nil {
		return s.Server.Client()
	}
	pool := x509.NewCertPool()
	pool.AddCert(s.ca.cert)
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
}

// ServerKeyPEM returns the PEM of the server certificate's private key, for a
// trial that must name the upstream's key file on disk. It is nil for a plain
// http server.
func (s *Server) ServerKeyPEM() []byte {
	if s.ca == nil {
		return nil
	}
	der, err := x509.MarshalPKCS8PrivateKey(s.ca.server.PrivateKey)
	if err != nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// ServerSPKISHA256 returns the hex SHA-256 of the server certificate's public
// key (its SPKI), the value an spki_sha256 pin holds. It is "" for plain http.
func (s *Server) ServerSPKISHA256() string {
	if s.ca == nil {
		return ""
	}
	c, err := x509.ParseCertificate(s.ca.server.Certificate[0])
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}
