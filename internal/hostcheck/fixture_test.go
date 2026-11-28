package hostcheck

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"io/fs"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview/osviewfake"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// Every user ID in these tests is made up and lives only in the fake OS.
const (
	agentUID   = 501
	gatewayUID = 502
	adminUID   = 503
	staffGID   = 20
	gwGID      = 502
	deployment = "0123456789abcdef0123456789abcdef"
	upHost     = "fhir.example.org"
)

// pki is a throwaway CA and a server certificate for upHost.
type pki struct {
	caPEM     []byte
	caFile    string
	caSHA     string
	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	server    tls.Certificate
	spki      string
	clientCrt string // gateway client certificate file
	clientKey string
}

func newCert(t *testing.T, tpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if parent == nil {
		parent, parentKey = tpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key, der
}

func pemOf(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func newPKI(t *testing.T, name string) *pki {
	t.Helper()
	now := time.Now()
	ca, caKey, caDER := newCert(t, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}, nil, nil)
	leaf, leafKey, leafDER := newCert(t, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: upHost},
		DNSNames: []string{upHost}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}, ca, caKey)
	_, clKey, clDER := newCert(t, &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "gateway"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}, ca, caKey)
	dir := t.TempDir()
	p := &pki{caPEM: pemOf("CERTIFICATE", caDER), caCert: ca, caKey: caKey}
	p.caFile = filepath.Join(dir, "ca.pem")
	h := sha256.Sum256(p.caPEM)
	p.caSHA = hex.EncodeToString(h[:])
	sh := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	p.spki = hex.EncodeToString(sh[:])
	p.server = tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
	kb, _ := x509.MarshalECPrivateKey(clKey)
	p.clientCrt, p.clientKey = filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key")
	for f, b := range map[string][]byte{p.caFile: p.caPEM, p.clientCrt: pemOf("CERTIFICATE", clDER), p.clientKey: pemOf("EC PRIVATE KEY", kb)} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// upstream starts a TLS server for upHost with the given client auth and
// handler. The returned dialer sends every probe connection to it.
func upstream(t *testing.T, p *pki, auth tls.ClientAuthType, h http.HandlerFunc) DialFunc {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // refused handshakes are expected here
	pool := x509.NewCertPool()
	pool.AddCert(p.caCert)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{p.server}, ClientAuth: auth, ClientCAs: pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
}

func status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}

// mkPath adds root-owned 0755 folders for every component above p.
func mkPath(f *osviewfake.OS, p string) {
	for _, c := range components(path.Dir(path.Clean(p))) {
		if _, ok := f.Files[c]; !ok {
			f.Dir(c, 0o755, 0, 0)
		}
	}
}

// lsAll gives every fake path a plain /bin/ls -led answer (no ACL) unless a
// test already set one.
func lsAll(f *osviewfake.OS) {
	for p := range f.Files {
		k := "/bin/ls -led " + p
		if _, ok := f.Cmds[k]; !ok {
			f.Cmds[k] = osview.RunResult{Stdout: []byte("-rw-r--r--  1 root  wheel  0 1 Jan 00:00 " + p + "\n")}
		}
	}
}

const sudoersBody = "root ALL=(ALL) ALL\n%admin ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n"

// host is a fake macOS host on which every check passes, with an https
// upstream on another host pinned by p's CA.
func host(t *testing.T, p *pki) (*osviewfake.OS, *Settings) {
	t.Helper()
	f := osviewfake.New()
	f.User("root", 0, 0, "/var/root").User("fhgw-agent", agentUID, staffGID, "/Users/fhgw-agent").
		User("fhgw-gateway", gatewayUID, gwGID, "/var/empty").User("apple", adminUID, staffGID, "/Users/apple")
	f.Dir("/", 0o755, 0, 0).Dir("/etc", 0o755, 0, 0).Dir("/etc/fhirctl", 0o755, 0, 0).
		File("/etc/fhirctl/policy.json", 0o644, 0, 0, "{}").
		Dir("/usr", 0o755, 0, 0).Dir("/usr/local", 0o755, 0, 0).Dir("/usr/local/bin", 0o755, 0, 0).
		File("/usr/local/bin/fhirctl", 0o755, 0, 0, "binary").
		Dir("/var", 0o755, 0, 0).Dir("/var/lib", 0o755, 0, 0).Dir("/var/lib/fhirctl", 0o700, gatewayUID, gwGID).
		File("/var/lib/fhirctl/audit.key", 0o600, gatewayUID, gwGID, "k").
		Dir("/var/lib/fhirctl/log", 0o700, gatewayUID, gwGID).
		Dir("/Users", 0o755, 0, 0).Dir("/Users/apple", 0o750, adminUID, staffGID).
		File("/Users/apple/binder.key", 0o600, adminUID, staffGID, "k").
		File("/etc/sudoers", 0o440, 0, 0, sudoersBody).Dir("/etc/sudoers.d", 0o755, 0, 0).
		File("/etc/sudoers.d/fhirctl", 0o440, 0, 0, "apple ALL=(fhgw-gateway) NOPASSWD: /usr/local/bin/fhirctl gateway report\n")
	f.Cmd("20 12 61", 0, "/usr/bin/id", "-G", "fhgw-agent").Cmd("staff everyone localaccounts", 0, "/usr/bin/id", "-Gn", "fhgw-agent").
		Cmd(strings.Repeat("", 0)+"502 701", 0, "/usr/bin/id", "-G", "fhgw-gateway").Cmd("fhgw-gateway fhirctl-binders", 0, "/usr/bin/id", "-Gn", "fhgw-gateway")
	for _, g := range append(append([]string{}, ForbiddenGroups...), InboxGroups...) {
		f.Cmd("no fhgw-agent is NOT a member of "+g, 67, "/usr/sbin/dseditgroup", "-o", "checkmember", "-m", "fhgw-agent", g)
	}
	for _, u := range []string{"apple", "fhgw-gateway"} {
		for _, g := range []string{"fhirctl-binders", "fhirctl-revokers"} {
			f.Cmd("yes", 0, "/usr/sbin/dseditgroup", "-o", "checkmember", "-m", u, g)
		}
	}
	f.Cmd("User fhgw-agent is not allowed to run sudo on mac.\n", 1, "/usr/bin/sudo", "-n", "-l", "-U", "fhgw-agent").
		Cmd("User apple may run the following commands on mac:\n    (ALL) ALL\n", 0, "/usr/bin/sudo", "-n", "-l", "-U", "apple").
		Cmd("User root may run the following commands on mac:\n    (ALL) ALL\n", 0, "/usr/bin/sudo", "-n", "-l", "-U", "root").
		Cmd("User fhgw-gateway is not allowed to run sudo on mac.\n", 1, "/usr/bin/sudo", "-n", "-l", "-U", "fhgw-gateway").
		Cmd("_mbsetupuser 248\napple 503\nfhgw-agent 501\nfhgw-gateway 502\nroot 0\n", 0, "/usr/bin/dscl", ".", "-list", "/Users", "UniqueID").
		Cmd("UserShell: /usr/bin/false\n", 0, "/usr/bin/dscl", ".", "-read", "/Users/fhgw-gateway", "UserShell", "AuthenticationAuthority").
		Cmd(`  "IOPlatformUUID" = "HOST-UUID-1"`, 0, "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").
		Cmd("", 1, "/usr/bin/pgrep", "-U", "fhgw-agent").
		Cmd("Active Internet connections (including servers)\n", 0, "/usr/sbin/netstat", "-an", "-p", "tcp").
		Cmd("Hardware Port: Wi-Fi\nDevice: en0\n\nHardware Port: Thunderbolt Bridge\nDevice: bridge0\n", 0, "/usr/sbin/networksetup", "-listallhardwareports").
		Cmd("   route to: 203.0.113.10\n  interface: en0\n", 0, "/sbin/route", "-n", "get", "203.0.113.10")
	for _, k := range []string{"LocalHostName", "HostName", "ComputerName"} {
		f.Cmd("Planning-Mac\n", 0, "/usr/sbin/scutil", "--get", k)
	}
	f.DNS[upHost] = []net.IP{net.ParseIP("203.0.113.10")}
	f.Ifaces = []osview.Iface{{Name: "lo0", Addrs: []net.IP{net.ParseIP("127.0.0.1")}}, {Name: "en0", Addrs: []net.IP{net.ParseIP("192.168.1.5")}}}
	mkPath(f, p.caFile)
	f.File(p.caFile, 0o644, 0, 0, string(p.caPEM))
	f.Contents[p.caFile] = p.caPEM
	s := &Settings{Format: SettingsFormat, AgentUser: "fhgw-agent", GatewayUser: "fhgw-gateway", AdminUser: "apple",
		Launcher: "socket", HostCheckFile: "/etc/fhirctl/host-check.json",
		ProtectedPaths: []string{"/etc/fhirctl/policy.json"}, SecretFiles: []string{"/var/lib/fhirctl/audit.key"},
		PersonKeyFiles: []PersonKey{{Path: "/Users/apple/binder.key", Owner: "apple"}}, DataFiles: []string{"/var/lib/fhirctl/log"},
		Upstream: Upstream{Reach: "authenticated", BaseURL: "https://" + upHost + "/fhir",
			TLS: UpstreamTLS{CAFile: p.caFile, CASHA256: p.caSHA}}}
	return f, s
}

func adminKey(t *testing.T) (ed25519.PrivateKey, *signed.Config) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return priv, &signed.Config{Format: signed.ConfigFormat, DeploymentName: "lab", DeploymentID: deployment, AdminKeySHA256: signed.KeyID(pub)}
}

func checker(f *osviewfake.OS, s *Settings, cfg *signed.Config, dial DialFunc) *Checker {
	lsAll(f)
	return &Checker{OS: f, Settings: s, Config: cfg, Dial: dial, Now: func() time.Time { return time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC) }}
}

// install runs Install and stores the signed record in the fake.
func install(t *testing.T, c *Checker, priv ed25519.PrivateKey) *Record {
	t.Helper()
	f := c.OS.(*osviewfake.OS)
	cs, rec := c.Install(context.Background())
	if rec == nil {
		t.Fatalf("install refused:\n%s", dump(cs))
	}
	b, err := rec.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	f.File(c.Settings.HostCheckFile, 0o644, 0, 0, string(b))
	lsAll(f)
	return rec
}

func dump(cs []gwcore.StartupCheck) string {
	var b strings.Builder
	for _, c := range cs {
		if !c.OK || c.Message != "" {
			b.WriteString(c.Name + ": " + c.Message + "\n")
		}
	}
	return b.String()
}

// failed returns the message of the named failed check, or "".
func failed(cs []gwcore.StartupCheck, name string) string {
	for _, c := range cs {
		if c.Name == name && !c.OK {
			return c.Message
		}
	}
	return ""
}

func warned(cs []gwcore.StartupCheck, name string) string {
	var out []string
	for _, c := range cs {
		if c.Name == name && c.OK && c.Message != "" {
			out = append(out, c.Message)
		}
	}
	return strings.Join(out, "\n")
}

var _ fs.FileMode

type osviewfakeOS = osviewfake.OS

const tls0 = tls.NoClientCert
