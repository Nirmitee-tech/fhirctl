package hostcheck

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview/osviewfake"
)

// T104: same-host upstreams on macOS.
func TestSameHostMac(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		host  string
		setup func(f *osviewfake.OS, s *Settings)
		want  string
		warn  bool
	}{
		"another host": {upHost, nil, "", false},
		"localhost":    {"localhost", nil, "name rule", false},
		"127.0.0.1":    {"127.0.0.1", nil, "loopback", false},
		"::1":          {"::1", nil, "loopback", false},
		"own address":  {"192.168.1.5", nil, "interface en0", false},
		".local name": {"planning-mac.local", func(f *osviewfake.OS, _ *Settings) {
			f.DNS["planning-mac.local"] = []net.IP{net.ParseIP("203.0.113.10")}
		}, "this Mac's own name", false},
		"host.docker": {"host.docker.internal", func(f *osviewfake.OS, _ *Settings) {
			f.DNS["host.docker.internal"] = []net.IP{net.ParseIP("203.0.113.10")}
		}, "container runtime name", false},
		".orb.local": {"hapi.orb.local", func(f *osviewfake.OS, _ *Settings) { f.DNS["hapi.orb.local"] = []net.IP{net.ParseIP("203.0.113.10")} }, "container runtime name", false},
		"container_names": {"hapi", func(f *osviewfake.OS, s *Settings) {
			f.DNS["hapi"] = []net.IP{net.ParseIP("203.0.113.10")}
			s.Upstream.ContainerNames = []string{"hapi"}
		}, "container_names", false},
		"172.17.0.2":        {"172.17.0.2", nil, "container address range", false},
		"link-local":        {"169.254.1.1", nil, "link-local", false},
		"172.20.1.5 listed": {"172.20.1.5", func(f *osviewfake.OS, s *Settings) { route(f, "172.20.1.5", "en0"); allow(s, "172.16.0.0/12") }, "", true},
		"172.31.5.10 listed": {"172.31.5.10", func(f *osviewfake.OS, s *Settings) {
			route(f, "172.31.5.10", "utun3")
			allow(s, "172.31.5.10")
		}, "", true},
		"own range":   {"10.9.0.4", func(f *osviewfake.OS, s *Settings) { s.Upstream.ContainerRanges = []string{"10.9.0.0/16"} }, "container address range", false},
		"bridge":      {"192.168.215.4", func(f *osviewfake.OS, _ *Settings) { route(f, "192.168.215.4", "bridge103") }, "bridge103, a bridge or virtual interface", false},
		"thunderbolt": {"10.1.1.1", func(f *osviewfake.OS, _ *Settings) { route(f, "10.1.1.1", "bridge0") }, "bridge0", false},
		"en is bridge port": {"10.1.1.2", func(f *osviewfake.OS, _ *Settings) {
			route(f, "10.1.1.2", "en5")
			f.Cmd("Hardware Port: Thunderbolt Bridge\nDevice: en5\n", 0, "/usr/sbin/networksetup", "-listallhardwareports")
		}, "hardware port is Thunderbolt Bridge", false},
		"utun not listed": {"10.2.2.2", func(f *osviewfake.OS, _ *Settings) { route(f, "10.2.2.2", "utun3") }, "VPN interface utun3", false},
		"utun listed":     {"10.2.2.2", func(f *osviewfake.OS, s *Settings) { route(f, "10.2.2.2", "utun3"); allow(s, "10.2.0.0/16") }, "", true},
		"listed loopback": {"127.0.0.1", func(f *osviewfake.OS, s *Settings) { allow(s, "127.0.0.0/8") }, "loopback", true},
		"OrbStack in allowlisted 192.168": {"192.168.215.4", func(f *osviewfake.OS, s *Settings) {
			route(f, "192.168.215.4", "bridge103")
			allow(s, "192.168.0.0/16")
		}, "bridge103", true},
		"listed by name": {"vpn.example.org", func(f *osviewfake.OS, s *Settings) {
			f.DNS["vpn.example.org"] = []net.IP{net.ParseIP("172.20.0.9")}
			route(f, "172.20.0.9", "en0")
			allow(s, "vpn.example.org")
		}, "", true},
		"lo route":     {"10.3.3.3", func(f *osviewfake.OS, _ *Settings) { route(f, "10.3.3.3", "lo0") }, "leaves through lo0", false},
		"no route":     {"10.4.4.4", nil, "no route", false},
		"unresolvable": {"nowhere.example", nil, "could not be resolved", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, s := host(t, newPKI(t, "sh"))
			s.Upstream.BaseURL = "https://" + net.JoinHostPort(tc.host, "443") + "/fhir"
			if tc.setup != nil {
				tc.setup(f, s)
			}
			p, w := envOf(t, f, s).sameHostMac()
			if tc.want == "" && len(p) != 0 || tc.want != "" && !strings.Contains(strings.Join(p, "|"), tc.want) || tc.warn != (len(w) > 0) {
				t.Fatalf("want %q warn=%v, got %q %q", tc.want, tc.warn, p, w)
			}
		})
	}
}

func route(f *osviewfake.OS, ip, iface string) {
	f.Cmd("   route to: "+ip+"\n  interface: "+iface+"\n", 0, "/sbin/route", "-n", "get", ip)
}

func allow(s *Settings, v string) {
	s.Upstream.OffhostAllow = append(s.Upstream.OffhostAllow, Reasoned{Value: v, Reason: "company VPN"})
}

// T104 end to end: startup on macOS refuses https://localhost even with a
// valid pin and a closed probe.
func TestCheckRefusesLocalhostOnMac(t *testing.T) {
	t.Parallel()
	p := newPKI(t, "lh")
	f, s := host(t, p)
	s.Upstream.BaseURL = "https://localhost/fhir"
	_, cfg := adminKey(t)
	cs := checker(f, s, cfg, upstream(t, p, tls0, status(401))).Check(context.Background())
	if !strings.Contains(failed(cs, "same-host"), "name rule") {
		t.Fatal(dump(cs))
	}
}

// T105: container runtime sockets and the Docker API on a loopback port.
func TestContainerRuntime(t *testing.T) {
	t.Parallel()
	ping := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_ping" {
			w.Header().Set("Api-Version", "1.45")
			io.WriteString(w, "OK")
		}
	}))
	t.Cleanup(ping.Close)
	_, portStr, _ := net.SplitHostPort(ping.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	sock := func(f *osviewfake.OS, p string, mode fs.FileMode, uid, gid int) {
		mkPath(f, p)
		f.Files[p] = osviewfakeFile(fs.ModeSocket|mode, uid, gid)
	}
	cases := map[string]struct {
		setup func(f *osviewfake.OS, s *Settings)
		want  string
	}{
		"none": {func(*osviewfake.OS, *Settings) {}, ""},
		"var/run/docker.sock open": {func(f *osviewfake.OS, _ *Settings) {
			f.Dir("/var/run", 0o755, 0, 0)
			sock(f, "/Users/apple/.orbstack/run/docker.sock", 0o777, adminUID, staffGID)
			f.Link("/var/run/docker.sock", "/Users/apple/.orbstack/run/docker.sock", 0)
			f.Dir("/Users/apple", 0o755, adminUID, staffGID)
		}, "/var/run/docker.sock"},
		"stock 0750 home, 0755 socket passes": {func(f *osviewfake.OS, _ *Settings) {
			f.Dir("/var/run", 0o755, 0, 0)
			sock(f, "/Users/apple/.orbstack/run/docker.sock", 0o755, adminUID, staffGID)
			f.Link("/var/run/docker.sock", "/Users/apple/.orbstack/run/docker.sock", 0)
		}, ""},
		"agent's own OrbStack": {func(f *osviewfake.OS, _ *Settings) {
			f.Dir("/Users/fhgw-agent", 0o750, agentUID, staffGID)
			sock(f, "/Users/fhgw-agent/.orbstack/run/docker.sock", 0o600, agentUID, staffGID)
		}, "/Users/fhgw-agent/.orbstack/run/docker.sock"},
		"colima": {func(f *osviewfake.OS, _ *Settings) {
			f.Dir("/Users/fhgw-agent", 0o750, agentUID, staffGID)
			sock(f, "/Users/fhgw-agent/.colima/default/docker.sock", 0o600, agentUID, staffGID)
		}, ".colima/default/docker.sock"},
		"0660 socket of a group the agent holds": {func(f *osviewfake.OS, s *Settings) {
			sock(f, "/srv/run/rt.sock", 0o660, 0, 61)
			s.ContainerSockets = []string{"/srv/run/rt.sock"}
		}, "/srv/run/rt.sock"},
		"docker _ping": {func(f *osviewfake.OS, _ *Settings) {
			f.Cmd(fmt.Sprintf("tcp4  0  0  127.0.0.1.%d  *.*  LISTEN\ntcp4 0 0 192.168.1.5.9 *.* LISTEN\n", port), 0, "/usr/sbin/netstat", "-an", "-p", "tcp")
		}, fmt.Sprintf("loopback port %d answers as the Docker API", port)},
		"symlink loop": {func(f *osviewfake.OS, s *Settings) {
			f.Dir("/srv", 0o755, 0, 0).Link("/srv/a", "b", 0).Link("/srv/b", "a", 0)
			s.ContainerSockets = []string{"/srv/a"}
		}, "too many symlinks"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, s := host(t, newPKI(t, "rt"))
			tc.setup(f, s)
			e := envOf(t, f, s)
			ls, err := e.listeners()
			if err != nil {
				t.Fatal(err)
			}
			p, _ := e.containerRuntime(ls)
			if tc.want == "" && len(p) != 0 || tc.want != "" && !strings.Contains(strings.Join(p, "|"), tc.want) {
				t.Fatalf("want %q, got %q", tc.want, p)
			}
		})
	}
	// Linux paths, including a rootless Podman socket of the agent user.
	f, s := linuxHost(t)
	f.Cmd("fhgw-agent:x:501:20::/home/a:/bin/sh\n", 0, "/usr/bin/getent", "passwd")
	f.File("/proc/net/tcp", 0o444, 0, 0, "  sl local rem st\n").File("/proc/net/tcp6", 0o444, 0, 0, "  sl\n")
	f.Dir("/run", 0o755, 0, 0).Dir("/run/user", 0o755, 0, 0).Dir("/run/user/501", 0o700, agentUID, staffGID).Dir("/run/user/501/podman", 0o700, agentUID, staffGID)
	f.Files["/run/user/501/podman/podman.sock"] = osviewfakeFile(fs.ModeSocket|0o600, agentUID, staffGID)
	e := envOf(t, f, s)
	ls, _ := e.listeners()
	if p, _ := e.containerRuntime(ls); len(p) != 1 || !strings.Contains(p[0], "/run/user/501/podman/podman.sock") {
		t.Fatal(p)
	}
	delete(f.Contents, "/proc/net/tcp6")
	if _, err := e.listeners(); err == nil {
		t.Fatal("want error")
	}
}

// T105: --dev does not stop on a reachable runtime socket.
func TestDevSkipsRuntime(t *testing.T) {
	t.Parallel()
	f, s := host(t, newPKI(t, "devrt"))
	f.Dir("/var/run", 0o755, 0, 0).Files["/var/run/docker.sock"] = osviewfakeFile(fs.ModeSocket|0o777, 0, 0)
	_, cfg := adminKey(t)
	c := checker(f, s, cfg, nil)
	c.Dev = true
	if cs := c.Check(context.Background()); Failed(cs) {
		t.Fatal(dump(cs))
	}
	c.Dev = false
	if cs := c.Check(context.Background()); failed(cs, "container-runtime") == "" {
		t.Fatal(dump(cs))
	}
}

func TestParseListeners(t *testing.T) {
	t.Parallel()
	proc := "  sl  local_address rem_address   st\n   0: 0100007F:1F90 00000000:0000 0A x\n   1: 00000000:0016 00000000:0000 0A\n   2: 0100007F:0050 0100007F:9999 01\n   3: zz:zz 0 0A\n"
	ls := parseProcNetTCP([]byte(proc))
	if len(ls) != 2 || ls[0].Port != 8080 || ls[0].IP.String() != "127.0.0.1" || ls[1].dialHost() != "127.0.0.1" {
		t.Fatalf("%+v", ls)
	}
	v6 := "  sl\n   0: 00000000000000000000000001000000:1F90 0:0 0A\n"
	if ls := parseProcNetTCP([]byte(v6)); len(ls) != 1 || ls[0].IP.String() != "::1" {
		t.Fatalf("%+v", ls)
	}
	ns := "Active\nProto Recv-Q Send-Q  Local Address          Foreign Address        (state)\ntcp4       0      0  127.0.0.1.8080         *.*                    LISTEN\ntcp46 0 0 *.443 *.* LISTEN\ntcp6 0 0 ::1.631 *.* LISTEN\ntcp4 0 0 1.2.3.4.5 6.7.8.9.10 ESTABLISHED\ntcp4 0 0 nodot *.* x LISTEN\ntcp4 0 0 a.b *.* LISTEN\n"
	if ls := parseNetstat([]byte(ns)); len(ls) != 3 || ls[1].IP != nil || ls[2].IP.String() != "::1" {
		t.Fatalf("%+v", ls)
	}
}

// T96 and T99: the socket route on Linux.
func TestSocketRoute(t *testing.T) {
	t.Parallel()
	fhir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fhir/metadata" {
			io.WriteString(w, `{"resourceType":"CapabilityStatement"}`)
		}
	}))
	defer fhir.Close()
	_, portStr, _ := net.SplitHostPort(fhir.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	procLine := fmt.Sprintf("  sl\n   0: 0100007F:%04X 00000000:0000 0A\n", port)

	base := func(t *testing.T) (*osviewfake.OS, *Settings) {
		f, s := linuxHost(t)
		s.Upstream = Upstream{Reach: "socket", Socket: "/var/lib/fhirctl/upstream/fhir.sock", BaseURL: "http+unix://upstream/fhir"}
		f.Dir("/var/lib/fhirctl/upstream", 0o700, gatewayUID, gwGID)
		f.Files["/var/lib/fhirctl/upstream/fhir.sock"] = osviewfakeFile(fs.ModeSocket|0o600, gatewayUID, gwGID)
		f.File("/proc/net/tcp", 0o444, 0, 0, "  sl\n").File("/proc/net/tcp6", 0o444, 0, 0, "  sl\n")
		f.Cmd("", 0, "/usr/bin/getent", "passwd")
		return f, s
	}
	f, s := base(t)
	e := envOf(t, f, s)
	ls, _ := e.listeners()
	if p, w := e.socketRoute(ls); len(p) != 0 || len(w) != 0 {
		t.Fatal(p, w)
	}
	// A server also published on a host port, named.
	f.File("/proc/net/tcp", 0o444, 0, 0, procLine)
	ls, _ = e.listeners()
	if p, _ := e.socketRoute(ls); len(p) != 1 || !strings.Contains(p[0], fmt.Sprintf("port %d answers as a FHIR server", port)) {
		t.Fatal(p)
	}
	s.Upstream.IgnoreFHIRPorts = []PortNote{{Port: port, Reason: "test server"}}
	if p, w := e.socketRoute(ls); len(p) != 0 || len(w) != 1 {
		t.Fatal(p, w)
	}
	// A socket folder the agent user can search; a socket of another owner.
	f, s = base(t)
	f.Dir("/var/lib/fhirctl/upstream", 0o711, gatewayUID, gwGID)
	f.Files["/var/lib/fhirctl/upstream/fhir.sock"] = osviewfakeFile(fs.ModeSocket|0o600, 0, 0)
	e = envOf(t, f, s)
	if p, _ := e.socketRoute(nil); len(p) != 2 || !strings.Contains(p[1], "mode 0700") {
		t.Fatal(p)
	}
	f.Dir("/var/lib/fhirctl/upstream", 0o700, gatewayUID, gwGID)
	f.Cmd("", 0, "/bin/ls", "-led", "/var/lib/fhirctl/upstream")
	f.Xattrs["/var/lib/fhirctl/upstream\x00system.posix_acl_access"] = posixACL([3]int{2, 1, agentUID})
	if p, _ := e.socketRoute(nil); len(p) != 2 || !strings.Contains(p[1], "can search the socket folder") {
		t.Fatal(p)
	}
	f.Xattrs["/var/lib/fhirctl/upstream\x00system.posix_acl_access"] = []byte{9}
	if p, _ := e.socketRoute(nil); len(p) != 2 {
		t.Fatal(p)
	}
	delete(f.Files, "/var/lib/fhirctl/upstream")
	delete(f.Files, "/var/lib/fhirctl/upstream/fhir.sock")
	if p, _ := e.socketRoute(nil); len(p) != 2 || !strings.Contains(p[0], "cannot be checked") {
		t.Fatal(p)
	}

	// R-V55 test 4: a recorded bridge address that accepts connects.
	f, s = base(t)
	s.Upstream.BridgeTargets = []string{"172.17.0.2:8080", "172.17.0.2:5432"}
	f.Open["tcp 172.17.0.2:8080"] = true
	if p := envOf(t, f, s).bridgeRecheck(); len(p) != 1 || !strings.Contains(p[0], "172.17.0.2:8080") {
		t.Fatal(p)
	}
	// Whole check with reach socket on Linux passes after install.
	f, s = base(t)
	f.Cmd("1000", 0, "/usr/bin/id", "-G", "fhgw-agent")
	priv, cfg := adminKey(t)
	f.File("/etc/machine-id", 0o444, 0, 0, "mid\n")
	for _, u := range []string{"apple", "fhgw-gateway"} {
		f.Cmd("503 701 702", 0, "/usr/bin/id", "-G", u).Cmd("x fhirctl-binders fhirctl-revokers", 0, "/usr/bin/id", "-Gn", u)
	}
	f.Cmd("1000", 0, "/usr/bin/id", "-G", "fhgw-agent").Cmd("agent", 0, "/usr/bin/id", "-Gn", "fhgw-agent")
	f.Cmd("fhgw-gateway:x:502:502::/var/empty:/usr/sbin/nologin", 0, "/usr/bin/getent", "passwd", "fhgw-gateway")
	f.Cmd("fhgw-gateway L", 0, "/usr/bin/passwd", "-S", "fhgw-gateway")
	c := checker(f, s, cfg, nil)
	install(t, c, priv)
	if cs := c.Check(context.Background()); Failed(cs) {
		t.Fatal(dump(cs))
	}
}

// R-V53 on Linux: an https upstream on this host must be pinned by its leaf
// and list its private keys (T98).
func TestOnHostLinux(t *testing.T) {
	t.Parallel()
	f, s := linuxHost(t)
	s.Upstream.BaseURL = "https://127.0.0.1:8443/fhir"
	p, w := envOf(t, f, s).onHostKeys()
	if len(p) != 2 || !strings.Contains(p[0], "spki_sha256") || !strings.Contains(p[1], "local_key_files") || len(w) != 1 {
		t.Fatal(p, w)
	}
	f.Dir("/etc/hapi", 0o755, 0, 0).File("/etc/hapi/server.key", 0o644, 0, 0, "k").File("/etc/hapi/owned.key", 0o600, 900, 0, "k")
	f.User("hapi", 900, 900, "/")
	s.Upstream.TLS = UpstreamTLS{SPKISHA256: []string{"aa"}, LocalKeyFiles: []string{"/etc/hapi/server.key", "/etc/hapi/owned.key"}, KeysOffHost: true, KeyOwner: "hapi"}
	p, w = envOf(t, f, s).onHostKeys()
	if len(p) != 1 || !strings.Contains(p[0], "server.key can be read by the agent user") || len(w) != 2 {
		t.Fatal(p, w)
	}
	// Interface address, bridge route, tun route, and off-host.
	for host, want := range map[string]string{"192.168.1.5": "interface en0", "172.18.0.2": "docker0", "10.8.0.1": "tun0", "203.0.113.10": "", "nowhere": ""} {
		f, s := linuxHost(t)
		s.Upstream.BaseURL = "https://" + host + "/fhir"
		f.Cmd("172.18.0.2 dev docker0 src 172.18.0.1", 0, "/usr/sbin/ip", "route", "get", "172.18.0.2")
		f.Cmd("10.8.0.1 dev tun0", 0, "/usr/sbin/ip", "route", "get", "10.8.0.1")
		f.Cmd("203.0.113.10 via 192.168.1.1 dev eth0", 0, "/usr/sbin/ip", "route", "get", "203.0.113.10")
		if got := envOf(t, f, s).onHostLinux(); want == "" && got != "" || !strings.Contains(got, want) {
			t.Fatalf("%s: %q", host, got)
		}
	}
}
