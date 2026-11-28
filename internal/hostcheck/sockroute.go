package hostcheck

import (
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
)

// socketRoute is R-V53 for reach socket (Linux only in M3): check 1, the
// socket folder is closed to the agent user, and check 2, no host TCP port
// answers as a FHIR server. Check 3 (the listener's namespace, read as root
// through SO_PEERCRED and /proc) is not built yet; see the feature doc.
func (e *env) socketRoute(ls []listener) (problems, warnings []string) {
	sock := path.Clean(e.s.Upstream.Socket)
	dir := path.Dir(sock)
	if fi, err := e.o.Lstat(sock); err != nil {
		problems = append(problems, fmt.Sprintf("The upstream socket %s cannot be checked (%v).", sock, err))
	} else if fi.UID != e.gateway.UID || fi.Mode&fs.ModeSocket == 0 {
		problems = append(problems, fmt.Sprintf("The upstream socket %s must be a socket owned by the gateway user %s.", sock, e.s.GatewayUser))
	}
	if fi, err := e.o.Lstat(dir); err != nil {
		problems = append(problems, fmt.Sprintf("The socket folder %s cannot be checked (%v).", dir, err))
	} else {
		acl, aerr := e.acl(dir, fi)
		switch {
		case aerr != nil:
			problems = append(problems, aerr.Error())
		case fi.UID != e.gateway.UID || fi.Mode.Perm() != 0o700 || !fi.Mode.IsDir():
			problems = append(problems, fmt.Sprintf("The socket folder %s must be owned by the gateway user with mode 0700 (it is owner %d, mode %v). Run: install -d -o %s -m 0700 %s", dir, fi.UID, fi.Mode.Perm(), e.s.GatewayUser, dir))
		case e.agentCan(fi, acl, bitX):
			problems = append(problems, fmt.Sprintf("The agent user can search the socket folder %s. Close it to the agent user.", dir))
		}
	}
	problems = append(problems, e.writeProtected(path.Dir(dir), map[int]bool{e.gateway.UID: true, e.admin.UID: true})...)
	ignore := map[int]string{}
	for _, p := range e.s.Upstream.IgnoreFHIRPorts {
		ignore[p.Port] = p.Reason
	}
	for _, p := range fhirPorts(e.ctx, ls) {
		if r, ok := ignore[p]; ok {
			warnings = append(warnings, fmt.Sprintf("Port %d answers as a FHIR server and is ignored (%s).", p, r))
			continue
		}
		problems = append(problems, fmt.Sprintf("The host TCP port %d answers as a FHIR server, so the agent user could read it directly. Stop publishing that port, or list it under upstream.ignore_fhir_ports with a reason if it is another server.", p))
	}
	return problems, warnings
}

// bridgeRecheck is R-V55 test 4: the gateway user connects to each bridge
// address and port that install recorded. A connect the gateway user can
// make is treated as one the agent user can make.
func (e *env) bridgeRecheck() (problems []string) {
	for _, t := range e.s.Upstream.BridgeTargets {
		if err := e.o.Dial(e.ctx, "tcp", t, time.Second); err == nil {
			problems = append(problems, fmt.Sprintf("The container address %s accepts TCP connections from this host, so the agent user could reach the upstream directly. Bind the server to 127.0.0.1 inside its container.", t))
		}
	}
	return problems
}

var ipRouteDev = regexp.MustCompile(`\bdev\s+(\S+)`)

// onHostLinux reports why an https upstream counts as on this host on Linux:
// a loopback address, an address of a host interface, or a route through a
// bridge, veth or other virtual interface (read with ip route get). Other
// network namespaces are read by install as root; that part is not built yet.
func (e *env) onHostLinux() string {
	u, _ := url.Parse(e.s.Upstream.BaseURL)
	ips, err := e.o.Resolve(e.ctx, u.Hostname())
	if err != nil {
		return ""
	}
	ifaces, _ := e.o.Interfaces()
	for _, ip := range ips {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return ip.String() + " is a loopback address"
		}
		for _, ifc := range ifaces {
			for _, a := range ifc.Addrs {
				if a.Equal(ip) {
					return fmt.Sprintf("%s is an address of the interface %s", ip, ifc.Name)
				}
			}
		}
		r := e.o.Run(e.ctx, "/usr/sbin/ip", "route", "get", ip.String())
		if m := ipRouteDev.FindSubmatch(r.Stdout); m != nil {
			dev := string(m[1])
			if hasAnyPrefix(dev, virtualIfaces) || strings.HasPrefix(dev, "tun") && !e.allowListed(u.Hostname(), ip) {
				return fmt.Sprintf("the route to %s leaves through %s", ip, dev)
			}
		}
	}
	return ""
}

// onHostKeys is the Linux on-host rule of R-V53: an upstream on this host
// must be pinned by its leaf key and must list its TLS private keys so they
// can be checked as secrets.
func (e *env) onHostKeys() (problems, warnings []string) {
	why := e.onHostLinux()
	if why == "" {
		return nil, nil
	}
	t := e.s.Upstream.TLS
	warnings = append(warnings, fmt.Sprintf("The upstream runs on this host (%s). The probe checked only the configured URL. Check that its direct port, its database port and its data files are not reachable by the agent user.", why))
	if len(t.SPKISHA256) == 0 {
		problems = append(problems, "An on-host upstream must be pinned by its own key (spki_sha256). A CA pin would accept any other certificate that CA issued for this name.")
	}
	if len(t.LocalKeyFiles) == 0 {
		problems = append(problems, "The upstream runs on this host. List its TLS private key under upstream.tls.local_key_files so install can check the agent user cannot read it.")
	}
	if t.KeysOffHost {
		warnings = append(warnings, "upstream.tls.keys_off_host is set: the CA private key is stated to be kept off this host.")
	}
	owners := []int{0, e.admin.UID}
	if t.KeyOwner != "" {
		if u, err := e.o.LookupUser(t.KeyOwner); err == nil && u.UID != e.agent.UID {
			owners = append(owners, u.UID)
		}
	}
	for _, k := range t.LocalKeyFiles {
		var best []string
		for _, o := range owners {
			p := e.secret(k, o, "upstream TLS key")
			if len(p) == 0 {
				best = nil
				break
			}
			if best == nil || !strings.Contains(p[0], "is owned by user") {
				best = p
			}
		}
		problems = append(problems, best...)
	}
	return problems, warnings
}
