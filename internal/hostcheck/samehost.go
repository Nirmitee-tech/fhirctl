package hostcheck

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// R-V57: on macOS outside --dev, an upstream on this machine is refused.
// Measured on macOS 26.5 (28 Nov 2026, trial S10): a second, non-admin user
// reached an unpublished OrbStack container at its bridge address (HTTP
// 200), so a container on the same Mac is not a closed upstream. The names,
// the 172.16.0.0/12 default, the VPN interface names and the hardware port
// types are from knowledge (row S10). These rules look at names, addresses,
// routes and sockets, never at where a server really runs: a VM with a
// bridged LAN address or a tunnel back to this Mac is not caught.

var (
	privateContainerRange = mustCIDR("172.16.0.0/12")
	linkLocal4            = mustCIDR("169.254.0.0/16")
	linkLocal6            = mustCIDR("fe80::/10")
	virtualIfaces         = []string{"bridge", "vmnet", "feth", "vboxnet", "docker", "br-", "veth", "cni", "podman", "virbr"}
	vpnIfaces             = []string{"utun", "ipsec", "ppp"}
	routeIface            = regexp.MustCompile(`(?m)^\s*interface:\s*(\S+)`)
)

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

func hasAnyPrefix(s string, ps []string) bool {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// localNames are this Mac's own names from scutil, with and without .local.
func (e *env) localNames() map[string]bool {
	names := map[string]bool{"localhost": true}
	for _, k := range []string{"LocalHostName", "HostName", "ComputerName"} {
		r := e.o.Run(e.ctx, "/usr/sbin/scutil", "--get", k)
		if r.Err != nil || r.Exit != 0 {
			continue
		}
		n := strings.ToLower(strings.TrimSpace(string(r.Stdout)))
		if n != "" {
			names[n] = true
			names[strings.TrimSuffix(n, ".local")] = true
			names[strings.TrimSuffix(n, ".local")+".local"] = true
		}
	}
	return names
}

// hardwarePorts maps a device to its hardware port name from networksetup.
func (e *env) hardwarePorts() map[string]string {
	r := e.o.Run(e.ctx, "/usr/sbin/networksetup", "-listallhardwareports")
	out := map[string]string{}
	port := ""
	for _, line := range strings.Split(string(r.Stdout), "\n") {
		if v, ok := strings.CutPrefix(line, "Hardware Port: "); ok {
			port = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "Device: "); ok {
			out[strings.TrimSpace(v)] = port
		}
	}
	return out
}

func (e *env) allowListed(host string, ip net.IP) bool {
	for _, a := range e.s.Upstream.OffhostAllow {
		if strings.EqualFold(a.Value, host) {
			return true
		}
		if _, n, err := net.ParseCIDR(a.Value); err == nil && n.Contains(ip) {
			return true
		}
		if x := net.ParseIP(a.Value); x != nil && x.Equal(ip) {
			return true
		}
	}
	return false
}

// sameHostMac returns the R-V57 problems for the upstream host, and the
// warnings for each off-host allowlist entry.
func (e *env) sameHostMac() (problems, warnings []string) {
	for _, a := range e.s.Upstream.OffhostAllow {
		warnings = append(warnings, fmt.Sprintf("upstream.offhost_allow lists %s (%s). fhirctl cannot check that it is another machine.", a.Value, a.Reason))
	}
	u, _ := url.Parse(e.s.Upstream.BaseURL)
	host := strings.ToLower(u.Hostname())
	base := e.s.Upstream.BaseURL
	fail := func(rule, what string) {
		problems = append(problems, fmt.Sprintf("The upstream %s runs on this Mac (%s: %s). On macOS the upstream must be on another host; another user here could reach it directly.", base, rule, what))
	}
	if e.localNames()[host] {
		fail("name rule", host+" is this Mac's own name")
	}
	switch {
	case host == "host.docker.internal" || host == "gateway.docker.internal" || strings.HasSuffix(host, ".orb.local") || strings.HasSuffix(host, ".docker.internal"):
		fail("name rule", host+" is a container runtime name")
	}
	for _, n := range e.s.Upstream.ContainerNames {
		if strings.EqualFold(n, host) {
			fail("name rule", host+" is listed under container_names")
		}
	}
	ips, err := e.o.Resolve(e.ctx, host)
	if err != nil || len(ips) == 0 {
		problems = append(problems, fmt.Sprintf("The upstream host %s could not be resolved (%v), so the same-host check cannot run.", host, err))
		return problems, warnings
	}
	ifaces, _ := e.o.Interfaces()
	ports := e.hardwarePorts()
	var ranges []*net.IPNet
	for _, c := range e.s.Upstream.ContainerRanges {
		_, n, _ := net.ParseCIDR(c)
		ranges = append(ranges, n)
	}
	for _, ip := range ips {
		switch {
		case ip.IsLoopback() || ip.IsUnspecified():
			fail("address rule", ip.String()+" is a loopback or unspecified address")
			continue
		case linkLocal4.Contains(ip) || linkLocal6.Contains(ip):
			fail("address rule", ip.String()+" is link-local")
			continue
		}
		own := ""
		for _, ifc := range ifaces {
			for _, a := range ifc.Addrs {
				if a.Equal(ip) {
					own = ifc.Name
				}
			}
		}
		if own != "" {
			fail("address rule", fmt.Sprintf("%s is an address of this Mac's interface %s", ip, own))
			continue
		}
		allowed := e.allowListed(host, ip)
		inRange := privateContainerRange.Contains(ip)
		for _, n := range ranges {
			inRange = inRange || n.Contains(ip)
		}
		if inRange && !allowed {
			fail("address rule", fmt.Sprintf("%s is in a container address range; list it under upstream.offhost_allow if it is another machine", ip))
			continue
		}
		r := e.o.Run(e.ctx, "/sbin/route", "-n", "get", ip.String())
		m := routeIface.FindSubmatch(r.Stdout)
		if m == nil {
			fail("route rule", "no route to "+ip.String()+" could be read")
			continue
		}
		ifc := string(m[1])
		switch {
		case hasAnyPrefix(ifc, virtualIfaces):
			fail("route rule", fmt.Sprintf("the route to %s leaves through %s, a bridge or virtual interface", ip, ifc))
		case strings.HasPrefix(ifc, "en"):
			if strings.Contains(strings.ToLower(ports[ifc]), "bridge") {
				fail("route rule", fmt.Sprintf("the route to %s leaves through %s, whose hardware port is %s", ip, ifc, ports[ifc]))
			}
		case hasAnyPrefix(ifc, vpnIfaces):
			if !allowed {
				fail("route rule", fmt.Sprintf("the route to %s leaves through the VPN interface %s; list it under upstream.offhost_allow if it is another machine", ip, ifc))
			}
		default:
			fail("route rule", fmt.Sprintf("the route to %s leaves through %s", ip, ifc))
		}
	}
	return problems, warnings
}
