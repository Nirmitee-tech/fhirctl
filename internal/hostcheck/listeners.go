package hostcheck

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// listener is one listening TCP socket.
type listener struct {
	IP   net.IP // nil for a wildcard
	Port int
}

func (l listener) dialHost() string {
	switch {
	case l.IP == nil || l.IP.IsUnspecified():
		return "127.0.0.1"
	default:
		return l.IP.String()
	}
}

// parseProcNetTCP reads /proc/net/tcp or tcp6 and returns the rows in state
// 0A (listen). Addresses are hex, in host (little-endian) order per word.
func parseProcNetTCP(b []byte) []listener {
	var out []listener
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 4 || f[3] != "0A" {
			continue
		}
		hexIP, hexPort, ok := strings.Cut(f[1], ":")
		port, err := strconv.ParseUint(hexPort, 16, 16)
		raw, err2 := hex.DecodeString(hexIP)
		if !ok || err != nil || err2 != nil || len(raw)%4 != 0 {
			continue
		}
		ip := make(net.IP, len(raw))
		for i := 0; i < len(raw); i += 4 {
			ip[i], ip[i+1], ip[i+2], ip[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
		}
		out = append(out, listener{IP: ip, Port: int(port)})
	}
	return out
}

// parseNetstat reads macOS "netstat -an -p tcp" LISTEN rows, whose local
// address ends in ".PORT", for example "127.0.0.1.8080" or "*.8080".
func parseNetstat(b []byte) []listener {
	var out []listener
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || !strings.HasPrefix(f[0], "tcp") || f[len(f)-1] != "LISTEN" {
			continue
		}
		i := strings.LastIndex(f[3], ".")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(f[3][i+1:])
		if err != nil {
			continue
		}
		out = append(out, listener{IP: net.ParseIP(f[3][:i]), Port: port})
	}
	return out
}

// listeners lists listening TCP sockets in this network namespace.
func (e *env) listeners() ([]listener, error) {
	var out []listener
	if e.o.GOOS() == "linux" {
		for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
			b, err := e.o.ReadFile(p)
			if err != nil {
				return nil, fmt.Errorf("could not read %s: %v", p, err)
			}
			out = append(out, parseProcNetTCP(b)...)
		}
	} else {
		r := e.o.Run(e.ctx, "/usr/sbin/netstat", "-an", "-p", "tcp")
		if r.Err != nil || r.Exit != 0 {
			return nil, fmt.Errorf("could not list listening ports with netstat")
		}
		out = parseNetstat(r.Stdout)
	}
	seen := map[string]bool{}
	var uniq []listener
	for _, l := range out {
		k := net.JoinHostPort(l.dialHost(), strconv.Itoa(l.Port))
		if !seen[k] {
			seen[k] = true
			uniq = append(uniq, l)
		}
	}
	sort.Slice(uniq, func(i, j int) bool { return uniq[i].Port < uniq[j].Port })
	return uniq, nil
}

// scanClient talks plain http or TLS with no certificate check. It is used
// only to ask local ports whether they are a FHIR server or a Docker API; no
// credential is ever sent on it.
func scanClient() *http.Client {
	return &http.Client{Timeout: time.Second, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // detection only, sends nothing secret
		DisableKeepAlives: true, Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// fhirPorts asks each listener for GET /metadata and GET /fhir/metadata over
// plain http and TLS, up to 32 at once with a 1 second limit per attempt,
// and returns the ports that answered with a CapabilityStatement.
func fhirPorts(ctx context.Context, ls []listener) []int {
	c := scanClient()
	sem := make(chan struct{}, 32)
	var mu sync.Mutex
	found := map[int]bool{}
	var wg sync.WaitGroup
	for _, l := range ls {
		for _, scheme := range []string{"http", "https"} {
			for _, p := range []string{"/metadata", "/fhir/metadata"} {
				u := scheme + "://" + net.JoinHostPort(l.dialHost(), strconv.Itoa(l.Port)) + p
				wg.Add(1)
				go func(port int) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
					req.Header.Set("Accept", "application/fhir+json")
					resp, err := c.Do(req)
					if err != nil {
						return
					}
					defer resp.Body.Close()
					var cs struct {
						ResourceType string `json:"resourceType"`
					}
					b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
					if json.Unmarshal(b, &cs) == nil && cs.ResourceType == "CapabilityStatement" {
						mu.Lock()
						found[port] = true
						mu.Unlock()
					}
				}(l.Port)
			}
		}
	}
	wg.Wait()
	return sortedInts(found)
}

// dockerPorts sends GET /_ping to each loopback or wildcard listener and
// returns the ports that answer "OK" with an Api-Version header, the Docker
// API's answer (from knowledge, row S10).
func dockerPorts(ctx context.Context, ls []listener) []int {
	c := scanClient()
	var mu sync.Mutex
	found := map[int]bool{}
	var wg sync.WaitGroup
	for _, l := range ls {
		if l.IP != nil && !l.IP.IsLoopback() && !l.IP.IsUnspecified() {
			continue
		}
		wg.Add(1)
		go func(l listener) {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(l.dialHost(), strconv.Itoa(l.Port))+"/_ping", nil)
			resp, err := c.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
			if strings.TrimSpace(string(b)) == "OK" && resp.Header.Get("Api-Version") != "" {
				mu.Lock()
				found[l.Port] = true
				mu.Unlock()
			}
		}(l)
	}
	wg.Wait()
	return sortedInts(found)
}
