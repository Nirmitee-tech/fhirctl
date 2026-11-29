package gwlog

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// Syslog sends a copy of every log line to a syslog target. It is an extra
// copy only (R-C5): verify never reads it, a lost line is not an error, and a
// slow or down target never delays a call. Lines queue in memory (1,000 at
// most) and are dropped, silently, when the queue is full or the target is
// down.
type Syslog struct {
	network, addr string
	tlsCfg        *tls.Config
	q             chan []byte
}

// ErrSyslogTarget is a syslog target that would send log lines in plain text
// off this machine.
var ErrSyslogTarget = errors.New("a syslog target off this machine must use tls://; plain udp:// and tcp:// are allowed only to a loopback address, and unix:// to a local socket")

// ParseSyslogTarget checks a target: tls://host:port, tcp:// or udp:// to a
// loopback address, or unix:///path (R-V41).
func ParseSyslogTarget(s string) (network, addr string, err error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" {
		return "", "", fmt.Errorf("syslog target %q: %w", s, ErrSyslogTarget)
	}
	switch u.Scheme {
	case "unix", "unixgram":
		if u.Path == "" {
			return "", "", fmt.Errorf("syslog target %q has no socket path", s)
		}
		return u.Scheme, u.Path, nil
	case "tls":
		if u.Port() == "" {
			return "", "", fmt.Errorf("syslog target %q has no port", s)
		}
		return "tls", u.Host, nil
	case "tcp", "udp":
		ip := net.ParseIP(u.Hostname())
		if u.Port() == "" || ip == nil || !ip.IsLoopback() {
			return "", "", fmt.Errorf("syslog target %q: %w", s, ErrSyslogTarget)
		}
		return u.Scheme, u.Host, nil
	}
	return "", "", fmt.Errorf("syslog target %q: %w", s, ErrSyslogTarget)
}

// NewSyslog checks the target and starts the sender. caFile, when set, is the
// only CA trusted for a tls:// target; otherwise the system roots are used.
func NewSyslog(target, caFile string) (*Syslog, error) {
	network, addr, err := ParseSyslogTarget(target)
	if err != nil {
		return nil, err
	}
	s := &Syslog{network: network, addr: addr, q: make(chan []byte, 1000)}
	if network == "tls" {
		host, _, _ := net.SplitHostPort(addr)
		s.tlsCfg = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		if caFile != "" {
			pem, err := os.ReadFile(caFile)
			if err != nil {
				return nil, fmt.Errorf("syslog CA %s: %w", caFile, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("syslog CA %s holds no certificate", caFile)
			}
			s.tlsCfg.RootCAs = pool
		}
	}
	go s.run()
	return s, nil
}

// Send queues one log line. It never blocks.
func (s *Syslog) Send(line []byte) {
	msg := fmt.Sprintf("<110>1 %s - fhirctl-gateway - - - %s\n", time.Now().UTC().Format(time.RFC3339), strings.TrimSpace(string(line)))
	select {
	case s.q <- []byte(msg):
	default:
	}
}

// Close stops the sender after the queue drains or 2 seconds pass.
func (s *Syslog) Close() { close(s.q) }

func (s *Syslog) dial() (net.Conn, error) {
	d := net.Dialer{Timeout: 2 * time.Second}
	if s.network == "tls" {
		return tls.DialWithDialer(&d, "tcp", s.addr, s.tlsCfg)
	}
	return d.Dial(s.network, s.addr)
}

func (s *Syslog) run() {
	var c net.Conn
	for msg := range s.q {
		for try := 0; try < 2; try++ {
			if c == nil {
				var err error
				if c, err = s.dial(); err != nil {
					c = nil
					break
				}
			}
			c.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if _, err := c.Write(msg); err == nil {
				break
			}
			c.Close()
			c = nil
		}
	}
	if c != nil {
		c.Close()
	}
}
