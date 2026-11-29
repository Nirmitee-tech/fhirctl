//go:build !windows

package gwlog

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
)

// T66 (syslog part): plain targets off this machine are refused.
func TestParseSyslogTarget(t *testing.T) {
	t.Parallel()
	ok := []string{"tls://siem.example:6514", "udp://127.0.0.1:514", "tcp://[::1]:601", "unix:///var/run/syslog", "unixgram:///dev/log"}
	for _, s := range ok {
		if _, _, err := ParseSyslogTarget(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	bad := []string{"udp://10.0.0.5:514", "udp://siem.example:514", "tcp://192.168.1.2:601", "udp://localhost:514", "http://x:1", "tls://siem.example", "", "unix://"}
	for _, s := range bad {
		if _, _, err := ParseSyslogTarget(s); err == nil {
			t.Errorf("%s allowed", s)
		}
	}
	if _, _, err := ParseSyslogTarget("udp://10.0.0.5:514"); !errors.Is(err, ErrSyslogTarget) {
		t.Fatal(err)
	}
}

// Every signed log line reaches the syslog copy after the second store, and
// a down target never fails or slows a call.
func TestSyslogCopy(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 4)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		sc := bufio.NewScanner(c)
		sc.Buffer(make([]byte, 64<<10), 64<<10)
		for sc.Scan() {
			got <- sc.Text()
		}
	}()
	sl, err := NewSyslog("tcp://"+ln.Addr().String(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer sl.Close()
	r := newRig(t)
	cfg := r.cfg(nil)
	cfg.Copy = sl.Send
	w, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Write(context.Background(), gwcore.LogRecord{Agent: "a", Tool: "fhir_read", Decision: "allowed"}); err != nil {
		t.Fatal(err)
	}
	select {
	case line := <-got:
		if !strings.HasPrefix(line, "<110>1 ") || !strings.Contains(line, `"sig"`) {
			t.Fatalf("line %s", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no syslog line")
	}

	down, err := NewSyslog("tcp://127.0.0.1:1", "")
	if err != nil {
		t.Fatal(err)
	}
	defer down.Close()
	start := time.Now()
	for i := 0; i < 2000; i++ {
		down.Send([]byte(`{"x":1}`))
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("a down target slowed sending")
	}
}
