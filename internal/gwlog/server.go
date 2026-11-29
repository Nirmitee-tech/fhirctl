package gwlog

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
)

// Wire limits.
const (
	MaxRequest  = 64 << 10 // bytes in one request line
	MaxConns    = 256      // connections served at once
	CallTimeout = 2 * time.Second
)

// wireRequest is one request line on the writer socket.
type wireRequest struct {
	Op         string            `json:"op"` // "append", "prune_commit", "take", "session" or "open"
	Record     *gwcore.LogRecord `json:"record,omitempty"`
	Checkpoint []byte            `json:"checkpoint,omitempty"`
	Agent      string            `json:"agent,omitempty"`
	PerMinute  int               `json:"per_minute,omitempty"`
	PerDay     int               `json:"per_day,omitempty"`
	Binding    string            `json:"binding,omitempty"`
	BindingEnd time.Time         `json:"binding_end,omitzero"`
}

// wireReply is one reply line.
type wireReply struct {
	OK      bool   `json:"ok"`
	Hash    string `json:"hash,omitempty"`
	Error   string `json:"error,omitempty"`
	Removed *Range `json:"removed,omitempty"`
	Session string `json:"session,omitempty"`
	Resumed bool   `json:"resumed,omitempty"`
}

// SocketPath is where inboxd listens: <state>/log/writer.sock.
func SocketPath(stateDir string) string { return filepath.Join(stateDir, "log", "writer.sock") }

// Listen checks the log folder (owned by the gateway user, mode 0700, so only
// gateway-user processes can reach the socket), removes a stale socket and
// listens.
func Listen(o OS, stateDir string, gatewayUID int) (net.Listener, error) {
	dir := filepath.Join(stateDir, "log")
	fi, err := o.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("log folder %s: %v", dir, err)
	}
	if !fi.Mode.IsDir() || fi.Mode.Perm() != 0o700 || fi.UID != gatewayUID {
		return nil, fmt.Errorf("log folder %s must be a folder owned by the gateway user (user ID %d) with mode 0700; it is %v owned by user ID %d", dir, gatewayUID, fi.Mode, fi.UID)
	}
	sock := SocketPath(stateDir)
	if err := os.Remove(sock); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return net.Listen("unix", sock)
}

// Server serves the writer socket.
type Server struct {
	W          *Writer
	OS         OS
	GatewayUID int
	// Counters are the shared limits and session records. When nil, every
	// take, session and open request is refused, so calls fail (R-V10).
	Counters *Counters
	// Refused, when set, is told about each refused connection (for inboxd
	// to log it). It must not block.
	Refused func(uid int, reason string)
}

// Serve accepts connections until l is closed.
func (s *Server) Serve(l net.Listener) error {
	slots := make(chan struct{}, MaxConns)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			s.refuse(c, -1, "too many connections to the log writer; try again")
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			s.serveConn(c)
		}()
	}
}

func (s *Server) refuse(c net.Conn, uid int, reason string) {
	if s.Refused != nil {
		s.Refused(uid, reason)
	}
	b, _ := json.Marshal(wireReply{Error: reason})
	c.SetWriteDeadline(time.Now().Add(CallTimeout))
	c.Write(append(b, '\n'))
	closeAfterReply(c)
}

// closeAfterReply ends the write side, then drains what the caller already
// sent for a moment before closing. Closing with unread data makes Linux send
// a reset, which can discard the reply before the caller reads it (seen in the
// multi-user CI job). The drain is bounded, so a caller cannot hold it open.
func closeAfterReply(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
	c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	io.Copy(io.Discard, io.LimitReader(c, 1<<16))
	c.Close()
}

func (s *Server) serveConn(c net.Conn) {
	uid, err := s.OS.PeerUID(c)
	if err != nil {
		s.refuse(c, -1, "the log writer could not read who connected")
		return
	}
	if uid != s.GatewayUID {
		s.refuse(c, uid, fmt.Sprintf("user ID %d may not write the gateway log; only the gateway user may", uid))
		return
	}
	defer c.Close()
	r := bufio.NewReaderSize(c, 4096)
	for {
		c.SetReadDeadline(time.Now().Add(30 * time.Second))
		line, err := readLine(r, MaxRequest)
		if err != nil {
			if errors.Is(err, errTooLong) {
				s.reply(c, wireReply{Error: "log request is larger than 64 KiB"})
			}
			return
		}
		var req wireRequest
		if json.Unmarshal(line, &req) == nil && req.Op == "open" {
			s.hold(c, req.Agent)
			return
		}
		s.reply(c, s.do(line))
	}
}

var errTooLong = errors.New("line too long")

func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var out []byte
	for {
		part, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		out = append(out, part...)
		if len(out) > max {
			return nil, errTooLong
		}
		if !isPrefix {
			return out, nil
		}
	}
}

func (s *Server) do(line []byte) wireReply {
	var req wireRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return wireReply{Error: "log request could not be read"}
	}
	// The writer may run longer than one call's wait when it is retrying
	// the second store; the client gives up at its own deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	switch {
	case req.Op == "append" && req.Record != nil:
		h, err := s.W.Write(ctx, *req.Record)
		if err != nil {
			return wireReply{Error: err.Error()}
		}
		return wireReply{OK: true, Hash: h}
	case (req.Op == "take" || req.Op == "session") && s.Counters == nil:
		return wireReply{Error: "the shared counters are not available"}
	case req.Op == "take" && req.Agent != "":
		if !s.Counters.Take(req.Agent, req.PerMinute, req.PerDay) {
			return wireReply{Error: "limit"}
		}
		return wireReply{OK: true}
	case req.Op == "session" && req.Agent != "" && req.Binding != "":
		id, resumed := s.Counters.Session(req.Agent, req.Binding, req.BindingEnd)
		return wireReply{OK: true, Session: id, Resumed: resumed}
	case req.Op == "prune_commit" && len(req.Checkpoint) > 0:
		rg, err := s.W.PruneCommit(ctx, req.Checkpoint)
		if err != nil {
			return wireReply{Error: err.Error()}
		}
		return wireReply{OK: true, Removed: &rg}
	default:
		return wireReply{Error: "unknown log request"}
	}
}

func (s *Server) reply(c net.Conn, r wireReply) {
	b, _ := json.Marshal(r)
	c.SetWriteDeadline(time.Now().Add(CallTimeout))
	c.Write(append(b, '\n'))
}

// hold counts one open session for agent for as long as the caller keeps the
// connection open. The caller's process ending closes it, so a killed session
// never keeps its place.
func (s *Server) hold(c net.Conn, agent string) {
	if s.Counters == nil || agent == "" {
		s.reply(c, wireReply{Error: "the shared counters are not available"})
		return
	}
	if !s.Counters.Open(agent) {
		s.reply(c, wireReply{Error: "session-cap"})
		return
	}
	defer s.Counters.Close(agent)
	s.reply(c, wireReply{OK: true})
	c.SetReadDeadline(time.Time{})
	io.Copy(io.Discard, io.LimitReader(c, 1<<10))
}
