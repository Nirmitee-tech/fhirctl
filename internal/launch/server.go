package launch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
)

// Handler serves one identified session. id returns the Caller already
// checked by the server; the handler owns conn until it returns.
type Handler func(ctx context.Context, conn net.Conn, id gwcore.IdentitySource)

// Server is the socket side of the socket launcher. For each connection it
// reads the peer credentials, refuses callers it cannot identify, callers
// running as its own user and callers not mapped to an agent, and passes the
// rest to Handler.
type Server struct {
	OS      OS
	Agents  Agents
	Handler Handler
	// Log receives one plain line per refused connection. It must be the
	// gateway's stderr or log, never the connection: nothing but MCP bytes
	// may reach the client.
	Log io.Writer
}

// fixedIdentity is the IdentitySource handed to the handler: the Caller the
// server established at accept time.
type fixedIdentity struct{ c gwcore.Caller }

func (f fixedIdentity) Caller(ctx context.Context) (gwcore.Caller, error) {
	if err := ctx.Err(); err != nil {
		return gwcore.Caller{}, err
	}
	return f.c, nil
}

// Serve accepts connections on ln until ctx ends or ln fails. It closes ln
// and waits for the running handlers before it returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if s.OS == nil || s.Handler == nil {
		return errors.New("socket server needs an OS and a handler")
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	defer ln.Close()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accepting gateway connections: %w", err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.serveConn(ctx, conn)
		}()
	}
}

// MsgNotAgent is the refusal a caller sees when its OS user is not an agent
// of this gateway. The detailed reason goes only to the gateway's log.
const MsgNotAgent = "This OS user is not an agent of this gateway. Ask the admin which user the agent must run as."

// refusalLine is one JSON-RPC error line, so an MCP client shows the reason.
var refusalLine = []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"` + MsgNotAgent + `"}}` + "\n")

func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	c, err := ConnIdentity{OS: s.OS, Agents: s.Agents, Conn: conn}.Caller(ctx)
	if err != nil {
		if s.Log != nil {
			fmt.Fprintf(s.Log, "Refused a socket connection: %v\n", err)
		}
		refuseConn(conn)
		return
	}
	defer conn.Close()
	s.Handler(ctx, conn, fixedIdentity{c})
}

// refuseConn sends the refusal line, ends the write side, and drains what the
// caller already sent for a moment before closing. Closing with unread data
// makes Linux send a reset, which can discard the line before the caller
// reads it (seen in the Linux trial, 29 Nov 2026). The drain is bounded.
func refuseConn(conn net.Conn) {
	conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	conn.Write(refusalLine)
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	io.Copy(io.Discard, io.LimitReader(conn, 1<<16))
	conn.Close()
}
