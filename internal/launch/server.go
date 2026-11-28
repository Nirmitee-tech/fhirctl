package launch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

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

func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	c, err := ConnIdentity{OS: s.OS, Agents: s.Agents, Conn: conn}.Caller(ctx)
	if err != nil {
		if s.Log != nil {
			fmt.Fprintf(s.Log, "Refused a socket connection: %v\n", err)
		}
		return
	}
	s.Handler(ctx, conn, fixedIdentity{c})
}
