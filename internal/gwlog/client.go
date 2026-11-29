package gwlog

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
)

// ErrLogUnavailable is the fixed message a session gives when its record was
// not written (R-V59). The call returns no result.
var ErrLogUnavailable = errors.New("The gateway log could not be written, so nothing was returned. Check that the inbox service (inboxd) is running.")

// Client is how every gateway process writes the log: one request over the
// writer socket to inboxd. It implements gwcore.LogWriter.
type Client struct {
	Socket  string
	Timeout time.Duration // 2 seconds when zero
}

var _ gwcore.LogWriter = (*Client)(nil)
var _ gwcore.LogWriter = (*Writer)(nil)

func (c *Client) call(ctx context.Context, req wireRequest, timeout time.Duration) (wireReply, error) {
	var rep wireReply
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return rep, err
	}
	defer conn.Close()
	dl, _ := ctx.Deadline()
	conn.SetDeadline(dl)
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	b, _ := json.Marshal(req)
	// A refusing server may answer and close before reading the request, so
	// a failed write still reads the reply, which carries the reason.
	_, werr := conn.Write(append(b, '\n'))
	line, err := readLine(bufio.NewReader(conn), MaxRequest)
	if err != nil {
		if werr != nil {
			return rep, werr
		}
		return rep, err
	}
	if err := json.Unmarshal(line, &rep); err != nil {
		return rep, err
	}
	return rep, nil
}

// Append sends one record and waits up to the timeout for inboxd to say it
// is in the log and the second store. Any failure gives ErrLogUnavailable,
// wrapped with the cause for the operator's stderr.
func (c *Client) Append(ctx context.Context, r gwcore.LogRecord) error {
	_, err := c.Write(ctx, r)
	return err
}

// Write is Append that also returns the record hash.
func (c *Client) Write(ctx context.Context, r gwcore.LogRecord) (string, error) {
	t := c.Timeout
	if t <= 0 {
		t = CallTimeout
	}
	rep, err := c.call(ctx, wireRequest{Op: "append", Record: &r}, t)
	if err != nil {
		return "", fmt.Errorf("%w (%v)", ErrLogUnavailable, err)
	}
	if !rep.OK {
		return "", fmt.Errorf("%w (%s)", ErrLogUnavailable, rep.Error)
	}
	return rep.Hash, nil
}

// PruneCommit sends a signed checkpoint to inboxd and returns the removed
// range. inboxd's refusal text is returned as is.
func (c *Client) PruneCommit(ctx context.Context, signedCP []byte) (Range, error) {
	t := c.Timeout
	if t <= 0 {
		t = 30 * time.Second
	}
	rep, err := c.call(ctx, wireRequest{Op: "prune_commit", Checkpoint: signedCP}, t)
	if err != nil {
		return Range{}, fmt.Errorf("%w (%v)", ErrLogUnavailable, err)
	}
	if !rep.OK || rep.Removed == nil {
		return Range{}, errors.New(rep.Error)
	}
	return *rep.Removed, nil
}

// ErrLimit is a shared per-minute or per-day limit used up.
var ErrLimit = errors.New("limit")

// ErrSessionCap is the agent's concurrent-session cap reached.
var ErrSessionCap = errors.New("session-cap")

func (c *Client) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return CallTimeout
}

// Take counts one call against the agent's shared limits. It returns
// ErrLimit when a limit is used up, and another error when the counters
// cannot be reached; the caller must refuse the call either way.
func (c *Client) Take(ctx context.Context, agent string, perMinute, perDay int) error {
	rep, err := c.call(ctx, wireRequest{Op: "take", Agent: agent, PerMinute: perMinute, PerDay: perDay}, c.timeout())
	if err != nil {
		return err
	}
	if !rep.OK {
		if rep.Error == "limit" {
			return ErrLimit
		}
		return errors.New(rep.Error)
	}
	return nil
}

// Session returns the shared session record ID for agent and binding.
func (c *Client) Session(ctx context.Context, agent, binding string, bindingEnd time.Time) (string, bool, error) {
	rep, err := c.call(ctx, wireRequest{Op: "session", Agent: agent, Binding: binding, BindingEnd: bindingEnd}, c.timeout())
	if err != nil {
		return "", false, err
	}
	if !rep.OK {
		return "", false, errors.New(rep.Error)
	}
	return rep.Session, rep.Resumed, nil
}

// Open takes one of the agent's concurrent-session places and holds it until
// the returned closer is closed or the process ends.
func (c *Client) Open(ctx context.Context, agent string) (io.Closer, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return nil, err
	}
	dl, _ := ctx.Deadline()
	conn.SetDeadline(dl)
	b, _ := json.Marshal(wireRequest{Op: "open", Agent: agent})
	conn.Write(append(b, '\n'))
	line, err := readLine(bufio.NewReader(conn), MaxRequest)
	var rep wireReply
	if err == nil {
		err = json.Unmarshal(line, &rep)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	if !rep.OK {
		conn.Close()
		if rep.Error == "session-cap" {
			return nil, ErrSessionCap
		}
		return nil, errors.New(rep.Error)
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}
