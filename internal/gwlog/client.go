package gwlog

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
