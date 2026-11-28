package launch

import (
	"errors"
	"fmt"
	"io"
	"net"
)

// SocketPath is the gateway socket the bridge connects to. The bridge takes
// no arguments and ignores its environment (R-V5), so the path is fixed in
// the binary. A deployment that needs another path builds with
// -ldflags "-X github.com/Nirmitee-tech/fhirctl/internal/launch.SocketPath=...".
var SocketPath = "/var/run/fhirctl/gateway.sock"

// ErrBridgeArgs is returned when the bridge is given any argument.
var ErrBridgeArgs = errors.New("fhirctl gateway bridge takes no arguments. Put only its absolute path in the MCP client config")

// Bridge connects stdin and stdout to the gateway socket at path and copies
// bytes until the gateway closes the connection. It reads no environment
// variable and writes nothing of its own to stdout. Errors go back to the
// caller, which prints them to stderr.
func Bridge(args []string, v OS, path string, stdin io.Reader, stdout io.Writer) error {
	if len(args) > 0 {
		return ErrBridgeArgs
	}
	conn, err := v.Dial(path)
	if err != nil {
		return fmt.Errorf("cannot reach the gateway service at %s (%v). Ask the admin to run fhirctl gateway doctor to see whether the service is running", path, err)
	}
	defer conn.Close()

	go func() {
		io.Copy(conn, stdin)
		// The client closed its side. Tell the gateway, and keep reading
		// its last answers.
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}()
	// The session ends when the gateway closes the connection. The stdin
	// copy may stay blocked on a read; the process exits after this returns.
	if _, err = io.Copy(stdout, conn); err != nil && !errors.Is(err, net.ErrClosed) {
		return fmt.Errorf("the connection to the gateway broke: %v", err)
	}
	return nil
}
