package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/Nirmitee-tech/fhirctl/internal/launch"
)

// refuseGatewayOn prints the R-P2 refusal and returns flag.ErrHelp (exit 2)
// when the gateway subcommand sub must not run on goos.
func refuseGatewayOn(goos, sub string, errw io.Writer) error {
	if err := launch.RefuseOn(goos, sub); err != nil {
		fmt.Fprintln(errw, err)
		return flag.ErrHelp
	}
	return nil
}

// gatewayBridge is `fhirctl gateway bridge`: it takes no arguments, ignores
// its environment and copies bytes between stdio and the fixed gateway
// socket. Only MCP bytes from the gateway reach stdout.
func gatewayBridge(args []string, in io.Reader, out, errw io.Writer) error {
	err := launch.Bridge(args, launch.RealOS(), launch.SocketPath, in, out)
	if errors.Is(err, launch.ErrBridgeArgs) {
		fmt.Fprintln(errw, "Error:", err)
		return flag.ErrHelp
	}
	return err
}
