//go:build !gatewayfake

package main

import (
	"github.com/Nirmitee-tech/fhirctl/internal/gwlog"
	"github.com/Nirmitee-tech/fhirctl/internal/gwrun"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview"
	"github.com/Nirmitee-tech/fhirctl/internal/inboxd"
	"github.com/Nirmitee-tech/fhirctl/internal/launch"
)

// gatewaySeams returns the real operating-system views and the fixed config
// folder. The test-only gatewayfake build replaces this file; release
// binaries never carry that tag (check with `go version -m fhirctl`).
func gatewaySeams() (gwrun.Seams, string, error) {
	return gwrun.Seams{Host: osview.Real{}, Launch: launch.RealOS(), Inbox: inboxd.NewOS(), Log: gwlog.RealOS{}}, gwrun.ConfigDir, nil
}

// launcherAllowedEnv lists the FHIRCTL_ variables the launcher accepts: none.
var launcherAllowedEnv []string
