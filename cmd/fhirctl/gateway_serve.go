package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/gwserve"
	"github.com/Nirmitee-tech/fhirctl/internal/mcp"
	"github.com/Nirmitee-tech/fhirctl/internal/policy"
)

// gatewayOS is replaced in tests to reach the Windows refusal on any system.
var gatewayOS gwserve.OS = gwserve.RealOS{}

const serveUsage = `Usage:
  fhirctl gateway serve --stdio --dev --policy FILE --agent NAME --upstream URL --patient ID[,ID] --log FILE [--person ID]
      Serve the read-only agent tools over stdio (preview, synthetic data only).
      Only --dev runs in this release: the binding store, revoke store, log
      writer and startup checks are not built yet, so without --dev it refuses.
`

const devWarning = "fhirctl gateway: --dev mode. Signatures prove nothing, the policy is not signature-checked, the binding comes from flags, and nothing is revoked. Do not use with PHI."

const notBuilt = "fhirctl gateway serve without --dev needs the signed binding store, the revoke store, the inbox heartbeat, the single log writer and the startup checks, which are not built yet. Only --dev runs in this release"

func gatewayServe(args []string, in io.Reader, out, errw io.Writer) error {
	if err := gwserve.CheckPlatform(gatewayOS); err != nil {
		fmt.Fprintln(errw, err)
		return flag.ErrHelp
	}
	fs := flag.NewFlagSet("gateway serve", flag.ContinueOnError)
	fs.SetOutput(errw)
	fs.Usage = func() { fmt.Fprint(errw, serveUsage) }
	stdio := fs.Bool("stdio", false, "serve over standard input and output")
	dev := fs.Bool("dev", false, "development mode with stand-in parts")
	polPath := fs.String("policy", "", "policy file")
	agent := fs.String("agent", "", "agent name in the policy")
	upstream := fs.String("upstream", "", "FHIR server base URL")
	patients := fs.String("patient", "", "bound patient ids, comma separated")
	person := fs.String("person", "", "person the agent acts for (default: the agent's first person)")
	logPath := fs.String("log", "", "log file (JSON lines, mode 0600)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if !*stdio {
		return errors.New("fhirctl gateway serve needs --stdio; the HTTP transport is not built yet")
	}
	if !*dev {
		return errors.New(notBuilt)
	}
	if *polPath == "" || *agent == "" || *upstream == "" || *patients == "" || *logPath == "" {
		fs.Usage()
		return flag.ErrHelp
	}
	polBytes, err := os.ReadFile(*polPath)
	if err != nil {
		return fmt.Errorf("policy file %s could not be read", *polPath)
	}
	pol, err := policy.Parse(polBytes)
	if err != nil {
		return err
	}
	a, err := pol.Agent(*agent)
	if err != nil {
		return err
	}
	var refs []string
	for _, id := range strings.Split(*patients, ",") {
		if id = strings.TrimSpace(id); id == "" {
			continue
		}
		if len(a.BindablePatients) > 0 && !contains(a.BindablePatients, id) && !contains(a.BindablePatients, "Patient/"+id) {
			return fmt.Errorf("patient %s is not under bindable_patients for agent %s", id, *agent)
		}
		refs = append(refs, "Patient/"+id)
	}
	if len(refs) == 0 {
		return errors.New("--patient names no patient")
	}
	who := *person
	if who == "" && len(a.Persons) > 0 {
		who = a.Persons[0]
	}
	if !contains(a.Persons, who) {
		return fmt.Errorf("person %q is not allowed for agent %s", who, *agent)
	}
	lw, err := gwserve.OpenFileLog(*logPath)
	if err != nil {
		return fmt.Errorf("log file %s could not be opened", *logPath)
	}
	defer lw.Close()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	base := strings.TrimRight(*upstream, "/")
	ctx := context.Background()
	svc, err := gwserve.New(ctx, gwserve.Config{
		Policy:     pol,
		PolicyHash: policy.Hash(polBytes),
		Agent:      *agent,
		Identity:   gwserve.DevIdentity{OS: gatewayOS},
		Bindings: gwserve.StaticBinding{B: gwcore.Binding{
			ID: "dev", Person: who, Signer: "dev", PatientRefs: refs, NotAfter: time.Now().Add(8 * time.Hour),
		}},
		Revoke:       gwserve.NeverRevoked{},
		Heartbeat:    gwserve.FreshHeartbeat{},
		Log:          lw,
		Upstream:     gwserve.FHIRUpstream{C: fhir.New(base, nil)},
		UpstreamBase: base,
		HMACKey:      key,
		Dev:          true,
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(errw, devWarning)
	srv := &mcp.Server{Name: "fhirctl-gateway", Version: version, H: svc}
	return srv.Serve(ctx, in, out)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
