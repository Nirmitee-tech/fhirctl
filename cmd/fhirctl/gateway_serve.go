package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/gwrun"
	"github.com/Nirmitee-tech/fhirctl/internal/gwserve"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck"
	"github.com/Nirmitee-tech/fhirctl/internal/launch"
	"github.com/Nirmitee-tech/fhirctl/internal/mcp"
	"github.com/Nirmitee-tech/fhirctl/internal/policy"
)

// gatewayOS is replaced in tests to reach the Windows refusal on any system.
var gatewayOS gwserve.OS = gwserve.RealOS{}

const serveUsage = `Usage:
  fhirctl gateway serve --socket [--config FILE --host FILE]
      Run as the gateway user by systemd or launchd. Serves the read-only
      agent tools on the gateway socket; each caller is identified by the
      socket's peer credentials. Reads /etc/fhirctl/gateway.json and
      /etc/fhirctl/host.json unless --config and --host are given.
  fhirctl gateway serve --stdio
      Run only by the sudo launcher rule, as the gateway user, with no other
      arguments. The caller is the verified SUDO_UID user.
  fhirctl gateway serve --stdio --dev --policy FILE --agent NAME --upstream URL --patient ID[,ID] --log FILE [--person ID]
      One-user test mode over stdio. Signatures prove nothing.

The gateway is a preview for synthetic or de-identified test data only. It
must never be used with protected health information (PHI). Outside --dev it
starts only when every host check, the signed policy and the data
attestation pass, and inboxd is running.
`

const devWarning = "fhirctl gateway: --dev mode. Signatures prove nothing, the policy is not signature-checked, the binding comes from flags, and nothing is revoked. Do not use with PHI."

const previewLine = "fhirctl gateway: preview. For synthetic or de-identified test data only; never use it with PHI."

func gatewayServe(args []string, in io.Reader, out, errw io.Writer) error {
	if err := gwserve.CheckPlatform(gatewayOS); err != nil {
		fmt.Fprintln(errw, err)
		return flag.ErrHelp
	}
	fs := flag.NewFlagSet("gateway serve", flag.ContinueOnError)
	fs.SetOutput(errw)
	fs.Usage = func() { fmt.Fprint(errw, serveUsage) }
	stdio := fs.Bool("stdio", false, "serve over standard input and output")
	socket := fs.Bool("socket", false, "serve on the gateway socket (as the gateway user)")
	cfgPath := fs.String("config", "", "gateway.json (--socket only; default in /etc/fhirctl)")
	hostPath := fs.String("host", "", "host.json (--socket only; default in /etc/fhirctl)")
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
	if *stdio == *socket {
		return errors.New("fhirctl gateway serve needs exactly one of --stdio and --socket; the HTTP transport is not built yet")
	}
	if !*dev {
		if *polPath != "" || *agent != "" || *upstream != "" || *patients != "" || *logPath != "" || *person != "" {
			return errors.New("--policy, --agent, --upstream, --patient, --log and --person are --dev flags; outside --dev they come from the signed files")
		}
		if *socket {
			return serveSocket(*cfgPath, *hostPath, errw)
		}
		if *cfgPath != "" || *hostPath != "" {
			return errors.New("--config and --host are never accepted with --stdio; the paths are fixed at install")
		}
		return serveStdio(append([]string{"gateway", "serve"}, args...), in, out, errw)
	}
	if *socket {
		return errors.New("--socket has no --dev form; use --stdio --dev")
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

// startRefused is how a service exits after a failed start check: 78 on
// Linux, which the systemd unit does not restart, and 0 on macOS, which
// launchd does not restart. Either way sessions fail closed.
func startRefused(err error) error {
	code := 1
	switch runtime.GOOS {
	case "linux":
		code = 78
	case "darwin":
		code = 0
	}
	return &exitError{code, err.Error()}
}

// openGateway loads the signed files, runs every startup gate and opens the
// parts.
func openGateway(ctx context.Context, seams gwrun.Seams, cfgPath, hostPath string, errw io.Writer) (*gwrun.Gateway, error) {
	d, err := gwrun.Load(cfgPath, hostPath, time.Now())
	if err != nil {
		return nil, err
	}
	// The attestation is the first line on stderr, then the preview notice.
	fmt.Fprintf(errw, "Data attestation: no-phi, basis %s, signed by %s, until %s.\n", d.Attestation.Basis, d.Attestation.AdminPerson, d.Attestation.NotAfter.Format(time.RFC3339))
	fmt.Fprintln(errw, previewLine)
	hc := &hostcheck.Checker{OS: seams.Host, Settings: d.Settings, Config: d.Config}
	return gwrun.Open(ctx, d, seams, hc, errw)
}

// serveSocket is `gateway serve --socket`, run by systemd or launchd as the
// gateway user.
func serveSocket(cfgPath, hostPath string, errw io.Writer) error {
	seams, dir, err := gatewaySeams()
	if err != nil {
		return err
	}
	if cfgPath == "" {
		cfgPath = filepath.Join(dir, gwrun.ConfigFile)
	}
	if hostPath == "" {
		hostPath = filepath.Join(dir, gwrun.HostFile)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	g, err := openGateway(ctx, seams, cfgPath, hostPath, errw)
	if err != nil {
		return startRefused(err)
	}
	if n := launch.PreviewNotice(runtime.GOOS); n != "" {
		fmt.Fprintln(errw, n)
	}
	if fi, err := os.Lstat(launch.SocketPath); err == nil && fi.Mode()&os.ModeSocket != 0 {
		os.Remove(launch.SocketPath) // a socket left by a crash
	}
	// Any local user may connect; each connection is identified by its
	// peer credentials and refused unless it is the agent user.
	ln, err := seams.Launch.Listen(launch.SocketPath, 0o666)
	if err != nil {
		return startRefused(fmt.Errorf("cannot listen on %s: %v", launch.SocketPath, err))
	}
	fmt.Fprintf(errw, "Serving on %s.\n", launch.SocketPath)
	return g.ServeSocket(ctx, ln)
}

// serveStdio is `gateway serve --stdio` under the sudo launcher rule. Only
// MCP bytes go to out; every message goes to errw.
func serveStdio(argv []string, in io.Reader, out, errw io.Writer) error {
	if err := launch.CheckInvocation(argv, launch.LauncherArgs, os.Environ(), launcherAllowedEnv); err != nil {
		return err
	}
	seams, dir, err := gatewaySeams()
	if err != nil {
		return err
	}
	if err := launch.Prepare(seams.Launch); err != nil {
		return err
	}
	// The agent can signal only its own sudo process, which relays these;
	// a session ignores them.
	ignoreStopSignals()
	ctx := context.Background()
	g, err := openGateway(ctx, seams, filepath.Join(dir, gwrun.ConfigFile), filepath.Join(dir, gwrun.HostFile), errw)
	if err != nil {
		return err
	}
	id, err := g.SudoIdentity()
	if err != nil {
		return err
	}
	return g.Serve(ctx, id, in, out)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
