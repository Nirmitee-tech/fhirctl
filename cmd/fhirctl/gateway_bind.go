package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwbind"
	"github.com/Nirmitee-tech/fhirctl/internal/gwrun"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck"
	"github.com/Nirmitee-tech/fhirctl/internal/inboxd"
	"github.com/Nirmitee-tech/fhirctl/internal/launch"
	"github.com/Nirmitee-tech/fhirctl/internal/policy"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// Gateway commands for the data attestation, bindings, revokes, reloads and
// the inbox service. Signing happens here in the signer's own account; the
// files reach the gateway only through the inboxes (R-V54).

const gatewayBindUsage = `Usage:
  fhirctl gateway attest --config gateway.json --key admin.key --upstream URL[,URL]
      --basis synthetic|safe-harbor|expert-determination [--basis-ref DOC]
      [--expires 365d] [--out FILE] [--passphrase-fd N]
      Sign the data attestation: the admin states that the upstream holds no
      protected health information. fhirctl does not decide what is PHI.
  fhirctl gateway bind --config gateway.json --policy POLICY --key KEY --state DIR
      --agent NAME --os-user USER --patients ID[,ID] [--person ID] [--expires 8h]
      [--renew BINDING_ID] [--keep DIR] [--passphrase-fd N]
      Sign a binding and drop it in the binding inbox. A binder binds only
      themselves; the admin key binds anyone, marked on behalf.
  fhirctl gateway revoke --config gateway.json --policy POLICY --key KEY --state DIR
      AGENT | --all [--binding ID] | --lift HASH [--passphrase-fd N]
      Sign a revoke and drop it in the revoke inbox. Only the admin key lifts.
  fhirctl gateway reload --config gateway.json --policy POLICY --key admin.key --state DIR
      [--clear-binding AGENT/OS_USER] [--passphrase-fd N]
      Tell every gateway process to load the policy again.
  fhirctl gateway inboxd [--config gateway.json --host host.json]
      Run the inbox service as the gateway user, as systemd or launchd does:
      no arguments reads /etc/fhirctl. It also hosts the one log writer.
  fhirctl gateway inboxd --config gateway.json --policy POLICY --state DIR
      [--attestation FILE] [--dev] [--once]
      Handle the inboxes without the log writer (--dev for one-user tests).

The gateway is a preview. It is for synthetic and de-identified test data only.
It must not be used with protected health information. The admin signing
no-phi is stating that the data meets this definition.
`

// exitError ends a command with a given exit code. Its text, if any, is
// printed as an error.
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }
func (e *exitError) ExitCode() int { return e.code }

// windowsRefusal is R-P2: gateway commands other than init, keygen and
// policy sign refuse on Windows with exit code 2.
func windowsRefusal(goos string) error {
	if goos == "windows" {
		return &exitError{2, inboxd.ErrUnsupported.Error()}
	}
	return nil
}

// bindFlags are the flags the signing commands share.
type bindFlags struct {
	fs                        *flag.FlagSet
	cfg, pol, sig, key, state *string
	pfd                       *int
	wait                      *time.Duration
}

func newBindFlags(name string, errw io.Writer, needKey bool) *bindFlags {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(errw)
	b := &bindFlags{fs: fs,
		cfg:   fs.String("config", "", "gateway.json from `fhirctl gateway init`"),
		pol:   fs.String("policy", "", "the signed policy file"),
		sig:   fs.String("policy-sig", "", "the policy signature (default POLICY.sig)"),
		state: fs.String("state", "", "the gateway state folder that holds the inboxes"),
	}
	if needKey {
		b.key = fs.String("key", "", "your signing key file")
		b.pfd = fs.Int("passphrase-fd", -1, "read the passphrase from this file handle (0 is standard input)")
		b.wait = fs.Duration("wait", inboxd.DefaultWait, "how long to wait for the inbox service")
	}
	return b
}

func bindUsageErr(errw io.Writer, err error) error {
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(errw, err)
	}
	fmt.Fprint(errw, gatewayBindUsage)
	return flag.ErrHelp
}

// loadPolicy reads the config and the signed policy.
func (b *bindFlags) loadPolicy(now time.Time) (*signed.Config, *policy.Policy, error) {
	cfg, err := readConfig(*b.cfg)
	if err != nil {
		return nil, nil, err
	}
	pb, err := os.ReadFile(*b.pol)
	if err != nil {
		return nil, nil, err
	}
	sigPath := *b.sig
	if sigPath == "" {
		sigPath = *b.pol + ".sig"
	}
	sb, err := os.ReadFile(sigPath)
	if err != nil {
		return nil, nil, err
	}
	p, _, err := policy.LoadSigned(pb, sb, cfg, policy.Seen{}, now)
	return cfg, p, err
}

// signer opens the key file and returns a gwbind signer: the admin when the
// key is this deployment's admin key, otherwise the person it names.
func signerFrom(cfg *signed.Config, keyPath string, fd int, in io.Reader, errw io.Writer) (gwbind.Signer, error) {
	kf, pass, err := loadSigningKey(keyPath, fd, in, errw)
	if err != nil {
		return gwbind.Signer{}, err
	}
	priv, err := kf.Open(pass)
	if err != nil {
		return gwbind.Signer{}, err
	}
	admin := kf.Role == signed.RoleAdmin && kf.KeyID == cfg.AdminKeySHA256
	if kf.Role == signed.RoleAdmin && !admin {
		return gwbind.Signer{}, fmt.Errorf("%s is an admin key for another deployment", keyPath)
	}
	return gwbind.Signer{Priv: priv, Person: kf.PersonID, Admin: admin}, nil
}

// parseLife reads a duration that may also be given in days ("365d").
func parseLife(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(d)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("--expires %q is not a number of days", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// deliver writes a signed file into an inbox and reports the outcome
// (R-V54 "Outcome").
func deliver(state string, revoke bool, data []byte, what string, wait time.Duration, out io.Writer) error {
	l := inboxd.Layout{State: state}
	dir := l.Bindings()
	if revoke {
		dir = l.Revoke()
	}
	name, err := inboxd.WriteInbox(dir, data)
	if err != nil {
		return err
	}
	d := inboxd.WaitOutcome(l, revoke, name, what, wait, false)
	fmt.Fprintln(out, d.Message)
	if d.Code != inboxd.ExitDelivered {
		return &exitError{code: d.Code}
	}
	return nil
}

func gatewayAttest(args []string, in io.Reader, out, errw io.Writer) error {
	if err := windowsRefusal(runtime.GOOS); err != nil {
		return err
	}
	fs := flag.NewFlagSet("gateway attest", flag.ContinueOnError)
	fs.SetOutput(errw)
	cfgPath := fs.String("config", "", "gateway.json")
	keyPath := fs.String("key", "", "the admin key file")
	ups := fs.String("upstream", "", "upstream FHIR base URLs this attestation covers, comma separated")
	basis := fs.String("basis", "", "synthetic, safe-harbor or expert-determination")
	ref := fs.String("basis-ref", "", "reference to the expert determination document")
	exp := fs.String("expires", "365d", "how long it lasts, at most 365d")
	admin := fs.String("admin-person", "", "the admin's person ID (default: the one in the key file)")
	outPath := fs.String("out", "", "file to write (default attestation.json next to the config)")
	pfd := fs.Int("passphrase-fd", -1, "read the passphrase from this file handle (0 is standard input)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *cfgPath == "" || *keyPath == "" || *ups == "" || *basis == "" {
		return bindUsageErr(errw, err)
	}
	life, err := parseLife(*exp)
	if err != nil {
		return err
	}
	cfg, err := readConfig(*cfgPath)
	if err != nil {
		return err
	}
	s, err := signerFrom(cfg, *keyPath, *pfd, in, errw)
	if err != nil {
		return err
	}
	if !s.Admin {
		return fmt.Errorf("%s is not this deployment's admin key; only the admin signs the attestation", *keyPath)
	}
	if *admin == "" {
		*admin = s.Person
	}
	data, a, err := gwbind.SignAttestation(s, cfg, gwbind.AttestRequest{AdminPerson: *admin, Upstreams: splitList(*ups), Basis: *basis, BasisRef: *ref, Life: life}, time.Now())
	if err != nil {
		return err
	}
	if *outPath == "" {
		*outPath = filepath.Join(filepath.Dir(*cfgPath), "attestation.json")
	}
	if err := writeNew(*outPath, data); err != nil {
		return err
	}
	fmt.Fprintf(out, "Wrote %s: no-phi, basis %s, for %s, until %s.\n%s\n", *outPath, a.Basis, strings.Join(a.Upstreams, ", "), a.NotAfter.Format(time.RFC3339), gwbind.Statement)
	return nil
}

func gatewayBind(args []string, in io.Reader, out, errw io.Writer) error {
	if err := windowsRefusal(runtime.GOOS); err != nil {
		return err
	}
	b := newBindFlags("gateway bind", errw, true)
	agent := b.fs.String("agent", "", "agent name in the policy")
	osUser := b.fs.String("os-user", "", "the agent's OS user")
	person := b.fs.String("person", "", "the person the agent acts for (default: you)")
	pats := b.fs.String("patients", "", "patient ids, comma separated")
	exp := b.fs.String("expires", "8h", "how long it lasts, at most 8h")
	renew := b.fs.String("renew", "", "issue a new binding with the same agent, person and patients")
	home, _ := os.UserHomeDir()
	keep := b.fs.String("keep", filepath.Join(home, ".fhirctl", "bindings"), "folder in your account that keeps a copy of each binding you sign")
	if err := b.fs.Parse(args); err != nil || b.fs.NArg() != 0 || *b.cfg == "" || *b.pol == "" || *b.key == "" || *b.state == "" {
		return bindUsageErr(errw, err)
	}
	now := time.Now()
	cfg, pol, err := b.loadPolicy(now)
	if err != nil {
		return err
	}
	if *renew != "" {
		old, err := readKept(*keep, *renew)
		if err != nil {
			return err
		}
		*agent, *osUser, *person, *pats = old.Agent, old.OSUser, old.Person, strings.Join(old.Patients, ",")
	}
	if *agent == "" || *osUser == "" || *pats == "" {
		return bindUsageErr(errw, errors.New("bind needs --agent, --os-user and --patients, or --renew"))
	}
	life, err := parseLife(*exp)
	if err != nil {
		return err
	}
	s, err := signerFrom(cfg, *b.key, *b.pfd, in, errw)
	if err != nil {
		return err
	}
	if *person == "" {
		*person = s.Person
	}
	data, bd, err := gwbind.SignBinding(s, cfg, pol, gwbind.BindRequest{Agent: *agent, OSUser: *osUser, Person: *person, Patients: splitList(*pats), Life: life}, now, nil)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*keep, 0o700); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(*keep, bd.ID+".json"), data); err != nil {
		return err
	}
	fmt.Fprintf(out, "Signed binding %s: agent %s (%s) acts for %s, %d patient(s), until %s.\n", bd.ID, bd.Agent, bd.OSUser, bd.Person, len(bd.Patients), bd.NotAfter.Format(time.RFC3339))
	return deliver(*b.state, false, data, "Binding", *b.wait, out)
}

// readKept reads the payload of a binding this person signed before. The
// signature is not checked again here; the gateway checks the new one.
func readKept(dir, id string) (*gwbind.Binding, error) {
	if len(id) != 32 || !signed.ValidDeploymentID(id) {
		return nil, fmt.Errorf("--renew needs a 32-character binding ID")
	}
	data, err := os.ReadFile(filepath.Join(dir, id+".json"))
	if err != nil {
		return nil, fmt.Errorf("no kept copy of binding %s in %s: %v", id, dir, err)
	}
	p, err := signed.Parse(data)
	if err != nil {
		return nil, err
	}
	var bd gwbind.Binding
	if err := json.Unmarshal(p.Body, &bd); err != nil {
		return nil, err
	}
	return &bd, nil
}

func gatewayRevoke(args []string, in io.Reader, out, errw io.Writer) error {
	if err := windowsRefusal(runtime.GOOS); err != nil {
		return err
	}
	b := newBindFlags("gateway revoke", errw, true)
	all := b.fs.Bool("all", false, "revoke every agent")
	binding := b.fs.String("binding", "", "revoke one binding of the agent only")
	lift := b.fs.String("lift", "", "lift an earlier revoke by its content hash (admin key only)")
	agent, rest := "", args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		agent, rest = args[0], args[1:]
	}
	if err := b.fs.Parse(rest); err != nil || b.fs.NArg() != 0 || *b.cfg == "" || *b.pol == "" || *b.key == "" || *b.state == "" {
		return bindUsageErr(errw, err)
	}
	req := gwbind.RevokeRequest{Kind: gwbind.KindRevoke, Agent: agent, All: *all, BindingID: *binding}
	what := "Revoke"
	if *lift != "" {
		req = gwbind.RevokeRequest{Kind: gwbind.KindLift, Lifts: *lift}
		what = "Lift"
		if agent != "" || *all || *binding != "" {
			return bindUsageErr(errw, errors.New("--lift names no agent"))
		}
	} else if (agent == "") == !*all {
		return bindUsageErr(errw, errors.New("name one AGENT, or --all"))
	}
	return signAndDeliver(b, req, what, in, out, errw)
}

func signAndDeliver(b *bindFlags, req gwbind.RevokeRequest, what string, in io.Reader, out, errw io.Writer) error {
	now := time.Now()
	cfg, pol, err := b.loadPolicy(now)
	if err != nil {
		return err
	}
	s, err := signerFrom(cfg, *b.key, *b.pfd, in, errw)
	if err != nil {
		return err
	}
	data, _, err := gwbind.SignEntry(s, cfg, pol, req, now, nil)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Signed %s entry %s.\n", strings.ToLower(what), gwbind.ContentHash(data))
	return deliver(*b.state, true, data, what, *b.wait, out)
}

func gatewayReload(args []string, in io.Reader, out, errw io.Writer) error {
	if err := windowsRefusal(runtime.GOOS); err != nil {
		return err
	}
	b := newBindFlags("gateway reload", errw, true)
	clear := b.fs.String("clear-binding", "", "clear the highest binding serial seen for AGENT/OS_USER")
	if err := b.fs.Parse(args); err != nil || b.fs.NArg() != 0 || *b.cfg == "" || *b.pol == "" || *b.key == "" || *b.state == "" {
		return bindUsageErr(errw, err)
	}
	return signAndDeliver(b, gwbind.RevokeRequest{Kind: gwbind.KindReload, ClearKey: *clear}, "Reload", in, out, errw)
}

func gatewayInboxd(args []string, _ io.Reader, out, errw io.Writer) error {
	if err := windowsRefusal(runtime.GOOS); err != nil {
		return err
	}
	b := newBindFlags("gateway inboxd", errw, false)
	att := b.fs.String("attestation", "", "the signed data attestation (default attestation.json next to the config)")
	dev := b.fs.Bool("dev", false, "one-user test mode: skips the separate-user, group and folder-mode checks")
	once := b.fs.Bool("once", false, "handle the inboxes once and exit")
	host := b.fs.String("host", "", "host.json: run as the service, hosting the log writer")
	if err := b.fs.Parse(args); err != nil || b.fs.NArg() != 0 {
		return bindUsageErr(errw, err)
	}
	if len(args) == 0 || *host != "" {
		if *b.pol != "" || *b.state != "" || *att != "" || *dev || *once {
			return bindUsageErr(errw, errors.New("with --host (or no arguments) the policy, state folder and attestation come from host.json"))
		}
		return inboxdService(*b.cfg, *host, errw)
	}
	if *b.cfg == "" || *b.pol == "" || *b.state == "" {
		return bindUsageErr(errw, nil)
	}
	now := time.Now()
	cfg, pol, err := b.loadPolicy(now)
	if err != nil {
		return err
	}
	if *att == "" {
		*att = filepath.Join(filepath.Dir(*b.cfg), "attestation.json")
	}
	ab, err := os.ReadFile(*att)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	a, err := gwbind.VerifyAttestation(ab, cfg, "", now)
	if err != nil {
		return fmt.Errorf("%s: %w", *att, err)
	}
	fmt.Fprintf(errw, "Data attestation: no-phi, basis %s, signed by %s, until %s.\n", a.Basis, a.AdminPerson, a.NotAfter.Format(time.RFC3339))
	if *dev {
		fmt.Fprintln(errw, "In --dev the agent and the gateway are one OS user, so signatures prove nothing. Use only marked test data.")
	}
	if runtime.GOOS == "darwin" {
		fmt.Fprintln(errw, "macOS support is a preview: startup checks are not yet tested with separate users on macOS.")
	}
	svc := inboxd.New(inboxd.Options{OS: inboxd.NewOS(), Layout: inboxd.Layout{State: *b.state}, Config: cfg, Policy: pol, Dev: *dev})
	if err := svc.Start(); err != nil {
		return err
	}
	defer svc.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *once {
		svc.Poll(ctx)
		fmt.Fprintf(out, "Copied %d, duplicates %d, refused %d.\n", svc.Copied, svc.Duplicates, svc.Rejected)
		return nil
	}
	return svc.Run(ctx)
}

// inboxdService is `gateway inboxd` as the service runs it: no arguments,
// the fixed config folder, the inbox service start checks, and the one log
// writer hosted in its own goroutine.
func inboxdService(cfgPath, hostPath string, errw io.Writer) error {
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
	d, err := gwrun.Load(cfgPath, hostPath, time.Now())
	if err != nil {
		return startRefused(err)
	}
	a := d.Attestation
	fmt.Fprintf(errw, "Data attestation: no-phi, basis %s, signed by %s, until %s.\n", a.Basis, a.AdminPerson, a.NotAfter.Format(time.RFC3339))
	fmt.Fprintln(errw, previewLine)
	if n := launch.PreviewNotice(runtime.GOOS); n != "" {
		fmt.Fprintln(errw, n)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	hc := &hostcheck.Checker{OS: seams.Host, Settings: d.Settings, Config: d.Config}
	if err := gwrun.Gate(hc.Check(ctx), gwrun.InboxdChecks, errw); err != nil {
		return startRefused(err)
	}
	ls, err := gwrun.OpenLogService(d, seams.Log)
	if err != nil {
		return startRefused(err)
	}
	l := d.Layout()
	svc := inboxd.New(inboxd.Options{OS: seams.Inbox, Layout: l, Config: d.Config, Policy: d.Policy, Log: ls.W, Writer: ls,
		Seen: &inboxd.RevokeStore{OS: seams.Inbox, Layout: l, Config: d.Config, Policy: d.Policy}})
	if err := svc.Start(); err != nil {
		ls.Close()
		return startRefused(err)
	}
	defer svc.Close()
	fmt.Fprintln(errw, "inboxd is running: revokes first, then bindings; the log writer is on "+filepath.Join(l.State, "log", "writer.sock")+".")
	return svc.Run(ctx)
}
