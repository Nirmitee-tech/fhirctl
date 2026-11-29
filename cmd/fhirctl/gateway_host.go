package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/Nirmitee-tech/fhirctl/internal/gwrun"
	"io"
	"os"
	"path/filepath"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// gateway install and gateway doctor. Both run the host checks of package
// hostcheck; install runs the root-only ones too and signs the host-check
// record. The gateway itself is a preview and must not be used with PHI.

const gatewayHostUsage = `Usage:
  sudo fhirctl gateway install --config gateway.json --host host.json --key admin.key [--passphrase-fd N]
      Run every host check as root, then write the host-check record signed
      with the admin key to the path named in host.json.
  fhirctl gateway doctor --config gateway.json --host host.json [--dev]
      Run the checks the gateway runs at start, without starting it.
`

var errChecksFailed = errors.New("one or more host checks failed; see the FAIL lines above")

func loadHostFiles(cfgPath, hostPath string) (*signed.Config, *hostcheck.Settings, error) {
	cb, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := signed.ParseConfig(cb)
	if err != nil {
		return nil, nil, err
	}
	hb, err := os.ReadFile(hostPath)
	if err != nil {
		return nil, nil, err
	}
	s, err := hostcheck.ParseSettings(hb)
	if err != nil {
		return nil, nil, err
	}
	return cfg, s, nil
}

func printChecks(out io.Writer, cs []gwcore.StartupCheck) {
	for _, c := range cs {
		switch {
		case !c.OK:
			fmt.Fprintf(out, "FAIL  %s: %s\n", c.Name, c.Message)
		case c.Message != "":
			fmt.Fprintf(out, "WARN  %s: %s\n", c.Name, c.Message)
		default:
			fmt.Fprintf(out, "OK    %s\n", c.Name)
		}
	}
}

func gatewayDoctor(args []string, out, errw io.Writer) error {
	return gatewayDoctorWith(osview.Real{}, nil, args, out, errw)
}

func gatewayDoctorWith(o osview.OS, dial hostcheck.DialFunc, args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("gateway doctor", flag.ContinueOnError)
	fs.SetOutput(errw)
	cfgPath := fs.String("config", "gateway.json", "the gateway config")
	hostPath := fs.String("host", "host.json", "the host settings")
	dev := fs.Bool("dev", false, "check a --dev setup (most checks are skipped)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		fmt.Fprint(errw, gatewayHostUsage)
		return flag.ErrHelp
	}
	cfg, s, err := loadHostFiles(*cfgPath, *hostPath)
	if err != nil {
		return err
	}
	c := &hostcheck.Checker{OS: o, Settings: s, Config: cfg, Dev: *dev, Dial: dial}
	cs := c.Check(context.Background())
	fmt.Fprintln(out, "The gateway is a preview. Do not use it with PHI.")
	printChecks(out, cs)
	fmt.Fprintln(out, logSpaceLine(s, gwrun.FreeSpace))
	if hostcheck.Failed(cs) {
		return errChecksFailed
	}
	fmt.Fprintln(out, "All host checks passed.")
	return nil
}

// logSpaceLine reports free space on the log volume against log.free_floor
// (R-V50). It is information only: below the floor, new sessions are refused.
func logSpaceLine(s *hostcheck.Settings, free func(string) (uint64, error)) string {
	if s == nil || s.Log.File == "" {
		return "Log space: no log file is set."
	}
	floor := s.Log.FreeFloor
	if floor <= 0 {
		floor = gwrun.DefaultFreeFloor
	}
	n, err := free(filepath.Dir(s.Log.File))
	if err != nil {
		return fmt.Sprintf("Log space: could not be read (%v).", err)
	}
	if n < uint64(floor) {
		return fmt.Sprintf("Log space: %d MiB free, below the floor of %d MiB. New sessions are refused until space is freed.", n>>20, floor>>20)
	}
	return fmt.Sprintf("Log space: %d MiB free (floor %d MiB).", n>>20, floor>>20)
}

func gatewayInstall(args []string, in io.Reader, out, errw io.Writer) error {
	return gatewayInstallWith(osview.Real{}, nil, args, in, out, errw)
}

func gatewayInstallWith(o osview.OS, dial hostcheck.DialFunc, args []string, in io.Reader, out, errw io.Writer) error {
	fs := flag.NewFlagSet("gateway install", flag.ContinueOnError)
	fs.SetOutput(errw)
	cfgPath := fs.String("config", "gateway.json", "the gateway config")
	hostPath := fs.String("host", "host.json", "the host settings")
	keyPath := fs.String("key", "", "the admin key file that signs the host-check record")
	pfd := fs.Int("passphrase-fd", -1, "read the passphrase from this file handle (0 is standard input)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *keyPath == "" {
		fmt.Fprint(errw, gatewayHostUsage)
		return flag.ErrHelp
	}
	cfg, s, err := loadHostFiles(*cfgPath, *hostPath)
	if err != nil {
		return err
	}
	c := &hostcheck.Checker{OS: o, Settings: s, Config: cfg, Dial: dial}
	cs, rec := c.Install(context.Background())
	fmt.Fprintln(out, "The gateway is a preview. Do not use it with PHI.")
	printChecks(out, cs)
	if rec == nil {
		return fmt.Errorf("install refused: %w", errChecksFailed)
	}
	kf, pass, err := loadSigningKey(*keyPath, *pfd, in, errw)
	if err != nil {
		return err
	}
	if kf.KeyID != cfg.AdminKeySHA256 {
		return fmt.Errorf("%s is not the admin key named in %s", *keyPath, *cfgPath)
	}
	priv, err := kf.Open(pass)
	if err != nil {
		return err
	}
	data, err := rec.Sign(priv)
	if err != nil {
		return err
	}
	if err := writeRecord(s.HostCheckFile, data); err != nil {
		return err
	}
	fmt.Fprintf(out, "Wrote the signed host-check record to %s.\n", s.HostCheckFile)
	return nil
}

// writeRecord replaces the record through a temporary name and a rename, so
// a reader never sees half a file. It is mode 0644: the gateway user reads it.
func writeRecord(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".host-check-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
