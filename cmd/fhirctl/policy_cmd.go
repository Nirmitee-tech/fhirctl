package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/policy"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

const policyUsage = `Usage:
  fhirctl policy check FILE [--config gateway.json [--sig FILE.sig] [--last-serial N]]
      Explain each rule, warn on risky ones and refuse leaky ones. With
      --config, also check the signature, the serial and the expiry date.
  fhirctl policy sign FILE --config gateway.json --key admin.key [--out FILE.sig] [--passphrase-fd N]
      Sign a policy with the deployment's admin key. Writes FILE.sig.
  fhirctl policy example NAME
      Print a shipped example policy. Names: %s.

The gateway that enforces policies is a preview: never use it with PHI.
`

func policyHelp(errw io.Writer) error {
	fmt.Fprintf(errw, policyUsage, joinNames(policy.ExampleNames()))
	return flag.ErrHelp
}

func joinNames(n []string) string {
	s := ""
	for i, x := range n {
		if i > 0 {
			s += ", "
		}
		s += x
	}
	return s
}

func cmdPolicy(args []string, in io.Reader, out, errw io.Writer) error {
	if len(args) == 0 {
		return policyHelp(errw)
	}
	switch args[0] {
	case "check":
		return policyCheck(args[1:], out, errw)
	case "sign":
		return policySign(args[1:], in, out, errw)
	case "example":
		if len(args) != 2 {
			return policyHelp(errw)
		}
		b, ok := policy.Examples()[args[1]]
		if !ok {
			return fmt.Errorf("no example named %q; the examples are %s", args[1], joinNames(policy.ExampleNames()))
		}
		_, err := out.Write(b)
		return err
	default:
		return policyHelp(errw)
	}
}

// splitFile pulls the one positional argument out, so flags may come before
// or after it.
func splitFile(fs *flag.FlagSet, args []string) (string, error) {
	var file string
	for {
		if err := fs.Parse(args); err != nil {
			return "", err
		}
		if fs.NArg() == 0 {
			break
		}
		if file != "" {
			return "", errors.New("give one policy file")
		}
		file, args = fs.Arg(0), fs.Args()[1:]
	}
	if file == "" {
		return "", errors.New("give the policy file to use")
	}
	return file, nil
}

func readConfig(path string) (*signed.Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return signed.ParseConfig(b)
}

func policyCheck(args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("policy check", flag.ContinueOnError)
	fs.SetOutput(errw)
	cfgPath := fs.String("config", "", "gateway.json; when given, the signature is checked too")
	sigPath := fs.String("sig", "", "signature file (default FILE.sig)")
	last := fs.Int64("last-serial", 0, "the highest serial already used; a lower one is refused")
	file, err := splitFile(fs, args)
	if err != nil {
		fmt.Fprintln(errw, err)
		return policyHelp(errw)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	p, err := policy.Parse(b)
	if err != nil {
		return err
	}
	r := policy.Check(p)
	for _, n := range r.Notes {
		fmt.Fprintln(out, n)
	}
	for _, w := range r.Warnings {
		fmt.Fprintln(out, "Warning:", w)
	}
	for _, x := range r.Refusals {
		fmt.Fprintln(out, "Refused:", x)
	}
	if *cfgPath != "" {
		cfg, err := readConfig(*cfgPath)
		if err != nil {
			return err
		}
		if *sigPath == "" {
			*sigPath = file + ".sig"
		}
		sig, err := os.ReadFile(*sigPath)
		if err != nil {
			return fmt.Errorf("reading the signature: %w; sign the policy with `fhirctl policy sign`", err)
		}
		if _, h, err := policy.LoadSigned(b, sig, cfg, policy.Seen{Serial: *last}, time.Now()); err != nil {
			return err
		} else {
			fmt.Fprintf(out, "Signature: valid, by the admin key of deployment %q. Policy SHA-256 %s.\n", cfg.DeploymentName, h)
		}
	}
	if !r.OK() {
		fmt.Fprintf(out, "%d refusals. Fix them before signing.\n", len(r.Refusals))
		return errFound
	}
	fmt.Fprintf(out, "Policy check passed with %d warnings.\n", len(r.Warnings))
	return nil
}

func policySign(args []string, in io.Reader, out, errw io.Writer) error {
	fs := flag.NewFlagSet("policy sign", flag.ContinueOnError)
	fs.SetOutput(errw)
	cfgPath := fs.String("config", "", "gateway.json from `fhirctl gateway init`")
	keyPath := fs.String("key", "", "the admin key file from `fhirctl gateway init`")
	outPath := fs.String("out", "", "signature file to write (default FILE.sig)")
	pfd := fs.Int("passphrase-fd", -1, "read the passphrase from this file handle (0 is standard input)")
	file, err := splitFile(fs, args)
	if err != nil || *cfgPath == "" || *keyPath == "" {
		if err != nil {
			fmt.Fprintln(errw, err)
		}
		return policyHelp(errw)
	}
	cfg, err := readConfig(*cfgPath)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	kf, pass, err := loadSigningKey(*keyPath, *pfd, in, errw)
	if err != nil {
		return err
	}
	if kf.Role != signed.RoleAdmin || kf.KeyID != cfg.AdminKeySHA256 {
		return fmt.Errorf("%s is not this deployment's admin key: its SHA-256 is not admin_key_sha256 in %s", *keyPath, *cfgPath)
	}
	priv, err := kf.Open(pass)
	if err != nil {
		return err
	}
	sig, err := policy.Sign(b, priv, cfg)
	if err != nil {
		return err
	}
	if *outPath == "" {
		*outPath = file + ".sig"
	}
	if err := os.WriteFile(*outPath, sig, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(out, "Signed %s for deployment %q. Wrote %s.\nPolicy SHA-256 %s.\n", file, cfg.DeploymentName, *outPath, policy.Hash(b))
	return nil
}
