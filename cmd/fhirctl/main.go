// Command fhirctl is the CLI. Each command is a small function so tests can call run() directly.
package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Nirmitee-tech/fhirctl/internal/audit"
	"github.com/Nirmitee-tech/fhirctl/internal/mask"
	"github.com/Nirmitee-tech/fhirctl/internal/ndjson"
	"github.com/Nirmitee-tech/fhirctl/internal/tenant"
)

// Set at release time by GoReleaser through -ldflags -X. Dev builds keep these defaults.
var (
	version = "0.0.0-dev"
	commit  = "none"
	date    = "unknown"
)

// versionLine is what `fhirctl version` prints.
func versionLine() string {
	return fmt.Sprintf("fhirctl %s (commit %s, built %s)", version, commit, date)
}

const usage = `fhirctl: move, check and safely share FHIR data.

Commands:
  fhirctl export --from URL --types Patient,Observation --out DIR
                                     Save resources from a server to NDJSON files.
                                     Add --since TIME|DATE|last for changed records only.
  fhirctl import --to URL DIR        Load NDJSON files into a server. Re-run to resume.
  fhirctl copy --from URL --to URL --types T1,T2
                                     Copy resources from one server to another.
  fhirctl diff DIR_A DIR_B           Show missing, extra and changed resources.
  fhirctl validate DIR               Structural check of NDJSON files.
  fhirctl protect IN OUT [--allow-labels PSY,HIV] [--dates replace|shift --shift-days N]
                                     Withhold labeled records and remove identifiers
                                     from free text. Not HIPAA Safe Harbor.
  fhirctl flatten IN OUT --format csv
                                     One CSV per type with fixed columns. Holds PHI
                                     unless IN was protected first.
  fhirctl seed --out DIR [--patients N] [--seed S] [--notes] [--to URL]
                                     Make synthetic test data. Not clinically realistic.
  fhirctl patch-check --resource FILE --patch FILE [--allow Patient.telecom,...]
                                     Show which element paths a FHIRPath Patch changes.
                                     Refuses functions and paths not in --allow.
  fhirctl verify-summary DIR PUB     Check a signed run-summary.json and the files it lists.
  fhirctl version                    Show the version, commit and build date.
  fhirctl mask < in.ndjson > out     Remove direct identifiers from each resource.
  fhirctl audit keygen <name>        Make <name>.key and <name>.pub for signing audit logs.
  fhirctl audit keygen --keystore NAME
                                     Keep the private key in the OS keystore; write NAME.pub.
                                     Then sign with --audit-key keystore:NAME.
  fhirctl audit verify <log> <pub>   Check that an audit log has not been changed.
  fhirctl gateway init --deployment NAME
                                     Make the deployment ID and admin key for the
                                     agent gateway (a preview, never for PHI).
  fhirctl gateway keygen --person ID Make a binder, approver or revoker signing key.
  fhirctl gateway serve --socket | --stdio | --stdio --dev ...
                                     Preview read-only agent gateway (never for PHI).
                                     Synthetic data only, never PHI.
  fhirctl gateway verify-log ...     Check the gateway log against its second store (preview).
  fhirctl gateway report ...         Access report for a patient, session or refusals (preview).
  fhirctl gateway prune prepare|commit, gateway checkpoint sign, gateway export
                                     Remove old log records under an admin-signed checkpoint.
  fhirctl gateway attest|bind|revoke|reload|inboxd
                                     Sign the no-PHI attestation, bindings and revokes,
                                     and run the inbox service (preview, no PHI).
  sudo fhirctl gateway install --config gateway.json --host host.json --key admin.key
                                     Run the host checks as root and sign the host-check
                                     record (preview; never use with PHI).
  fhirctl gateway doctor --config gateway.json --host host.json [--dev]
                                     Run the gateway's startup checks without starting it.
  fhirctl gateway bridge             Connect an MCP client's stdio to the gateway socket
                                     (preview; Linux and macOS only).
  fhirctl policy check FILE          Explain an agent policy and refuse leaky rules.
  fhirctl policy sign FILE --config gateway.json --key admin.key
                                     Sign an agent policy with the admin key.

Login: set FHIRCTL_FROM_TOKEN / FHIRCTL_TO_TOKEN for a bearer token, or
FHIRCTL_FROM_CLIENT_ID, _CLIENT_SECRET, _TOKEN_URL and _SCOPE for OAuth client
credentials. Set FHIRCTL_FROM_AUTH / FHIRCTL_TO_AUTH to one of: token, oauth,
aws, gcp, gcp-metadata, azure, azure-mi. Secrets are read from the environment only.

Network: FHIRCTL_PROXY, FHIRCTL_CA_FILE, FHIRCTL_CA_REPLACE=1, FHIRCTL_CLIENT_CERT,
FHIRCTL_CLIENT_KEY, FHIRCTL_MIN_TLS (1.2 or 1.3), FHIRCTL_INSECURE=1 (test labs only).

Tenants: set FHIRCTL_TENANT=ID to keep output, checkpoint, audit and key paths
inside FHIRCTL_HOME/tenants/ID (FHIRCTL_HOME defaults to ~/.fhirctl).
Keystore: FHIRCTL_KEYSTORE=file with FHIRCTL_KEYSTORE_PASSPHRASE uses an encrypted file.

Exit codes: 0 success, 1 problems found or a run failed, 2 wrong usage.
`

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, in io.Reader, out, errw io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(errw, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "version":
		fmt.Fprintln(out, versionLine())
	case "mask":
		err = cmdMask(in, out, errw)
	case "audit":
		err = cmdAudit(args[1:], out)
	case "export":
		err = cmdExport(args[1:], out)
	case "import":
		err = cmdImport(args[1:], out)
	case "copy":
		err = cmdCopy(args[1:], out)
	case "diff":
		err = cmdDiff(args[1:], out)
	case "validate":
		err = cmdValidate(args[1:], out)
	case "protect":
		err = cmdProtect(args[1:], out)
	case "seed":
		err = cmdSeed(args[1:], out)
	case "verify-summary":
		err = cmdVerifySummary(args[1:], out)
	case "flatten":
		err = cmdFlatten(args[1:], out)
	case "gateway":
		err = cmdGateway(args[1:], in, out, errw)
	case "policy":
		err = cmdPolicy(args[1:], in, out, errw)
	case "patch-check":
		err = cmdPatchCheck(args[1:], out)
	default:
		fmt.Fprintf(errw, "Unknown command %q.\n\n%s", args[0], usage)
		return 2
	}
	if errors.Is(err, errFound) {
		return 1
	}
	var ec interface{ ExitCode() int }
	if errors.As(err, &ec) {
		if err.Error() != "" {
			fmt.Fprintln(errw, "Error:", err)
		}
		return ec.ExitCode()
	}
	if errors.Is(err, flag.ErrHelp) {
		return 2
	}
	if err != nil {
		fmt.Fprintln(errw, "Error:", err)
		return 1
	}
	return 0
}

func cmdMask(in io.Reader, out, errw io.Writer) error {
	w := bufio.NewWriterSize(out, 1<<20)
	bad := 0
	n, err := ndjson.Read(in, func(_ int, raw []byte) error {
		m, err := mask.Resource(raw)
		if err != nil {
			return err
		}
		_, err = w.Write(append(m, '\n'))
		return err
	}, func(e *ndjson.LineError) {
		bad++
		fmt.Fprintf(errw, "Skipped %v. Fix the line and run again.\n", e)
	})
	if ferr := w.Flush(); err == nil {
		err = ferr
	}
	fmt.Fprintf(errw, "Masked %d resources, skipped %d bad lines.\n", n, bad)
	return err
}

func cmdAudit(args []string, out io.Writer) error {
	if len(args) == 3 && args[0] == "keygen" && args[1] == "--keystore" {
		pubPath, err := keygenKeystore(getenv, args[2])
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Stored the private key in the keystore as %q and wrote %s. Use --audit-key keystore:%s.\n", args[2], pubPath, args[2])
		return nil
	}
	if len(args) == 2 && args[0] == "keygen" {
		base := args[1]
		if err := inTenant(tenant.KeysDir, &base); err != nil {
			return err
		}
		args = []string{"keygen", base}
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			return err
		}
		if err := os.WriteFile(args[1]+".key", []byte(hex.EncodeToString(priv)), 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(args[1]+".pub", []byte(hex.EncodeToString(pub)), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "Wrote %s.key (keep it secret) and %s.pub.\n", args[1], args[1])
		return nil
	}
	if len(args) == 3 && args[0] == "verify" {
		pubHex, err := os.ReadFile(args[2])
		if err != nil {
			return err
		}
		pub, err := hex.DecodeString(strings.TrimSpace(string(pubHex)))
		if err != nil {
			return errors.New("public key file is not hex. Use the .pub file from 'fhirctl audit keygen'")
		}
		f, err := os.Open(args[1])
		if err != nil {
			return err
		}
		defer f.Close()
		n, last, err := audit.Verify(f, ed25519.PublicKey(pub))
		if err != nil {
			return fmt.Errorf("%w. %d records were valid before the problem", err, n)
		}
		fmt.Fprintf(out, "OK: %d records verified. Last hash %s. Keep this hash elsewhere to detect records deleted from the end.\n", n, last)
		return nil
	}
	return errors.New("use 'fhirctl audit keygen <name>', 'fhirctl audit keygen --keystore NAME' or 'fhirctl audit verify <log> <pub>'")
}
