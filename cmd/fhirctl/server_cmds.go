package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	neturl "net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/audit"
	"github.com/Nirmitee-tech/fhirctl/internal/cloud/aws"
	"github.com/Nirmitee-tech/fhirctl/internal/cloud/azure"
	"github.com/Nirmitee-tech/fhirctl/internal/cloud/gcp"
	"github.com/Nirmitee-tech/fhirctl/internal/diff"
	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
	"github.com/Nirmitee-tech/fhirctl/internal/ndjson"
	"github.com/Nirmitee-tech/fhirctl/internal/netcfg"
	"github.com/Nirmitee-tech/fhirctl/internal/tenant"
	"github.com/Nirmitee-tech/fhirctl/internal/transfer"
	"github.com/Nirmitee-tech/fhirctl/internal/validate"
)

// errFound means the command ran but found differences or issues (exit code 1).
var errFound = errors.New("found problems")

// getenv is replaced in tests.
var getenv = os.Getenv

// authKinds lists the valid values of FHIRCTL_<SIDE>_AUTH.
const authKinds = "token, oauth, aws, gcp, gcp-metadata, azure, azure-mi"

// plainHTTPRemote reports an http:// URL whose host is not this machine.
func plainHTTPRemote(raw string) bool {
	u, err := neturl.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	h := u.Hostname()
	if h == "localhost" {
		return false
	}
	ip := net.ParseIP(h)
	return ip == nil || !ip.IsLoopback()
}

// clientFor builds a client for one side ("FROM" or "TO"). Secrets come from the
// environment, never from flags, so they stay out of shell history and process lists.
func clientFor(url, prefix string) (*fhir.Client, error) {
	if url == "" {
		return nil, fmt.Errorf("missing server URL. Pass --%s https://your-fhir-server/fhir", strings.ToLower(prefix))
	}
	env := func(k string) string { return getenv("FHIRCTL_" + prefix + "_" + k) }
	hc, err := netcfg.NewClient(netcfg.Config{
		Proxy:      getenv("FHIRCTL_PROXY"),
		CAFile:     getenv("FHIRCTL_CA_FILE"),
		CAReplace:  getenv("FHIRCTL_CA_REPLACE") == "1",
		ClientCert: getenv("FHIRCTL_CLIENT_CERT"),
		ClientKey:  getenv("FHIRCTL_CLIENT_KEY"),
		MinTLS:     getenv("FHIRCTL_MIN_TLS"),
		Insecure:   getenv("FHIRCTL_INSECURE") == "1",
		Logf:       func(f string, a ...any) { fmt.Fprintf(os.Stderr, "WARNING: "+f+"\n", a...) },
		Getenv:     getenv,
	})
	if err != nil {
		return nil, fmt.Errorf("network settings: %w", err)
	}
	kind := env("AUTH")
	if kind == "" {
		switch {
		case env("TOKEN") != "":
			kind = "token"
		case env("CLIENT_ID") != "":
			kind = "oauth"
		}
	}
	c := fhir.New(url, nil)
	c.HTTP = hc
	switch kind {
	case "":
	case "token":
		if env("TOKEN") == "" {
			return nil, fmt.Errorf("set FHIRCTL_%s_TOKEN", prefix)
		}
		c.Auth = fhir.StaticToken(env("TOKEN"))
	case "oauth":
		if env("TOKEN_URL") == "" || env("CLIENT_SECRET") == "" || env("CLIENT_ID") == "" {
			return nil, fmt.Errorf("set FHIRCTL_%s_CLIENT_ID, FHIRCTL_%s_CLIENT_SECRET and FHIRCTL_%s_TOKEN_URL", prefix, prefix, prefix)
		}
		c.Auth = &fhir.ClientCredentials{TokenURL: env("TOKEN_URL"), ClientID: env("CLIENT_ID"), ClientSecret: env("CLIENT_SECRET"), Scope: env("SCOPE"), HTTP: hc}
	case "aws":
		sg, err := aws.NewFromEnv(env("REGION"))
		if err != nil {
			return nil, err
		}
		c.Signer = sg
	case "gcp":
		sa, err := gcp.ServiceAccountFromEnv()
		if err != nil {
			return nil, err
		}
		sa.HTTP = hc
		c.Auth = sa
	case "gcp-metadata":
		c.Auth = &gcp.Metadata{HTTP: hc}
	case "azure":
		cc, err := azure.ClientCredentialsFromEnv(url)
		if err != nil {
			return nil, err
		}
		cc.HTTP = hc
		c.Auth = cc
	case "azure-mi":
		mi := azure.ManagedIdentityFromEnv(url)
		mi.HTTP = hc
		c.Auth = mi
	default:
		return nil, fmt.Errorf("FHIRCTL_%s_AUTH=%q is not known. Use one of: %s", prefix, kind, authKinds)
	}
	if kind != "" && plainHTTPRemote(url) && getenv("FHIRCTL_ALLOW_HTTP") != "1" {
		return nil, fmt.Errorf("%s uses http://, so the login would travel unencrypted. Use https://, or set FHIRCTL_ALLOW_HTTP=1 for a test lab", url)
	}
	return c, nil
}

// auditFor opens the audit log for appending, signed with the key file.
// It continues the chain only for a new file; appending to an old log starts a
// new chain, so we refuse that to keep verification simple.
func auditFor(logPath, keyPath string) (*audit.Writer, func() error, error) {
	if logPath == "" && keyPath == "" {
		return nil, func() error { return nil }, nil
	}
	if logPath == "" || keyPath == "" {
		return nil, nil, errors.New("use --audit-log and --audit-key together")
	}
	key, err := loadAuditKey(getenv, keyPath)
	if err != nil {
		return nil, nil, err
	}
	if err := inTenant(tenant.AuditDir, &logPath); err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("audit log %s: %w. Use a new file for each run", logPath, err)
	}
	return audit.NewWriter(f, key), f.Close, nil
}

func types(s string) []string {
	var out []string
	for _, t := range strings.Split(s, ",") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}

func cmdExport(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	from := fs.String("from", "", "source FHIR server base URL")
	ts := fs.String("types", "", "comma-separated resource types, for example Patient,Observation")
	dir := fs.String("out", "", "output folder")
	alog := fs.String("audit-log", "", "new audit log file")
	akey := fs.String("audit-key", "", "audit signing key file")
	since := fs.String("since", "", "only records changed since an RFC 3339 time, a date, or 'last' (the time saved by the previous export to this folder)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ts == "" || *dir == "" {
		return errors.New("export needs --types and --out")
	}
	if err := inTenant(tenant.DataDir, dir); err != nil {
		return err
	}
	if *since != "" && *since != "last" {
		if _, err := transfer.ParseSince(*since); err != nil {
			return err
		}
	}
	c, err := clientFor(*from, "FROM")
	if err != nil {
		return err
	}
	log, closeLog, err := auditFor(*alog, *akey)
	if err != nil {
		return err
	}
	defer closeLog()
	ctx, stop := signalContext()
	defer stop()
	start := time.Now()
	counts, err := exportSince(ctx, c, types(*ts), *dir, log, *since, out)
	for _, t := range types(*ts) {
		fmt.Fprintf(out, "%-22s %d\n", t, counts[t])
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Exported to %s in %s.\n", *dir, transfer.Elapsed(start))
	return writeRunSummary(out, runInfo{command: "export", dir: *dir, file: runsummaryFile, from: *from, keyPath: *akey, start: start, counts: counts})
}

func importFlags(fs *flag.FlagSet) (*int, *string, *string, *string) {
	return fs.Int("workers", 8, "parallel writers"),
		fs.String("checkpoint", "", "checkpoint file for resume (default: <folder>/.fhirctl-checkpoint.json)"),
		fs.String("audit-log", "", "new audit log file"),
		fs.String("audit-key", "", "audit signing key file")
}

func printImport(out io.Writer, r transfer.ImportResult, start time.Time) {
	fmt.Fprintf(out, "Written %d, skipped %d (done earlier), rejected %d, bad lines %d, in %s.\n",
		r.Written, r.Skipped, r.Failed, r.BadJSON, transfer.Elapsed(start))
	if r.Failed+r.BadJSON > 0 {
		fmt.Fprintln(out, "Rejected and bad lines are in the *.errors.ndjson files, with the server's reason.")
	}
}

func cmdImport(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	to := fs.String("to", "", "target FHIR server base URL")
	retry := fs.Bool("retry-rejected", false, "send records the server refused in an earlier run again")
	workers, ck, alog, akey := importFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("import needs one folder of .ndjson files")
	}
	dir := fs.Arg(0)
	if err := inTenant(tenant.DataDir, &dir, ck); err != nil {
		return err
	}
	if *ck == "" {
		*ck = filepath.Join(dir, ".fhirctl-checkpoint.json")
	}
	c, err := clientFor(*to, "TO")
	if err != nil {
		return err
	}
	log, closeLog, err := auditFor(*alog, *akey)
	if err != nil {
		return err
	}
	defer closeLog()
	ctx, stop := signalContext()
	defer stop()
	start := time.Now()
	r, err := transfer.Import(ctx, c, dir, transfer.ImportOptions{Workers: *workers, Checkpoint: *ck, Audit: log, RetryRejected: *retry})
	printImport(out, r, start)
	if err == nil {
		err = writeRunSummary(out, runInfo{command: "import", dir: dir, file: importSummaryFile, to: *to, keyPath: *akey, start: start, result: r})
	}
	if errors.Is(err, context.Canceled) {
		return errors.New("stopped. Run the same command again to resume")
	}
	if err == nil && r.Failed > 0 {
		return fmt.Errorf("%d records were rejected. Fix the cause, then run again with --retry-rejected", r.Failed)
	}
	return err
}

func cmdCopy(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("copy", flag.ContinueOnError)
	from := fs.String("from", "", "source FHIR server base URL")
	to := fs.String("to", "", "target FHIR server base URL")
	ts := fs.String("types", "", "comma-separated resource types")
	workers, _, alog, akey := importFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ts == "" {
		return errors.New("copy needs --types")
	}
	src, err := clientFor(*from, "FROM")
	if err != nil {
		return err
	}
	dst, err := clientFor(*to, "TO")
	if err != nil {
		return err
	}
	log, closeLog, err := auditFor(*alog, *akey)
	if err != nil {
		return err
	}
	defer closeLog()
	ctx, stop := signalContext()
	defer stop()
	start := time.Now()
	counts, r, err := transfer.Copy(ctx, src, dst, types(*ts), transfer.ImportOptions{Workers: *workers, Audit: log})
	for _, t := range types(*ts) {
		fmt.Fprintf(out, "%-22s read %d\n", t, counts[t])
	}
	fmt.Fprintf(out, "Written %d, rejected %d, in %s. Nothing was written to disk.\n", r.Written, r.Failed, transfer.Elapsed(start))
	for i, reason := range r.Rejections {
		if i == 10 {
			fmt.Fprintf(out, "  ... and %d more\n", len(r.Rejections)-10)
			break
		}
		fmt.Fprintf(out, "  rejected: %s\n", reason)
	}
	if err == nil && r.Failed > 0 {
		return fmt.Errorf("%d records were rejected by the target server", r.Failed)
	}
	return err
}

func cmdDiff(args []string, out io.Writer) error {
	if len(args) != 2 {
		return errors.New("diff needs two folders: fhirctl diff <folderA> <folderB>")
	}
	r, err := diff.Dirs(args[0], args[1])
	if err != nil {
		return err
	}
	show := func(label string, ks []diff.Key) {
		fmt.Fprintf(out, "%s: %d\n", label, len(ks))
		for i, k := range ks {
			if i == 20 {
				fmt.Fprintf(out, "  ... and %d more\n", len(ks)-20)
				break
			}
			fmt.Fprintf(out, "  %s\n", k)
		}
	}
	fmt.Fprintf(out, "Same: %d\n", r.Same)
	show("Missing from B", r.Missing)
	show("Extra in B", r.Extra)
	show("Changed", r.Changed)
	if r.BadLines > 0 {
		fmt.Fprintf(out, "Unreadable lines skipped: %d\n", r.BadLines)
	}
	if !r.Equal() {
		return errFound
	}
	return nil
}

func cmdValidate(args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("validate needs one folder of .ndjson files")
	}
	files, err := filepath.Glob(filepath.Join(args[0], "*.ndjson"))
	if err != nil {
		return err
	}
	checked, bad := 0, 0
	for _, p := range files {
		if strings.HasSuffix(p, ".errors.ndjson") {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		_, err = ndjson.Read(f, func(line int, raw []byte) error {
			checked++
			if is := validate.Resource(raw); len(is) > 0 {
				bad++
				if bad <= 50 {
					fmt.Fprintf(out, "%s line %d:\n%s", filepath.Base(p), line, validate.Summary(is))
				}
			}
			return nil
		}, func(e *ndjson.LineError) {
			checked++
			bad++
			fmt.Fprintf(out, "%s %v\n", filepath.Base(p), e)
		})
		f.Close()
		if err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "Checked %d resources, %d with problems.\n", checked, bad)
	fmt.Fprintln(out, "This is a structural check. It does not apply US Core profiles or code systems.")
	if bad > 0 {
		return errFound
	}
	return nil
}
