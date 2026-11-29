package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/Nirmitee-tech/fhirctl/internal/gwbind"
	"github.com/Nirmitee-tech/fhirctl/internal/inboxd"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/gwlog"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// Gateway log commands: verify-log, report, export, prune and checkpoint
// sign. The gateway is a preview and must not be used with PHI.

const gatewayLogUsage = `Gateway log commands (preview; never use the gateway with PHI):
  fhirctl gateway verify-log --log FILE --second-store FILE --audit-pub FILE --config gateway.json [--log-id ID]
  fhirctl gateway report --log FILE --hmac-keys DIR --state DIR (--patient ID | --session ID | --refusals)
      [--from DATE] [--to DATE] [--format table|jsonl]
  fhirctl gateway report --revokes --config gateway.json --policy POLICY --state DIR [--format table|jsonl]
      List every revoke, lift and reload with the hash a lift names.
  fhirctl gateway export --log FILE --out FILE
  fhirctl gateway prune prepare --before DATE --log FILE --export FILE --audit-key FILE --config gateway.json
      --admin-person ID --state DIR --out DRAFT [--log-id ID]
  fhirctl gateway checkpoint sign DRAFT --config gateway.json --key admin.key --audit-pub FILE --out SIGNED [--passphrase-fd N]
  fhirctl gateway prune commit - --state DIR < SIGNED
`

type logFlags struct {
	fs                                         *flag.FlagSet
	log, store, auditPub, config, logID, state *string
}

func newLogFlags(name string, errw io.Writer) *logFlags {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(errw)
	return &logFlags{fs: fs,
		log:      fs.String("log", "", "the gateway log file"),
		store:    fs.String("second-store", "", "the second store file"),
		auditPub: fs.String("audit-pub", "", "the audit public key (.pub from `fhirctl audit keygen`)"),
		config:   fs.String("config", "", "gateway.json"),
		logID:    fs.String("log-id", "default", "the log ID in second-store records"),
		state:    fs.String("state", "", "the gateway state folder; the log writer socket is <state>/log/writer.sock"),
	}
}

func logUsageErr(errw io.Writer) error {
	fmt.Fprint(errw, gatewayLogUsage)
	return flag.ErrHelp
}

func readGatewayConfig(path string) (*signed.Config, error) {
	if path == "" {
		return nil, errors.New("--config is required")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return signed.ParseConfig(b)
}

func parseDate(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return t, fmt.Errorf("date %q must be YYYY-MM-DD or RFC 3339", s)
	}
	return t, nil
}

func readLogFile(path string) ([]gwlog.Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return gwlog.ReadEntries(f)
}

// logCommand writes a record of an admin command through the one log
// writer. A command that cannot log refuses to run.
func logCommand(state, tool string, fields map[string]string) error {
	if state == "" {
		return errors.New("--state is required: every run of this command is logged through the log writer")
	}
	c := &gwlog.Client{Socket: gwlog.SocketPath(state)}
	return c.Append(context.Background(), gwcore.LogRecord{Agent: "admin", Tool: tool, Decision: "allowed", Fields: fields})
}

func gatewayVerifyLog(args []string, out, errw io.Writer) error {
	lf := newLogFlags("gateway verify-log", errw)
	if err := lf.fs.Parse(args); err != nil {
		return err
	}
	if *lf.log == "" || *lf.store == "" || *lf.auditPub == "" || lf.fs.NArg() != 0 {
		return logUsageErr(errw)
	}
	cfg, err := readGatewayConfig(*lf.config)
	if err != nil {
		return err
	}
	pub, err := gwlog.ReadAuditPub(*lf.auditPub)
	if err != nil {
		return err
	}
	l, err := os.Open(*lf.log)
	if err != nil {
		return err
	}
	defer l.Close()
	s, err := os.Open(*lf.store)
	if err != nil {
		return err
	}
	defer s.Close()
	res, err := gwlog.Verify(gwlog.VerifyInput{Log: l, Store: s, LogID: *lf.logID, DeploymentID: cfg.DeploymentID,
		AuditPub: pub, AdminKeyIDs: []string{cfg.AdminKeySHA256}})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "OK: %d records verified (numbers %d to %d), each matched in the second store. Last hash %s.\n",
		res.Records, res.FirstSeq, res.LastSeq, res.LastHash)
	if res.Removed != nil {
		fmt.Fprintf(out, "Records %d to %d were removed by prune under an admin-signed checkpoint.\n", res.Removed.From, res.Removed.To)
		fmt.Fprintf(out, "In force after the cut: attestations %s; policies %s; bindings %s.\n",
			strings.Join(res.InForce.Attestations, ", "), strings.Join(res.InForce.PolicyHashes, ", "), strings.Join(res.InForce.BindingIDs, ", "))
	}
	return nil
}

func gatewayReport(args []string, out, errw io.Writer) error {
	lf := newLogFlags("gateway report", errw)
	keysDir := lf.fs.String("hmac-keys", "", "folder of HMAC keys")
	patient := lf.fs.String("patient", "", "a Patient id")
	session := lf.fs.String("session", "", "a session ID")
	refusals := lf.fs.Bool("refusals", false, "list refused access")
	from := lf.fs.String("from", "", "start date")
	to := lf.fs.String("to", "", "end date (exclusive)")
	format := lf.fs.String("format", "table", "table or jsonl")
	revokes := lf.fs.Bool("revokes", false, "list every revoke store entry with its content hash (needs --config, --policy, --state)")
	polPath := lf.fs.String("policy", "", "the signed policy, for --revokes")
	if err := lf.fs.Parse(args); err != nil {
		return err
	}
	if *revokes {
		if *lf.config == "" || *polPath == "" || *lf.state == "" || lf.fs.NArg() != 0 || (*format != "table" && *format != "jsonl") {
			return logUsageErr(errw)
		}
		return reportRevokes(*lf.config, *polPath, *lf.state, *format, out)
	}
	if *lf.log == "" || lf.fs.NArg() != 0 || (*patient == "" && *session == "" && !*refusals) ||
		(*patient != "" && *session != "") || (*format != "table" && *format != "jsonl") {
		return logUsageErr(errw)
	}
	q := gwlog.ReportQuery{Patient: *patient, Session: *session, Refusals: *refusals}
	var err error
	if q.From, err = parseDate(*from); err != nil {
		return err
	}
	if q.To, err = parseDate(*to); err != nil {
		return err
	}
	if *patient != "" {
		if *keysDir == "" {
			return errors.New("--hmac-keys is required for --patient")
		}
		if q.Keys, err = gwlog.ReadHMACKeys(*keysDir); err != nil {
			return err
		}
	}
	entries, err := readLogFile(*lf.log)
	if err != nil {
		return err
	}
	rep, err := gwlog.BuildReport(entries, q)
	if err != nil {
		return err
	}
	kind := "refusals"
	if *patient != "" {
		kind = "patient"
	} else if *session != "" {
		kind = "session"
	}
	if err := logCommand(*lf.state, "report", map[string]string{"query": kind, "count": fmt.Sprint(len(rep.Rows))}); err != nil {
		return err
	}
	if *format == "jsonl" {
		return rep.WriteJSONLines(out)
	}
	return rep.WriteTable(out)
}

func gatewayExport(args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("gateway export", flag.ContinueOnError)
	fs.SetOutput(errw)
	logPath := fs.String("log", "", "the gateway log file")
	outPath := fs.String("out", "", "file to write")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *logPath == "" || *outPath == "" || fs.NArg() != 0 {
		return logUsageErr(errw)
	}
	b, err := os.ReadFile(*logPath)
	if err != nil {
		return err
	}
	if _, err := gwlog.ReadEntries(strings.NewReader(string(b))); err != nil {
		return err
	}
	if err := writeNew(*outPath, b); err != nil {
		return err
	}
	fmt.Fprintf(out, "Exported %s to %s with every chain field kept. It holds HMAC values and identifiers; keep it as safely as the log.\n", *logPath, *outPath)
	return nil
}

func gatewayPrune(args []string, in io.Reader, out, errw io.Writer) error {
	if len(args) == 0 {
		return logUsageErr(errw)
	}
	switch args[0] {
	case "prepare":
		return prunePrepare(args[1:], out, errw)
	case "commit":
		return pruneCommit(args[1:], in, out, errw)
	}
	return logUsageErr(errw)
}

func prunePrepare(args []string, out, errw io.Writer) error {
	lf := newLogFlags("gateway prune prepare", errw)
	before := lf.fs.String("before", "", "remove records older than this date")
	export := lf.fs.String("export", "", "an export covering the range")
	auditKey := lf.fs.String("audit-key", "", "the audit private key")
	admin := lf.fs.String("admin-person", "", "the admin person ID")
	draftPath := lf.fs.String("out", "", "draft file to write")
	if err := lf.fs.Parse(args); err != nil {
		return err
	}
	if *lf.log == "" || *before == "" || *export == "" || *auditKey == "" || *admin == "" || *draftPath == "" || lf.fs.NArg() != 0 {
		return logUsageErr(errw)
	}
	cfg, err := readGatewayConfig(*lf.config)
	if err != nil {
		return err
	}
	b, err := parseDate(*before)
	if err != nil {
		return err
	}
	key, err := gwlog.ReadAuditKey(*auditKey)
	if err != nil {
		return err
	}
	logEntries, err := readLogFile(*lf.log)
	if err != nil {
		return err
	}
	expEntries, err := readLogFile(*export)
	if err != nil {
		return fmt.Errorf("%w (%v)", gwlog.ErrNoExport, err)
	}
	draft, cp, err := gwlog.Prepare(gwlog.PrepareInput{Log: logEntries, Export: expEntries, Before: b, LogID: *lf.logID,
		AdminPerson: *admin, DeploymentID: cfg.DeploymentID, AuditKey: key, Now: time.Now()})
	if err != nil {
		return err
	}
	if err := logCommand(*lf.state, "prune-prepare", map[string]string{"removed_from": fmt.Sprint(cp.FirstRemoved), "removed_to": fmt.Sprint(cp.LastRemovedSeq)}); err != nil {
		return err
	}
	if err := writeNew(*draftPath, draft); err != nil {
		return err
	}
	fmt.Fprint(out, cp.Describe())
	fmt.Fprintf(out, "Wrote the draft to %s. Next: the admin runs `fhirctl gateway checkpoint sign %s` in their own account, then `fhirctl gateway prune commit -` with the signed file on standard input.\n", *draftPath, *draftPath)
	return nil
}

func pruneCommit(args []string, in io.Reader, out, errw io.Writer) error {
	fs := flag.NewFlagSet("gateway prune commit", flag.ContinueOnError)
	fs.SetOutput(errw)
	state := fs.String("state", "", "the gateway state folder")
	// The signed checkpoint comes on standard input ("-"), so the gateway
	// user needs no read access to the admin's files.
	if len(args) == 0 || args[0] != "-" {
		return logUsageErr(errw)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *state == "" || fs.NArg() != 0 {
		return logUsageErr(errw)
	}
	data, err := io.ReadAll(io.LimitReader(in, signed.MaxSize+1))
	if err != nil {
		return err
	}
	rg, err := (&gwlog.Client{Socket: gwlog.SocketPath(*state)}).PruneCommit(context.Background(), data)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Pruned records %d to %d (%d records). The checkpoint is in the log; run verify-log to confirm.\n", rg.From, rg.To, rg.Count)
	return nil
}

func gatewayCheckpoint(args []string, in io.Reader, out, errw io.Writer) error {
	if len(args) < 2 || args[0] != "sign" {
		return logUsageErr(errw)
	}
	draftPath := args[1]
	fs := flag.NewFlagSet("gateway checkpoint sign", flag.ContinueOnError)
	fs.SetOutput(errw)
	config := fs.String("config", "", "gateway.json")
	keyPath := fs.String("key", "", "the admin key file")
	auditPub := fs.String("audit-pub", "", "the audit public key")
	outPath := fs.String("out", "", "signed checkpoint to write")
	pfd := fs.Int("passphrase-fd", -1, "read the passphrase from this file handle (0 is standard input)")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	if *keyPath == "" || *auditPub == "" || *outPath == "" || fs.NArg() != 0 {
		return logUsageErr(errw)
	}
	cfg, err := readGatewayConfig(*config)
	if err != nil {
		return err
	}
	pub, err := gwlog.ReadAuditPub(*auditPub)
	if err != nil {
		return err
	}
	draft, err := os.ReadFile(draftPath)
	if err != nil {
		return err
	}
	cp, err := gwlog.ReadDraft(draft, cfg.DeploymentID, pub)
	if err != nil {
		return err
	}
	fmt.Fprint(out, cp.Describe())
	kf, pass, err := loadSigningKey(*keyPath, *pfd, in, errw)
	if err != nil {
		return err
	}
	if kf.KeyID != cfg.AdminKeySHA256 {
		return fmt.Errorf("%s is not the admin key named in %s", *keyPath, *config)
	}
	priv, err := kf.Open(pass)
	if err != nil {
		return err
	}
	s, err := gwlog.SignDraft(draft, cfg.DeploymentID, priv)
	if err != nil {
		return err
	}
	if err := writeNew(*outPath, s); err != nil {
		return err
	}
	fmt.Fprintf(out, "Signed. Wrote %s. Next: `fhirctl gateway prune commit - < %s`, run as the gateway user.\n", *outPath, *outPath)
	return nil
}

// revokeRow is one revoke store entry as report --revokes prints it.
type revokeRow struct {
	Hash     string `json:"content_sha256"`
	Kind     string `json:"kind"`
	Target   string `json:"target"`
	Signer   string `json:"signer"`
	Signed   string `json:"signed"`
	LiftedBy string `json:"lifted_by,omitempty"`
}

// reportRevokes lists the revoke store: each entry's hash (which a lift
// names), what it applies to, who signed it and when, and the lift that ended
// it, if any. It reads the store only; it never writes the seen set.
func reportRevokes(cfgPath, polPath, state, format string, out io.Writer) error {
	b := &bindFlags{cfg: &cfgPath, pol: &polPath, sig: new(string)}
	cfg, pol, err := b.loadPolicy(time.Now())
	if err != nil {
		return err
	}
	rs := &inboxd.RevokeStore{OS: inboxd.NewOS(), Layout: inboxd.Layout{State: state}, Config: cfg, Policy: pol, ReadOnly: true}
	entries, err := rs.Entries(context.Background())
	if err != nil {
		return err
	}
	lifted := map[string]string{}
	for _, e := range entries {
		if e.Entry.Kind == gwbind.KindLift {
			lifted[e.Entry.Lifts] = e.Hash
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Entry.SeqMillis != entries[j].Entry.SeqMillis {
			return entries[i].Entry.SeqMillis < entries[j].Entry.SeqMillis
		}
		return entries[i].Hash < entries[j].Hash
	})
	rows := make([]revokeRow, 0, len(entries))
	for _, se := range entries {
		e := se.Entry
		target := ""
		switch {
		case e.Kind == gwbind.KindLift:
			target = "lifts " + e.Lifts
		case e.Kind == gwbind.KindReload:
			target = "reload policy"
			if e.ClearKey != "" {
				target += ", clear " + e.ClearKey
			}
		case e.All:
			target = "every agent"
		case e.BindingID != "":
			target = "agent " + e.Agent + ", binding " + e.BindingID
		default:
			target = "agent " + e.Agent
		}
		rows = append(rows, revokeRow{Hash: se.Hash, Kind: e.Kind, Target: target, Signer: e.Signer,
			Signed: time.UnixMilli(e.SeqMillis).UTC().Format(time.RFC3339), LiftedBy: lifted[se.Hash]})
	}
	if format == "jsonl" {
		enc := json.NewEncoder(out)
		for _, r := range rows {
			if err := enc.Encode(r); err != nil {
				return err
			}
		}
		return nil
	}
	if len(rows) == 0 {
		fmt.Fprintln(out, "The revoke store is empty.")
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SIGNED\tKIND\tAPPLIES TO\tSIGNER\tLIFTED\tHASH (lift with: gateway revoke --lift HASH)")
	for _, r := range rows {
		l := "no"
		if r.LiftedBy != "" {
			l = "yes"
		} else if r.Kind != gwbind.KindRevoke {
			l = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.Signed, r.Kind, r.Target, r.Signer, l, r.Hash)
	}
	return tw.Flush()
}
