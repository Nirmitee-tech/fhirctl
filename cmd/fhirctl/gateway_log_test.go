//go:build !windows

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
	"github.com/Nirmitee-tech/fhirctl/internal/gwlog"
	"github.com/Nirmitee-tech/fhirctl/internal/keystore"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

type logRig struct {
	dir, state, logPath, store, auditKey, auditPub, cfg, adminKey, hmacDir string
	hmacKey                                                                []byte
	w                                                                      *gwlog.Writer
}

// newLogRig makes a deployment, an audit key, an HMAC key and a running log
// writer socket hosted in this test process (standing in for inboxd; this
// test user stands in for the gateway user).
func newLogRig(t *testing.T) *logRig {
	t.Helper()
	depDir, _ := deploymentDirs(t)
	r := &logRig{dir: t.TempDir(), cfg: filepath.Join(depDir, "gateway.json"), adminKey: filepath.Join(depDir, "admin.key")}
	state, err := os.MkdirTemp("/tmp", "gwc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(state) })
	r.state = state
	os.Mkdir(filepath.Join(state, "log"), 0o700)
	r.logPath, r.store = filepath.Join(state, "log", "gateway.log"), filepath.Join(r.dir, "second.store")
	base := filepath.Join(r.dir, "audit")
	if out, err := exec.Command(bin, "audit", "keygen", base).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	r.auditKey, r.auditPub = base+".key", base+".pub"
	r.hmacDir = filepath.Join(r.dir, "hmac")
	os.Mkdir(r.hmacDir, 0o700)
	r.hmacKey = []byte(strings.Repeat("k", 32))
	os.WriteFile(filepath.Join(r.hmacDir, "1.key"), []byte(strings.Repeat("6b", 32)), 0o600)
	cfgB, _ := os.ReadFile(r.cfg)
	cfg, _ := signed.ParseConfig(cfgB)
	key, err := gwlog.ReadAuditKey(r.auditKey)
	if err != nil {
		t.Fatal(err)
	}
	r.w, err = gwlog.Open(gwlog.Config{LogPath: r.logPath, Store: gwlog.FileStore{Path: r.store}, AuditKey: key,
		LogID: "default", DeploymentID: cfg.DeploymentID, AdminKeyIDs: []string{cfg.AdminKeySHA256}})
	if err != nil {
		t.Fatal(err)
	}
	l, err := gwlog.Listen(gwlog.RealOS{}, state, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	srv := &gwlog.Server{W: r.w, OS: gwlog.RealOS{}, GatewayUID: os.Getuid()}
	go srv.Serve(l)
	t.Cleanup(func() { l.Close(); r.w.Close() })
	return r
}

func (r *logRig) run(stdin string, args ...string) (string, error) {
	cmd := exec.Command(bin, args...)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Env = withoutEnv(keystore.PassphraseEnv)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Binary test of T24, T64 and T65 with the real fhirctl: verify-log, the
// access report, export, prune prepare, checkpoint sign, prune commit, and a
// tampered log failing verify-log.
func TestBinaryGatewayLogFlow(t *testing.T) {
	t.Parallel()
	r := newLogRig(t)
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	base := "https://fhir.test/r4"
	for i := 0; i < 6; i++ {
		pat := "Patient/A"
		if i%2 == 1 {
			pat = "Patient/B"
		}
		rec := gwcore.LogRecord{Time: t0.Add(time.Duration(i) * 24 * time.Hour), Agent: "agent-a", Person: "dr-lee",
			BindingID: "b1", Tool: "fhir_read", Decision: "allowed", Fields: map[string]string{"base_url": base,
				"hmac_key_id": gwlog.HMACKeyID(r.hmacKey), "patient_hmac": gwlog.HMAC(r.hmacKey, base, pat),
				"session": "s1", "attestation_hash": "att1"}}
		if err := r.w.Append(context.Background(), rec); err != nil {
			t.Fatal(err)
		}
	}
	verify := []string{"gateway", "verify-log", "--log", r.logPath, "--second-store", r.store, "--audit-pub", r.auditPub, "--config", r.cfg}
	out, err := r.run("", verify...)
	if err != nil || !strings.Contains(out, "OK: 6 records verified") {
		t.Fatalf("verify: %v %s", err, out)
	}
	out, err = r.run("", "gateway", "report", "--log", r.logPath, "--hmac-keys", r.hmacDir, "--state", r.state, "--patient", "A")
	if err != nil || !strings.Contains(out, "3 record(s)") || !strings.Contains(out, base) {
		t.Fatalf("report: %v %s", err, out)
	}
	out, err = r.run("", "gateway", "report", "--log", r.logPath, "--state", r.state, "--session", "s1", "--format", "jsonl")
	if err != nil || strings.Count(out, "\n") < 7 {
		t.Fatalf("session: %v %s", err, out)
	}
	// The report runs were logged through the writer.
	if out, err := r.run("", verify...); err != nil || !strings.Contains(out, "OK: 8 records") {
		t.Fatalf("after report: %v %s", err, out)
	}
	// Without the writer the report refuses.
	if out, err := r.run("", "gateway", "report", "--log", r.logPath, "--state", r.dir, "--refusals"); err == nil || !strings.Contains(out, "could not be written") {
		t.Fatalf("no writer: %v %s", err, out)
	}

	draft, signedCP, export := filepath.Join(r.dir, "draft.json"), filepath.Join(r.dir, "signed.json"), filepath.Join(r.dir, "export.jsonl")
	prep := []string{"gateway", "prune", "prepare", "--before", "2026-11-03", "--log", r.logPath, "--export", export,
		"--audit-key", r.auditKey, "--config", r.cfg, "--admin-person", "admin", "--state", r.state, "--out", draft}
	if out, err := r.run("", prep...); err == nil || !strings.Contains(out, "export") {
		t.Fatalf("prepare without export: %v %s", err, out)
	}
	if out, err := r.run("", "gateway", "export", "--log", r.logPath, "--out", export); err != nil {
		t.Fatalf("export: %v %s", err, out)
	}
	if out, err := r.run("", prep...); err != nil || !strings.Contains(out, "removes 2 log records") {
		t.Fatalf("prepare: %v %s", err, out)
	}
	// The plain draft (audit signature only) is refused by commit.
	draftB, _ := os.ReadFile(draft)
	if out, err := r.run(string(draftB), "gateway", "prune", "commit", "-", "--state", r.state); err == nil || !strings.Contains(out, "admin signature") {
		t.Fatalf("draft commit: %v %s", err, out)
	}
	out, err = r.run(testPass, "gateway", "checkpoint", "sign", draft, "--config", r.cfg, "--key", r.adminKey,
		"--audit-pub", r.auditPub, "--out", signedCP, "--passphrase-fd", "0")
	if err != nil || !strings.Contains(out, "Signed.") {
		t.Fatalf("sign: %v %s", err, out)
	}
	// prepare logged one record after the draft was made, so commit refuses.
	sb, _ := os.ReadFile(signedCP)
	if out, err := r.run(string(sb), "gateway", "prune", "commit", "-", "--state", r.state); err == nil || !strings.Contains(out, "Run prune --prepare again") {
		t.Fatalf("moved: %v %s", err, out)
	}
}

// T64 through the binary, where nothing is logged between prepare and
// commit: the log is prepared from an export of the current log.
func TestBinaryPruneCommit(t *testing.T) {
	t.Parallel()
	r := newLogRig(t)
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		rec := gwcore.LogRecord{Time: t0.Add(time.Duration(i) * 24 * time.Hour), Agent: "a", Tool: "fhir_read", Decision: "allowed"}
		if err := r.w.Append(context.Background(), rec); err != nil {
			t.Fatal(err)
		}
	}
	draft, signedCP, export := filepath.Join(r.dir, "d"), filepath.Join(r.dir, "s"), filepath.Join(r.dir, "e")
	r.run("", "gateway", "export", "--log", r.logPath, "--out", export)
	if out, err := r.run("", "gateway", "prune", "prepare", "--before", "2026-11-03T00:00:00Z", "--log", r.logPath, "--export", export,
		"--audit-key", r.auditKey, "--config", r.cfg, "--admin-person", "admin", "--state", r.state, "--out", draft); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	// Prepare's own log record moved the log; prepare again from a fresh
	// export so the draft names the true last record. The second prepare
	// logs too, so instead build the draft in-process where nothing logs.
	key, _ := gwlog.ReadAuditKey(r.auditKey)
	f, _ := os.Open(r.logPath)
	entries, _ := gwlog.ReadEntries(f)
	f.Close()
	cfgB, _ := os.ReadFile(r.cfg)
	cfg, _ := signed.ParseConfig(cfgB)
	d, _, err := gwlog.Prepare(gwlog.PrepareInput{Log: entries, Export: entries, Before: t0.Add(48 * time.Hour), LogID: "default",
		AdminPerson: "admin", DeploymentID: cfg.DeploymentID, AuditKey: key, Now: t0})
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(draft)
	os.WriteFile(draft, d, 0o600)
	if out, err := r.run(testPass, "gateway", "checkpoint", "sign", draft, "--config", r.cfg, "--key", r.adminKey,
		"--audit-pub", r.auditPub, "--out", signedCP, "--passphrase-fd", "0"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	sb, _ := os.ReadFile(signedCP)
	out, err := r.run(string(sb), "gateway", "prune", "commit", "-", "--state", r.state)
	if err != nil || !strings.Contains(out, "Pruned records 1 to 2") {
		t.Fatalf("commit: %v %s", err, out)
	}
	verify := []string{"gateway", "verify-log", "--log", r.logPath, "--second-store", r.store, "--audit-pub", r.auditPub, "--config", r.cfg}
	out, err = r.run("", verify...)
	if err != nil || !strings.Contains(out, "Records 1 to 2 were removed") {
		t.Fatalf("verify: %v %s", err, out)
	}
	// Cut the last record: verify-log fails through the second store.
	b, _ := os.ReadFile(r.logPath)
	lines := strings.SplitAfter(strings.TrimSuffix(string(b), "\n"), "\n")
	os.WriteFile(r.logPath, []byte(strings.Join(lines[:len(lines)-1], "")), 0o600)
	if out, err := r.run("", verify...); err == nil || !strings.Contains(out, "failed verification") {
		t.Fatalf("cut: %v %s", err, out)
	}
}

func TestGatewayLogUsageErrors(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"gateway", "verify-log"},
		{"gateway", "report", "--log", "x"},
		{"gateway", "report", "--log", "x", "--patient", "a", "--session", "b"},
		{"gateway", "export"},
		{"gateway", "prune"},
		{"gateway", "prune", "other"},
		{"gateway", "prune", "prepare"},
		{"gateway", "prune", "commit", "file"},
		{"gateway", "prune", "commit", "-"},
		{"gateway", "checkpoint"},
		{"gateway", "checkpoint", "sign", "d"},
		{"gateway", "verify-log", "--bogus"},
	} {
		code, _, errw := runCmd("", args...)
		if code == 0 || errw == "" {
			t.Errorf("%v: %d %s", args, code, errw)
		}
	}
	dir := t.TempDir()
	cases := map[string][]string{
		"--config is required":    {"gateway", "verify-log", "--log", "l", "--second-store", "s", "--audit-pub", "p"},
		"no such file":            {"gateway", "verify-log", "--log", "l", "--second-store", "s", "--audit-pub", "p", "--config", dir + "/none"},
		"must be YYYY-MM-DD":      {"gateway", "report", "--log", "l", "--refusals", "--from", "yesterday"},
		"--hmac-keys is required": {"gateway", "report", "--log", "l", "--patient", "A"},
		"--state is required":     {"gateway", "report", "--log", writeTmp(t, ""), "--refusals"},
		"could not be read":       {"gateway", "export", "--log", writeTmp(t, "x\n"), "--out", dir + "/o"},
		"is not an audit key":     {"gateway", "prune", "prepare", "--before", "2026-01-01", "--log", "l", "--export", "e", "--audit-key", writeTmp(t, "zz"), "--config", deployCfg(t), "--admin-person", "a", "--out", "o"},
		"is not an audit public":  {"gateway", "checkpoint", "sign", "d", "--config", deployCfg(t), "--key", "k", "--audit-pub", writeTmp(t, "zz"), "--out", "o"},
	}
	for want, args := range cases {
		code, _, errw := runCmd("", args...)
		if code == 0 || !strings.Contains(errw, want) {
			t.Errorf("%s: %d %s", want, code, errw)
		}
	}
}

func writeTmp(t *testing.T, s string) string {
	p := filepath.Join(t.TempDir(), "f")
	os.WriteFile(p, []byte(s), 0o600)
	return p
}

func deployCfg(t *testing.T) string {
	d, _ := deploymentDirs(t)
	return filepath.Join(d, "gateway.json")
}

// report --revokes needs the config, the policy and the state folder, and an
// empty store says so.
func TestReportRevokesArgs(t *testing.T) {
	t.Parallel()
	if code, _, _ := runCmd("", "gateway", "report", "--revokes", "--state", t.TempDir()); code == 0 {
		t.Fatal("ran without --config and --policy")
	}
	d := bindDeployment(t)
	pol := d.policyFor(t, true)
	state := newState(t)
	code, out, errw := runCmd("", "gateway", "report", "--revokes", "--config", d.cfg, "--policy", pol, "--state", state)
	if code != 0 || !strings.Contains(out, "The revoke store is empty.") {
		t.Fatalf("empty store: %d %s %s", code, out, errw)
	}
}
