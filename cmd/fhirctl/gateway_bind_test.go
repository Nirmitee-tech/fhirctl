package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/inboxd"
	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// bindDep is one deployment for the bind tests: the shared admin key from
// deploymentDirs, plus binder and revoker keys made once (each key costs
// 600,000 PBKDF2 rounds).
type bindDep struct {
	dir, cfg, admin string
	keys            map[string]*signed.KeyFile // person -> key file
	keyPath         map[string]string
}

var (
	bindOnce sync.Once
	bindD    *bindDep
	bindErr  error
)

func bindDeployment(t *testing.T) *bindDep {
	t.Helper()
	a, _ := deploymentDirs(t)
	bindOnce.Do(func() {
		d := &bindDep{dir: a, cfg: filepath.Join(a, "gateway.json"), admin: filepath.Join(a, "admin.key"),
			keys: map[string]*signed.KeyFile{}, keyPath: map[string]string{}}
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, p := range []string{"binder-x", "rev-1"} {
			wg.Add(1)
			go func(p string) {
				defer wg.Done()
				path := filepath.Join(a, p+".key")
				code, _, errw := runCmd(testPass, "gateway", "keygen", "--person", p, "--out", path, "--passphrase-fd", "0")
				b, _ := os.ReadFile(path)
				kf, err := signed.ReadKeyFile(b)
				mu.Lock()
				defer mu.Unlock()
				if code != 0 || err != nil {
					bindErr = fmt.Errorf("keygen %s: %d %s %v", p, code, errw, err)
					return
				}
				d.keys[p], d.keyPath[p] = kf, path
			}(p)
		}
		wg.Wait()
		bindD = d
	})
	if bindErr != nil {
		t.Fatal(bindErr)
	}
	return bindD
}

// policyFor writes and signs a policy listing binder-x (as binder when
// binderListed) and rev-1, and returns its path.
func (d *bindDep) policyFor(t *testing.T, binderListed bool) string {
	t.Helper()
	person := func(id string) string {
		k := d.keys[id]
		return fmt.Sprintf(`%q: {"keys": [{"key_id": %q, "public_key": %q}]}`, id, k.KeyID, k.PublicKey)
	}
	binders := `["binder-x"]`
	if !binderListed {
		binders = `[]`
	}
	body := `{
  "format": "fhirctl.policy.v1", "serial": 1, "not_after": "2099-01-01T00:00:00Z",
  "persons": {` + person("binder-x") + `, ` + person("rev-1") + `, "clinician-z": {}},
  "agents": {"agent-1": {"transport": "stdio", "persons": ["binder-x", "clinician-z"], "binders": ` + binders + `,
    "revokers": ["rev-1"], "read": {"Patient": {"fields": ["gender"], "search": ["_id"]},
      "Observation": {"fields": ["status", "subject", "note", "performer"], "search": ["patient", "_count"], "patient_params": ["patient"]}},
    "limits": {"max_per_call": 10}}}
}
`
	p := writePolicy(t, "policy.json", []byte(body))
	if code, _, errw := runCmd(testPass, "policy", "sign", p, "--config", d.cfg, "--key", d.admin, "--passphrase-fd", "0"); code != 0 {
		t.Fatalf("policy sign: %s", errw)
	}
	return p
}

// newState makes a one-user state folder, as --dev uses.
func newState(t *testing.T) string {
	t.Helper()
	s := t.TempDir()
	l := inboxd.Layout{State: s}
	for _, d := range []string{l.Bindings(), l.Revoke(), l.Rejected(), l.Outcome(false), l.Outcome(true), l.BindingStore(), l.RevokeStore()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func (d *bindDep) attest(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "attestation.json")
	code, stdout, errw := runCmd(testPass, "gateway", "attest", "--config", d.cfg, "--key", d.admin, "--upstream", "https://fhir.example/r4",
		"--basis", "synthetic", "--expires", "30d", "--out", out, "--passphrase-fd", "0")
	if code != 0 || !strings.Contains(stdout, "no-phi, basis synthetic") || !strings.Contains(stdout, "must not be used with protected health information") {
		t.Fatalf("attest: %d %s %s", code, stdout, errw)
	}
	return out
}

// startInboxd runs the real binary as `gateway inboxd --dev` until the test
// ends, and waits for its first heartbeat.
func startInboxd(t *testing.T, d *bindDep, pol, att, state string) {
	t.Helper()
	cmd := exec.Command(bin, "gateway", "inboxd", "--dev", "--config", d.cfg, "--policy", pol, "--attestation", att, "--state", state)
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	first := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stderr).ReadString('\n')
		first <- line
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(inboxd.Layout{State: state}.Heartbeat()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("inboxd wrote no heartbeat")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// R-P1: the attestation is the first stderr line.
	if line := <-first; !strings.HasPrefix(line, "Data attestation: no-phi, basis synthetic") {
		t.Fatalf("first stderr line %q", line)
	}
}

// T76, T83 and T56 through the real binary in --dev: attest, bind (binder
// for self: delivered; for another: refused before writing), revoke, lift
// by a revoker refused, lift by the admin delivered, reload delivered.
func TestGatewayBindRevokeBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway refuses on Windows; TestGatewayWindowsRefusal covers it")
	}
	t.Parallel()
	d := bindDeployment(t)
	pol := d.policyFor(t, true)
	att := d.attest(t)
	state := newState(t)
	startInboxd(t, d, pol, att, state)
	keep := t.TempDir()
	run := func(key string, args ...string) (int, string, string) {
		cmd := exec.Command(bin, append(args, "--config", d.cfg, "--policy", pol, "--key", key, "--state", state, "--passphrase-fd", "0")...)
		cmd.Stdin = strings.NewReader(testPass)
		var o, e strings.Builder
		cmd.Stdout, cmd.Stderr = &o, &e
		_ = cmd.Run()
		return cmd.ProcessState.ExitCode(), o.String(), e.String()
	}
	code, out, errw := run(d.keyPath["binder-x"], "gateway", "bind", "--agent", "agent-1", "--os-user", "fhgw-agent", "--patients", "p1,p2", "--expires", "1h", "--keep", keep)
	if code != 0 || !strings.Contains(out, "Binding delivered.") || !strings.Contains(out, "acts for binder-x") {
		t.Fatalf("bind: %d %s %s", code, out, errw)
	}
	l := inboxd.Layout{State: state}
	if names, _ := os.ReadDir(l.BindingStore()); len(names) != 1 {
		t.Fatalf("binding folder holds %d", len(names))
	}
	// Renew from the kept copy.
	kept, _ := os.ReadDir(keep)
	id := strings.TrimSuffix(kept[0].Name(), ".json")
	code, out, _ = run(d.keyPath["binder-x"], "gateway", "bind", "--renew", id, "--keep", keep)
	if code != 0 || !strings.Contains(out, "Binding delivered.") || !strings.Contains(out, "2 patient(s)") {
		t.Fatalf("renew: %d %s", code, out)
	}
	// A binder naming someone else is refused before anything is written.
	code, _, errw = run(d.keyPath["binder-x"], "gateway", "bind", "--agent", "agent-1", "--os-user", "fhgw-agent", "--patients", "p1", "--person", "clinician-z", "--keep", keep)
	if code != 1 || !strings.Contains(errw, "may bind only themselves") {
		t.Fatalf("bind other: %d %s", code, errw)
	}
	// The admin may bind anyone, on behalf.
	code, out, _ = run(d.admin, "gateway", "bind", "--agent", "agent-1", "--os-user", "fhgw-agent", "--patients", "p3", "--person", "clinician-z", "--keep", keep)
	if code != 0 || !strings.Contains(out, "Binding delivered.") {
		t.Fatalf("admin bind: %d %s", code, out)
	}
	code, out, errw = run(d.keyPath["rev-1"], "gateway", "revoke", "agent-1")
	if code != 0 || !strings.Contains(out, "Revoke delivered.") {
		t.Fatalf("revoke: %d %s %s", code, out, errw)
	}
	hash := strings.TrimSuffix(strings.TrimPrefix(strings.SplitN(out, "\n", 2)[0], "Signed revoke entry "), ".")
	code, _, errw = run(d.keyPath["rev-1"], "gateway", "revoke", "--lift", hash)
	if code != 1 || !strings.Contains(errw, "only the admin key signs a lift") {
		t.Fatalf("revoker lift: %d %s", code, errw)
	}
	code, out, _ = run(d.admin, "gateway", "revoke", "--lift", hash)
	if code != 0 || !strings.Contains(out, "Lift delivered.") {
		t.Fatalf("admin lift: %d %s", code, out)
	}
	code, out, _ = run(d.admin, "gateway", "reload", "--clear-binding", "agent-1/fhgw-agent")
	if code != 0 || !strings.Contains(out, "Reload delivered.") {
		t.Fatalf("reload: %d %s", code, out)
	}
	if names, _ := os.ReadDir(l.RevokeStore()); len(names) != 3 {
		t.Fatalf("revoke store holds %d", len(names))
	}
}

// The writer's exit codes: 3 with no inbox service, 4 when inboxd refuses
// the file (here: an inboxd whose policy no longer lists the binder).
func TestGatewayDeliveryExitCodes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway refuses on Windows")
	}
	t.Parallel()
	d := bindDeployment(t)
	pol := d.policyFor(t, true)
	state := newState(t)
	args := []string{"gateway", "bind", "--config", d.cfg, "--policy", pol, "--key", d.keyPath["binder-x"], "--state", state,
		"--agent", "agent-1", "--os-user", "u", "--patients", "p1", "--keep", t.TempDir(), "--wait", "100ms", "--passphrase-fd", "0"}
	code, out, _ := runCmd(testPass, args...)
	if code != inboxd.ExitNotYet || !strings.Contains(out, "inbox service is not running") {
		t.Fatalf("%d %s", code, out)
	}
	// inboxd --once under a policy that drops binder-x refuses the file.
	pol2 := d.policyFor(t, false)
	att := d.attest(t)
	code, out, errw := runCmd("", "gateway", "inboxd", "--dev", "--once", "--config", d.cfg, "--policy", pol2, "--attestation", att, "--state", state)
	if code != 0 || !strings.Contains(out, "refused 1") || !strings.Contains(errw, "signatures prove nothing") {
		t.Fatalf("inboxd once: %d %s %s", code, out, errw)
	}
	names, _ := os.ReadDir(inboxd.Layout{State: state}.Outcome(false))
	b, _ := os.ReadFile(filepath.Join(inboxd.Layout{State: state}.Outcome(false), names[0].Name()))
	if strings.TrimSpace(string(b)) != inboxd.ReasonSigner {
		t.Fatalf("outcome %q", b)
	}
	// With that inboxd running, the writer sees the refusal and exits 4.
	state2 := newState(t)
	startInboxd(t, d, pol2, att, state2)
	args[9] = state2
	// inboxd polls every 250 ms, so wait long enough for one poll. The first
	// call above keeps 100 ms on purpose: no inboxd runs there.
	for i := range args {
		if args[i] == "--wait" {
			args[i+1] = "5s"
		}
	}
	code, out, _ = runCmd(testPass, args...)
	if code != inboxd.ExitRefused || !strings.Contains(out, "Binding refused: signer. Write it again, and tell the admin.") {
		t.Fatalf("refused: %d %s", code, out)
	}
	// inboxd refuses a missing attestation and a bad policy signature.
	code, _, errw = runCmd("", "gateway", "inboxd", "--dev", "--once", "--config", d.cfg, "--policy", pol, "--attestation", filepath.Join(state, "none"), "--state", state)
	if code != 1 || !strings.Contains(errw, "attestation is missing") {
		t.Fatalf("%d %s", code, errw)
	}
	code, _, errw = runCmd("", "gateway", "inboxd", "--once", "--config", d.cfg, "--policy", pol, "--attestation", att, "--state", state)
	if code != 1 || !strings.Contains(errw, "Error:") {
		t.Fatalf("non-dev start on a one-user folder: %d %s", code, errw)
	}
}

func TestGatewayBindUsageErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	d := bindDeployment(t)
	pol := d.policyFor(t, true)
	dir := t.TempDir()
	cases := []struct {
		in   string
		args []string
		code int
		want string
	}{
		{"", []string{"gateway", "attest"}, 2, "Usage"},
		{"", []string{"gateway", "attest", "--nope"}, 2, "flag provided but not defined"},
		{"", []string{"gateway", "bind"}, 2, "Usage"},
		{"", []string{"gateway", "revoke"}, 2, "Usage"},
		{"", []string{"gateway", "reload"}, 2, "Usage"},
		{"", []string{"gateway", "inboxd"}, refusedCode(), "/etc/fhirctl/gateway.json could not be read"},
		{"", []string{"gateway", "inboxd", "--host", "h.json", "--policy", "p.json"}, 2, "come from host.json"},
		{"", []string{"gateway", "inboxd", "--config", filepath.Join(dir, "none"), "--host", filepath.Join(dir, "none")}, refusedCode(), "could not be read"},
		{"", []string{"gateway", "inboxd", "--config", d.cfg}, 2, "Usage"},
		{"", []string{"gateway", "inboxd", "--nope"}, 2, "flag provided but not defined"},
		{"", []string{"gateway", "attest", "--config", d.cfg, "--key", d.admin, "--upstream", "u", "--basis", "synthetic", "--expires", "xd"}, 1, "not a number of days"},
		{"", []string{"gateway", "attest", "--config", filepath.Join(dir, "none"), "--key", d.admin, "--upstream", "u", "--basis", "synthetic"}, 1, "no such file"},
		{"", []string{"gateway", "attest", "--config", d.cfg, "--key", filepath.Join(dir, "none"), "--upstream", "u", "--basis", "synthetic"}, 1, "no such file"},
		{testPass, []string{"gateway", "attest", "--config", d.cfg, "--key", d.keyPath["binder-x"], "--upstream", "u", "--basis", "synthetic", "--passphrase-fd", "0"}, 1, "only the admin signs"},
		{testPass, []string{"gateway", "attest", "--config", d.cfg, "--key", d.admin, "--upstream", "u", "--basis", "masked", "--passphrase-fd", "0", "--out", filepath.Join(dir, "a.json")}, 1, "basis must be"},
		{"", []string{"gateway", "bind", "--config", d.cfg, "--policy", pol, "--key", d.admin, "--state", dir}, 2, "needs --agent"},
		{"", []string{"gateway", "bind", "--config", d.cfg, "--policy", pol, "--key", d.admin, "--state", dir, "--renew", "x"}, 1, "32-character"},
		{"", []string{"gateway", "bind", "--config", d.cfg, "--policy", pol, "--key", d.admin, "--state", dir, "--renew", strings.Repeat("a", 32), "--keep", dir}, 1, "no kept copy"},
		{"", []string{"gateway", "bind", "--config", d.cfg, "--policy", pol, "--key", d.admin, "--state", dir, "--agent", "a", "--os-user", "u", "--patients", "p", "--expires", "x"}, 1, "invalid duration"},
		{"", []string{"gateway", "bind", "--config", d.cfg, "--policy", filepath.Join(dir, "none"), "--key", d.admin, "--state", dir}, 1, "no such file"},
		{"", []string{"gateway", "bind", "--config", d.cfg, "--policy", pol, "--policy-sig", filepath.Join(dir, "none"), "--key", d.admin, "--state", dir}, 1, "no such file"},
		{"", []string{"gateway", "bind", "--config", filepath.Join(dir, "none"), "--policy", pol, "--key", d.admin, "--state", dir}, 1, "no such file"},
		{"wrong passphrase!!\n", []string{"gateway", "bind", "--config", d.cfg, "--policy", pol, "--key", d.admin, "--state", dir, "--agent", "agent-1", "--os-user", "u", "--patients", "p", "--passphrase-fd", "0"}, 1, "wrong passphrase"},
		{"", []string{"gateway", "revoke", "--config", d.cfg, "--policy", pol, "--key", d.admin, "--state", dir}, 2, "name one AGENT"},
		{"", []string{"gateway", "revoke", "agent-1", "--all", "--config", d.cfg, "--policy", pol, "--key", d.admin, "--state", dir}, 2, "name one AGENT"},
		{"", []string{"gateway", "revoke", "agent-1", "--lift", "h", "--config", d.cfg, "--policy", pol, "--key", d.admin, "--state", dir}, 2, "names no agent"},
		{"", []string{"gateway", "revoke", "agent-1", "--config", d.cfg, "--policy", filepath.Join(dir, "none"), "--key", d.admin, "--state", dir}, 1, "no such file"},
		{"", []string{"gateway", "revoke", "agent-1", "--config", d.cfg, "--policy", pol, "--key", filepath.Join(dir, "none"), "--state", dir}, 1, "no such file"},
		{testPass, []string{"gateway", "revoke", "ghost", "--config", d.cfg, "--policy", pol, "--key", d.admin, "--state", dir, "--passphrase-fd", "0"}, 1, "not in the policy"},
		{testPass, []string{"gateway", "revoke", "agent-1", "--config", d.cfg, "--policy", pol, "--key", d.admin, "--state", filepath.Join(dir, "none"), "--passphrase-fd", "0"}, 1, "cannot write to the inbox"},
		{"", []string{"gateway", "inboxd", "--config", d.cfg, "--policy", filepath.Join(dir, "none"), "--state", dir}, 1, "no such file"},
		{"", []string{"gateway", "inboxd", "--config", d.cfg, "--policy", pol, "--state", dir, "--attestation", dir}, 1, "is a directory"},
		{testPass, []string{"gateway", "bind", "--config", d.cfg, "--policy", pol, "--key", d.admin, "--state", dir, "--agent", "agent-1", "--os-user", "u", "--patients", "p", "--person", "nobody", "--passphrase-fd", "0"}, 1, "not one of agent"},
		{testPass, []string{"gateway", "bind", "--config", d.cfg, "--policy", pol, "--key", d.admin, "--state", dir, "--agent", "agent-1", "--os-user", "u", "--patients", "p", "--person", "clinician-z", "--keep", filepath.Join(d.cfg, "x"), "--passphrase-fd", "0"}, 1, "not a directory"},
	}
	for _, c := range cases {
		code, _, errw := runCmd(c.in, c.args...)
		if code != c.code || !strings.Contains(errw, c.want) {
			t.Errorf("%v: got %d %q, want %d %q", c.args, code, errw, c.code, c.want)
		}
	}
}

func TestGatewayWindowsRefusal(t *testing.T) {
	t.Parallel()
	err := windowsRefusal("windows")
	if err == nil || err.(*exitError).ExitCode() != 2 || !strings.Contains(err.Error(), "not supported on Windows") {
		t.Fatal(err)
	}
	if windowsRefusal("linux") != nil {
		t.Fatal("linux refused")
	}
	if runtime.GOOS == "windows" {
		for _, sub := range []string{"attest", "bind", "revoke", "reload", "inboxd"} {
			if code, _, errw := runCmd("", "gateway", sub); code != 2 || !strings.Contains(errw, "not supported on Windows") {
				t.Errorf("%s: %d %s", sub, code, errw)
			}
		}
	}
	if d, err := parseLife("2d"); err != nil || d != 48*time.Hour {
		t.Fatal(d, err)
	}
	if _, err := parseLife("0d"); err == nil {
		t.Fatal("0d")
	}
	if got := splitList(" a, ,b "); strings.Join(got, "|") != "a|b" {
		t.Fatal(got)
	}
}

// An admin key from another deployment is refused as a signer.
func TestGatewaySignerOtherDeployment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	d := bindDeployment(t)
	_, b := deploymentDirs(t)
	pol := d.policyFor(t, true)
	code, _, errw := runCmd(testPass, "gateway", "revoke", "agent-1", "--config", d.cfg, "--policy", pol, "--key", filepath.Join(b, "admin.key"), "--state", t.TempDir(), "--passphrase-fd", "0")
	if code != 1 || !strings.Contains(errw, "admin key for another deployment") {
		t.Fatalf("%d %s", code, errw)
	}
}
