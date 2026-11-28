package hostcheck

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

func TestInstallThenStartPasses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	p := newPKI(t, "ok")
	f, s := host(t, p)
	priv, cfg := adminKey(t)
	c := checker(f, s, cfg, upstream(t, p, tls0, status(401)))
	rec := install(t, c, priv)
	if rec.HostID != "HOST-UUID-1" || rec.AgentUID != agentUID || len(rec.SudoFiles) != 2 || rec.SudoersDMode != 0o755 ||
		rec.SkippedSystemUsers != 1 || len(rec.GatewaySudoHolders) != 2 || rec.Binary.SHA256 == "" || len(rec.ProbeForms) != 1 {
		b, _ := json.MarshalIndent(rec, "", " ")
		t.Fatalf("record:\n%s", b)
	}
	cs := c.Check(context.Background())
	if Failed(cs) {
		t.Fatalf("start failed:\n%s", dump(cs))
	}
	if w := dump(cs); w != "" {
		t.Fatalf("unexpected warnings:\n%s", w)
	}
}

// T90a: each change after install stops startup as a host-check mismatch.
func TestHostCheckRecordMismatch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	p := newPKI(t, "rec")
	dial := upstream(t, p, tls0, status(401))
	cases := map[string]struct {
		change func(c *Checker)
		want   string
	}{
		"no record": {func(c *Checker) {
			delete(fakeOf(c).Files, "/etc/fhirctl/host-check.json")
			delete(fakeOf(c).Contents, "/etc/fhirctl/host-check.json")
		}, "no readable host-check record"},
		"unsigned": {func(c *Checker) { fakeOf(c).Contents["/etc/fhirctl/host-check.json"] = []byte(`{"deployment_id":"x"}`) }, "does not verify"},
		"other key": {func(c *Checker) {
			_, other := adminKey(t)
			c.Config = &signed.Config{DeploymentID: deployment, AdminKeySHA256: other.AdminKeySHA256}
		}, "does not verify"},
		"other host": {func(c *Checker) {
			fakeOf(c).Cmd(`"IOPlatformUUID" = "OTHER"`, 0, "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
		}, "another host"},
		"other launcher": {func(c *Checker) { c.Settings.Launcher, c.Settings.LauncherPath = "sudo", "/usr/local/bin/fhirctl" }, "names the socket launcher"},
		"agent uid":      {func(c *Checker) { fakeOf(c).User("fhgw-agent", 600, staffGID, "/Users/fhgw-agent") }, "user changed"},
		"group change": {func(c *Checker) {
			fakeOf(c).Cmd("20 12 61 80", 0, "/usr/bin/id", "-G", "fhgw-agent").Cmd("staff everyone localaccounts extra", 0, "/usr/bin/id", "-Gn", "fhgw-agent")
		}, "groups changed"},
		"sudoers.d file added": {func(c *Checker) { fakeOf(c).File("/etc/sudoers.d/new", 0o440, 0, 0, "x") }, "file list of /etc/sudoers.d"},
		"sudoers changed": {func(c *Checker) {
			fi := fakeOf(c).Files["/etc/sudoers"]
			fi.Size++
			fakeOf(c).Files["/etc/sudoers"] = fi
		}, "/etc/sudoers changed"},
		"sudoers.d mode": {func(c *Checker) { fakeOf(c).Dir("/etc/sudoers.d", 0o750, 0, 0) }, "mode of /etc/sudoers.d"},
		"binary changed": {func(c *Checker) { fakeOf(c).Contents["/usr/local/bin/fhirctl"] = []byte("other") }, "fhirctl binary differs"},
		"stale": {func(c *Checker) {
			c.Now = func() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) }
		}, "past the 168h0m0s limit"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, s := host(t, p)
			priv, cfg := adminKey(t)
			c := checker(f, s, cfg, dial)
			install(t, c, priv)
			tc.change(c)
			lsAll(f)
			cs := c.Check(context.Background())
			if msg := failed(cs, "host-check-record"); !strings.Contains(msg, tc.want) {
				t.Fatalf("want %q, got:\n%s", tc.want, dump(cs))
			}
		})
	}
}

func TestHostCheckRecordAgeWarning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	p := newPKI(t, "age")
	f, s := host(t, p)
	priv, cfg := adminKey(t)
	c := checker(f, s, cfg, upstream(t, p, tls0, status(403)))
	install(t, c, priv)
	c.Now = func() time.Time { return time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC) } // 6 days, limit 7
	cs := c.Check(context.Background())
	if Failed(cs) || !strings.Contains(warned(cs, "host-check-record"), "goes stale") {
		t.Fatal(dump(cs))
	}
}

func TestCheckerModes(t *testing.T) {
	t.Parallel()
	p := newPKI(t, "modes")
	ctx := context.Background()

	f, s := host(t, p)
	_, cfg := adminKey(t)
	f.Name = "windows"
	if cs := checker(f, s, cfg, nil).Check(ctx); !strings.Contains(failed(cs, "platform"), "Windows") {
		t.Fatal(dump(cs))
	}

	// --dev skips the host checks and warns, and allows plain http.
	f, s = host(t, p)
	s.Upstream.BaseURL = "http://127.0.0.1:8080/fhir"
	c := checker(f, s, cfg, nil)
	c.Dev = true
	cs := c.Check(ctx)
	if Failed(cs) || !strings.Contains(warned(cs, "dev-mode"), "container runtime") || !strings.Contains(warned(cs, "upstream-url"), "--dev") {
		t.Fatal(dump(cs))
	}
	if cs, rec := c.Install(ctx); rec != nil || failed(cs, "dev-mode") == "" {
		t.Fatal(dump(cs))
	}

	// install refuses without root.
	f, s = host(t, p)
	f.UID = 501
	if cs, rec := checker(f, s, cfg, nil).Install(ctx); rec != nil || !strings.Contains(failed(cs, "root"), "must run as root") {
		t.Fatal(dump(cs))
	}

	// Missing users stop everything else.
	f, s = host(t, p)
	delete(f.Users, "fhgw-gateway")
	if cs := checker(f, s, cfg, nil).Check(ctx); !strings.Contains(failed(cs, "users"), "fhgw-gateway does not exist") || len(cs) != 1 {
		t.Fatal(dump(cs))
	}

	// T10: gateway user equal to the agent user; unknown and clashing approvers.
	f, s = host(t, p)
	s.GatewayUser = "fhgw-agent"
	s.ApproverUsers = []string{"nobody-here", "fhgw-agent"}
	cs = checker(f, s, cfg, upstream(t, p, tls0, status(401))).Check(ctx)
	if m := failed(cs, "distinct-users"); !strings.Contains(m, "three different users") || !strings.Contains(m, "nobody-here does not exist") || !strings.Contains(m, "must differ") {
		t.Fatal(dump(cs))
	}

	// id failing for the agent user.
	f, s = host(t, p)
	f.Cmd("", 1, "/usr/bin/id", "-G", "fhgw-agent")
	if cs := checker(f, s, cfg, nil).Check(ctx); !strings.Contains(failed(cs, "users"), "could not read the groups") {
		t.Fatal(dump(cs))
	}
}

func TestInstallApproversRecorded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	p := newPKI(t, "appr")
	f, s := host(t, p)
	f.User("dr-lee", 700, staffGID, "/Users/dr-lee")
	s.ApproverUsers = []string{"dr-lee"}
	priv, cfg := adminKey(t)
	rec := install(t, checker(f, s, cfg, upstream(t, p, tls0, status(401))), priv)
	if rec.ApproverUIDs["dr-lee"] != 700 {
		t.Fatal(rec.ApproverUIDs)
	}
}

// T37 (macOS): after the agent user's groups change, install refuses while
// any agent-user process runs; with the same groups it passes.
func TestInstallMacProcessesAfterGroupChange(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	p := newPKI(t, "pgrep")
	f, s := host(t, p)
	priv, cfg := adminKey(t)
	c := checker(f, s, cfg, upstream(t, p, tls0, status(401)))
	f.Cmd("123\n", 0, "/usr/bin/pgrep", "-U", "fhgw-agent")
	cs, rec := c.Install(context.Background())
	if rec != nil || !strings.Contains(failed(cs, "agent-processes"), "Log the agent user out") {
		t.Fatal(dump(cs))
	}
	f.Cmd("", 1, "/usr/bin/pgrep", "-U", "fhgw-agent")
	install(t, c, priv)
	f.Cmd("123\n", 0, "/usr/bin/pgrep", "-U", "fhgw-agent")
	install(t, c, priv) // same groups as the record: running processes are fine
}

func fakeOf(c *Checker) *osviewfakeOS { return c.OS.(*osviewfakeOS) }
