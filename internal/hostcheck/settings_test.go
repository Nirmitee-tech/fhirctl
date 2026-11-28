package hostcheck

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

func validSettingsJSON() map[string]any {
	return map[string]any{"format": SettingsFormat, "agent_user": "a", "gateway_user": "g", "admin_user": "x",
		"launcher": "socket", "host_check_file": "/etc/fhirctl/host-check.json",
		"upstream": map[string]any{"reach": "authenticated", "base_url": "https://fhir.example.org/fhir", "tls": map[string]any{}}}
}

func TestParseSettings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	enc := func(m map[string]any) []byte { b, _ := json.Marshal(m); return b }
	if s, err := ParseSettings(enc(validSettingsJSON())); err != nil || s.probeTypes()[0] != "Patient" {
		t.Fatal(s, err)
	}
	cases := map[string]struct {
		edit func(m map[string]any)
		want string
	}{
		"format":                   {func(m map[string]any) { m["format"] = "x" }, "format must be"},
		"users":                    {func(m map[string]any) { m["agent_user"] = "" }, "all required"},
		"launcher":                 {func(m map[string]any) { m["launcher"] = "su" }, "launcher must be"},
		"sudo path":                {func(m map[string]any) { m["launcher"] = "sudo" }, "launcher_path"},
		"record path":              {func(m map[string]any) { m["host_check_file"] = "rel" }, "absolute path"},
		"max age":                  {func(m map[string]any) { m["host_check_max_age"] = "800h" }, "720h"},
		"unknown field":            {func(m map[string]any) { m["agentuser"] = "a" }, "unknown field"},
		"trusted":                  {func(m map[string]any) { m["trusted_sudo_users"] = []map[string]string{{"value": "bob"}} }, "needs a value and a reason"},
		"ignore port":              {func(m map[string]any) { up(m)["ignore_fhir_ports"] = []map[string]any{{"port": 0}} }, "needs a port"},
		"range":                    {func(m map[string]any) { up(m)["container_ranges"] = []string{"x"} }, "not a CIDR"},
		"base url":                 {func(m map[string]any) { up(m)["base_url"] = "::" }, "not a URL"},
		"unix under authenticated": {func(m map[string]any) { up(m)["base_url"] = "http+unix://upstream/fhir" }, "only with reach socket"},
		"socket path":              {func(m map[string]any) { up(m)["reach"] = "socket"; up(m)["socket"] = "x" }, "absolute path"},
		"socket scheme":            {func(m map[string]any) { up(m)["reach"] = "socket"; up(m)["socket"] = "/s" }, "http+unix"},
		"reach":                    {func(m map[string]any) { up(m)["reach"] = "open" }, "reach must be"},
		"state dir":                {func(m map[string]any) { m["state_dir"] = "state" }, "state must be an absolute path"},
		"log file":                 {func(m map[string]any) { m["log"] = map[string]any{"hmac_key": "k"} }, "k must be an absolute path"},
		"credential":               {func(m map[string]any) { up(m)["tls"] = map[string]any{"credential_file": "t"} }, "t must be an absolute path"},
	}
	for name, tc := range cases {
		m := validSettingsJSON()
		tc.edit(m)
		if _, err := ParseSettings(enc(m)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want %q, got %v", name, tc.want, err)
		}
	}
	if _, err := ParseSettings(append(enc(validSettingsJSON()), []byte("{}")...)); err == nil {
		t.Fatal("trailing data accepted")
	}
	m := validSettingsJSON()
	up(m)["reach"], up(m)["socket"], up(m)["base_url"] = "socket", "/s", "http+unix://upstream/fhir"
	m["launcher"], m["launcher_path"], m["host_check_max_age"] = "sudo", "/l", "24h"
	m["state_dir"], m["policy_file"], m["attestation_file"] = "/var/lib/fhirctl", "/etc/fhirctl/policy.json", "/etc/fhirctl/attestation.json"
	m["log"] = map[string]any{"file": "/var/lib/fhirctl/log/gateway.log", "second_store": "/var/log/fhirctl/store", "audit_key": "/etc/fhirctl/audit.key", "hmac_key": "/etc/fhirctl/hmac/current.key", "log_id": "lab"}
	if _, err := ParseSettings(enc(m)); err != nil {
		t.Fatal(err)
	}
}

func up(m map[string]any) map[string]any { return m["upstream"].(map[string]any) }

func FuzzParseSettings(f *testing.F) {
	b, _ := json.Marshal(validSettingsJSON())
	f.Add(b)
	f.Add([]byte(`{"format":"fhirctl.gateway-host.v1"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if s, err := ParseSettings(b); err == nil && (s.AgentUser == "" || s.Format != SettingsFormat) {
			t.Fatalf("accepted %+v", s)
		}
	})
}

// T91, T98 and R-V42 at the checker level: secrets named through the
// environment, person keys, the mTLS key, the pinned CA owner, data files.
func TestCheckerFileRules(t *testing.T) {
	t.Parallel()
	p := newPKI(t, "files")
	f, s := host(t, p)
	s.SecretEnv = []string{"FHIR_PASSWORD"}
	s.PersonKeyFiles = append(s.PersonKeyFiles, PersonKey{Path: "/Users/apple/x.key", Owner: "ghost"})
	f.File("/Users/apple/binder.key", 0o644, adminUID, staffGID, "k")
	f.Dir("/Users/apple", 0o755, adminUID, staffGID)
	s.Upstream.TLS.ClientCert, s.Upstream.TLS.ClientKey = "/var/lib/fhirctl/client.pem", "/var/lib/fhirctl/client.key"
	f.File("/var/lib/fhirctl/client.pem", 0o600, gatewayUID, gwGID, "c").File("/var/lib/fhirctl/client.key", 0o604, gatewayUID, gwGID, "k")
	f.Dir("/var/lib/fhirctl", 0o711, gatewayUID, gwGID)
	// The upstream token, the audit key and the HMAC key are secrets too.
	s.Upstream.TLS.CredentialFile, s.Log.AuditKey, s.Log.HMACKey = "/var/lib/fhirctl/token", "/var/lib/fhirctl/audit.key", "/var/lib/fhirctl/hmac.key"
	f.File("/var/lib/fhirctl/token", 0o644, gatewayUID, gwGID, "t").File("/var/lib/fhirctl/audit.key", 0o640, gatewayUID, staffGID, "a").
		File("/var/lib/fhirctl/hmac.key", 0o600, gatewayUID, gwGID, "h")
	f.File(p.caFile, 0o644, gatewayUID, gwGID, string(p.caPEM))
	f.Dir("/var/lib/fhirctl/log", 0o755, gatewayUID, gwGID)
	s.DataFiles = append(s.DataFiles, "/var/lib/fhirctl/none")
	_, cfg := adminKey(t)
	cs := checker(f, s, cfg, upstream(t, p, tls0, status(401))).Check(context.Background())
	sec := failed(cs, "secrets")
	for _, want := range []string{"FHIR_PASSWORD", "owner ghost", "binder.key can be read", "client.key can be read", "token can be read", "audit.key can be read"} {
		if !strings.Contains(sec, want) {
			t.Errorf("secrets: missing %q in\n%s", want, sec)
		}
	}
	if strings.Contains(sec, "hmac.key") {
		t.Errorf("a safe HMAC key failed:\n%s", sec)
	}
	if m := failed(cs, "protected-paths"); !strings.Contains(m, "must be owned by root or the admin user") {
		t.Error(m)
	}
	if m := failed(cs, "data-files"); !strings.Contains(m, "log must be owned by the gateway user and open to nobody else") || !strings.Contains(m, "none cannot be checked") {
		t.Error(m)
	}
	// A bad TLS setting is reported by the probe step.
	f, s = host(t, p)
	s.Upstream.TLS.SPKISHA256 = []string{"zz"}
	cs = checker(f, s, cfg, nil).Check(context.Background())
	if !strings.Contains(failed(cs, "upstream-closed"), "Upstream TLS settings") {
		t.Fatal(dump(cs))
	}
	// netstat failing is reported, not ignored.
	f, s = host(t, p)
	f.Cmd("", 1, "/usr/sbin/netstat", "-an", "-p", "tcp")
	if cs := checker(f, s, cfg, upstream(t, p, tls0, status(401))).Check(context.Background()); failed(cs, "container-runtime") == "" {
		t.Fatal(dump(cs))
	}
	// Linux, authenticated: the on-host step runs.
	f, s = linuxHost(t)
	s.Upstream.BaseURL = "https://127.0.0.1/fhir"
	f.File("/proc/net/tcp", 0o444, 0, 0, "x\n").File("/proc/net/tcp6", 0o444, 0, 0, "x\n")
	f.Cmd("", 0, "/usr/bin/getent", "passwd")
	if cs := checker(f, s, cfg, nil).Check(context.Background()); failed(cs, "upstream-on-host") == "" {
		t.Fatal(dump(cs))
	}
}
