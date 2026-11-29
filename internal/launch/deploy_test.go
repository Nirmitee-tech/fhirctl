package launch

import (
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The service unit templates under deploy/ are well formed, run as the
// gateway user from /, keep core files off, restart after a crash but not
// after a failed start check, and never pass --dev or --config. This checks
// the text only; whether systemd and launchd start them as the gateway user
// is part of the setup trial.
func TestDeployTemplates(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the gateway runs only on Linux and macOS; Windows refuses it")
	}
	t.Parallel()
	root := filepath.Join("..", "..", "deploy")
	units, _ := filepath.Glob(filepath.Join(root, "systemd", "*.service"))
	plists, _ := filepath.Glob(filepath.Join(root, "launchd", "*.plist"))
	if len(units) != 2 || len(plists) != 2 {
		t.Fatalf("templates: %v %v", units, plists)
	}
	for _, p := range append(units, plists...) {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, bad := range []string{"--dev", "--config", "FHIRCTL_", "SUDO_UID"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s contains %s", p, bad)
			}
		}
		for _, want := range []string{"@FHIRCTL@", "@GATEWAY_USER@", "preview"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s lacks %s", p, want)
			}
		}
	}
	for _, p := range units {
		b, _ := os.ReadFile(p)
		for _, want := range []string{"User=@GATEWAY_USER@", "WorkingDirectory=/\n", "LimitCORE=0", "Restart=always", "RestartPreventExitStatus=78", "NoNewPrivileges=yes", "ExecStart=@FHIRCTL@ gateway "} {
			if !strings.Contains(string(b), want) {
				t.Errorf("%s lacks %q", p, want)
			}
		}
	}
	for _, p := range plists {
		f, _ := os.Open(p)
		d := xml.NewDecoder(f)
		for {
			_, err := d.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("%s: %v", p, err)
			}
		}
		f.Close()
		b, _ := os.ReadFile(p)
		s := string(b)
		for _, want := range []string{"<key>UserName</key>\n\t<string>@GATEWAY_USER@</string>", "<key>Core</key>\n\t\t<integer>0</integer>", "<key>SuccessfulExit</key>\n\t\t<false/>", "<string>/</string>"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s lacks %q", p, want)
			}
		}
	}
	// The units run the real command names: the socket service runs
	// `gateway serve --socket` and the inbox service `gateway inboxd`, with
	// nothing else on the line.
	want := map[string]string{
		"fhirctl-gateway.service":                       "ExecStart=@FHIRCTL@ gateway serve --socket\n",
		"fhirctl-inboxd.service":                        "ExecStart=@FHIRCTL@ gateway inboxd\n",
		"io.github.nirmitee-tech.fhirctl.gateway.plist": "<string>@FHIRCTL@</string>\n\t\t<string>gateway</string>\n\t\t<string>serve</string>\n\t\t<string>--socket</string>\n\t</array>",
		"io.github.nirmitee-tech.fhirctl.inboxd.plist":  "<string>@FHIRCTL@</string>\n\t\t<string>gateway</string>\n\t\t<string>inboxd</string>\n\t</array>",
	}
	for _, p := range append(units, plists...) {
		b, _ := os.ReadFile(p)
		if w := want[filepath.Base(p)]; w == "" || !strings.Contains(string(b), w) {
			t.Errorf("%s does not run the expected command %q", p, w)
		}
	}
	if strings.Join(LauncherArgs, " ") != "gateway serve --stdio" {
		t.Errorf("launcher arguments %q", LauncherArgs)
	}
}
