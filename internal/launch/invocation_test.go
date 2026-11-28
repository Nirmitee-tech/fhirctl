package launch

import (
	"errors"
	"strings"
	"testing"
)

// T40 and T39a (fake view, launcher side): the launcher refuses --dev,
// --config, FHIRCTL_ALLOW_HTTP=1 and any patient, binding or agent argument.
func TestCheckInvocation(t *testing.T) {
	t.Parallel()
	clean := []string{"PATH=/usr/bin", "HOME=/var/empty"}
	if err := CheckInvocation([]string{"gateway", "serve", "--stdio"}, LauncherArgs, clean, nil); err != nil {
		t.Fatal(err)
	}
	if err := CheckInvocation([]string{"gateway", "serve", "--stdio"}, LauncherArgs, append(clean, "FHIRCTL_OK=1"), []string{"FHIRCTL_OK"}); err != nil {
		t.Fatalf("allowed variable refused: %v", err)
	}
	cases := []struct {
		args, env []string
		want      string
	}{
		{[]string{"gateway", "--stdio", "--dev"}, clean, "--dev is never accepted"},
		{[]string{"gateway", "--config=/tmp/x"}, clean, "--config is never accepted"},
		{[]string{"gateway", "--stdio", "--patient", "Patient/1"}, clean, "signed binding"},
		{[]string{"--binding", "b"}, clean, "binding inbox"},
		{[]string{"--agent=x"}, clean, "OS identity"},
		{[]string{"gateway"}, clean, "got 1 arguments"},
		{[]string{"gateway", "--stdio"}, clean, "got 2 arguments"},
		{[]string{"gateway", "serve", "--http"}, clean, "argument 3"},
		{[]string{"gateway", "serve", "--socket"}, clean, "argument 3"},
		{[]string{"gateway", "serve", "--stdio"}, append(clean, "FHIRCTL_ALLOW_HTTP=1"), "FHIRCTL_ALLOW_HTTP is set"},
		{[]string{"gateway", "serve", "--stdio"}, append(clean, "fhirctl_dev=1"), "fhirctl_dev is set"},
		{[]string{"gateway", "serve", "--stdio"}, append(clean, "FHIRCTL_DEV"), "FHIRCTL_DEV is set"},
	}
	for _, c := range cases {
		err := CheckInvocation(c.args, LauncherArgs, c.env, nil)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v %v: want %q, got %v", c.args, c.env, c.want, err)
		}
		if err != nil && strings.Contains(err.Error(), "/tmp/x") {
			t.Errorf("value leaked into %v", err)
		}
	}
}

func FuzzCheckInvocation(f *testing.F) {
	f.Add("serve", "--stdio", "PATH=/bin")
	f.Add("serve", "--dev", "FHIRCTL_X=1")
	f.Add("--config", "a", "")
	f.Fuzz(func(t *testing.T, a, b, env string) {
		err := CheckInvocation([]string{"gateway", a, b}, LauncherArgs, []string{env}, nil)
		if err == nil {
			if a != "serve" || b != "--stdio" {
				t.Fatalf("accepted %q %q", a, b)
			}
			n, _, _ := strings.Cut(env, "=")
			if strings.HasPrefix(strings.ToUpper(n), "FHIRCTL_") {
				t.Fatalf("accepted env %q", env)
			}
		}
	})
}

func TestPrepare(t *testing.T) {
	t.Parallel()
	f := &fakeOS{}
	if err := Prepare(f); err != nil || f.chdirTo != "/" || !f.noCore {
		t.Fatalf("%v %+v", err, f)
	}
	f = &fakeOS{chdirErr: errors.New("denied")}
	if err := Prepare(f); err == nil || !strings.Contains(err.Error(), "change to /") || f.noCore {
		t.Fatalf("chdir: %v", err)
	}
	f = &fakeOS{coreErr: errors.New("denied")}
	if err := Prepare(f); err == nil || !strings.Contains(err.Error(), "core files") {
		t.Fatalf("core: %v", err)
	}
}

// T60 (logic): every gateway mode is refused on Windows with the R-P2
// message; init and keygen keep working.
func TestRefuseOn(t *testing.T) {
	t.Parallel()
	for _, sub := range []string{"--stdio", "--dev", "doctor", "install", "bridge", "serve", "inboxd", ""} {
		if err := RefuseOn("windows", sub); !errors.Is(err, ErrWindows) {
			t.Errorf("windows %q: %v", sub, err)
		}
		for _, goos := range []string{"linux", "darwin"} {
			if err := RefuseOn(goos, sub); err != nil {
				t.Errorf("%s %q: %v", goos, sub, err)
			}
		}
	}
	for _, sub := range []string{"init", "keygen"} {
		if err := RefuseOn("windows", sub); err != nil {
			t.Errorf("windows %s refused", sub)
		}
	}
	if !strings.HasPrefix(ErrWindows.Error(), "fhirctl gateway is not supported on Windows in this release.") {
		t.Fatal(ErrWindows)
	}
	if PreviewNotice("darwin") != MacPreview || PreviewNotice("linux") != "" {
		t.Fatal("preview notice")
	}
}
