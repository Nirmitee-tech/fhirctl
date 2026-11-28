package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/fhirtest"
)

func TestBinaryUnknownAuthKind(t *testing.T) {
	t.Parallel()
	out, code := runBin(t, []string{"FHIRCTL_FROM_AUTH=kerberos"}, "export", "--from", "http://x", "--types", "Patient", "--out", t.TempDir())
	if code != 1 || !strings.Contains(out, "aws, gcp, gcp-metadata, azure, azure-mi") {
		t.Fatalf("%d: %s", code, out)
	}
}

func TestBinaryAWSLoginSignsRequests(t *testing.T) {
	t.Parallel()
	s := fhirtest.New()
	defer s.Close()
	s.Seed(`{"resourceType":"Patient","id":"a"}`)
	var signed atomic.Bool
	s.SetFail(func(r *http.Request) (int, string) {
		a := r.Header.Get("Authorization")
		if strings.HasPrefix(a, "AWS4-HMAC-SHA256 Credential=AKIDTEST/") && strings.Contains(a, "/us-east-1/healthlake/aws4_request") {
			signed.Store(true)
			return 0, ""
		}
		return 403, ""
	})
	out, code := runBin(t, []string{"FHIRCTL_FROM_AUTH=aws", "AWS_ACCESS_KEY_ID=AKIDTEST", "AWS_SECRET_ACCESS_KEY=secret", "AWS_REGION=us-east-1",
		"AWS_SHARED_CREDENTIALS_FILE=/nonexistent", "AWS_SESSION_TOKEN="},
		"export", "--from", s.URL, "--types", "Patient", "--out", t.TempDir())
	if code != 0 || !signed.Load() || strings.Contains(out, "secret") {
		t.Fatalf("%d signed=%v: %s", code, signed.Load(), out)
	}
}

func TestBinaryLoginErrorsAreClear(t *testing.T) {
	t.Parallel()
	cases := map[string][]string{
		"GOOGLE_APPLICATION_CREDENTIALS": {"FHIRCTL_FROM_AUTH=gcp", "GOOGLE_APPLICATION_CREDENTIALS=/nonexistent/key.json"},
		"FHIRCTL_FROM_TOKEN":             {"FHIRCTL_FROM_AUTH=token", "FHIRCTL_FROM_TOKEN="},
		"network settings":               {"FHIRCTL_CA_FILE=/nonexistent/ca.pem"},
	}
	for want, env := range cases {
		out, code := runBin(t, env, "export", "--from", "http://127.0.0.1:1", "--types", "Patient", "--out", t.TempDir())
		if code != 1 || !strings.Contains(out, want) {
			t.Errorf("%v: code %d, want %q in: %s", env, code, want, out)
		}
	}
}

const protectPatient = `{"resourceType":"Patient","id":"p1","name":[{"family":"Okonkwo","given":["Adaeze"]}],"telecom":[{"system":"phone","value":"555-201-3344"}]}`

func TestBinaryProtect(t *testing.T) {
	t.Parallel()
	in, out := t.TempDir(), filepath.Join(t.TempDir(), "out")
	_ = os.WriteFile(filepath.Join(in, "Patient.ndjson"), []byte(protectPatient+"\n"), 0o600)
	obs := `{"resourceType":"Observation","id":"o1","status":"final","code":{"text":"Mood"},"subject":{"reference":"Patient/p1"},"note":[{"text":"Adaeze Okonkwo called from 555-201-3344, mood stable."}]}` + "\n" +
		`{"resourceType":"Observation","id":"o2","status":"final","code":{"text":"Therapy"},"subject":{"reference":"Patient/p1"},"meta":{"security":[{"system":"http://terminology.hl7.org/CodeSystem/v3-ActCode","code":"PSY"}]}}` + "\n"
	_ = os.WriteFile(filepath.Join(in, "Observation.ndjson"), []byte(obs), 0o600)

	msg, code := runBin(t, nil, "protect", in, out)
	if code != 0 || !strings.Contains(msg, "withheld 1") {
		t.Fatalf("%d: %s", code, msg)
	}
	got, _ := os.ReadFile(filepath.Join(out, "Observation.ndjson"))
	s := string(got)
	if strings.Contains(s, "Okonkwo") || strings.Contains(s, "Adaeze") || strings.Contains(s, "555-201-3344") || !strings.Contains(s, "mood stable") {
		t.Fatalf("scrub failed: %s", s)
	}
	if strings.Contains(s, `"o2"`) {
		t.Fatal("PSY-labeled record released without permission")
	}
	rep, _ := os.ReadFile(filepath.Join(out, "protect-report.json"))
	if strings.Contains(string(rep), "Okonkwo") || strings.Contains(string(rep), "555") || !strings.Contains(string(rep), "not HIPAA Safe Harbor") {
		t.Fatalf("report leaks or lacks notice: %s", rep)
	}

	out2 := filepath.Join(t.TempDir(), "out2")
	if msg, code := runBin(t, nil, "protect", "--allow-labels", "PSY", in, out2); code != 0 || !strings.Contains(msg, "withheld 0") {
		t.Fatalf("allow: %d %s", code, msg)
	}
	got2, _ := os.ReadFile(filepath.Join(out2, "Observation.ndjson"))
	if !strings.Contains(string(got2), `"o2"`) {
		t.Fatal("allowed PSY record withheld")
	}
}

func TestBinaryProtectUsage(t *testing.T) {
	t.Parallel()
	d := t.TempDir()
	for _, args := range [][]string{
		{"protect", d},
		{"protect", d, d},
		{"protect", "--allow-labels", "NOTALABEL", d, filepath.Join(d, "o")},
		{"protect", "--dates", "shift", d, filepath.Join(d, "o")},
		{"protect", "--dates", "blur", d, filepath.Join(d, "o")},
	} {
		if out, code := runBin(t, nil, args...); code == 0 {
			t.Errorf("%v accepted: %s", args, out)
		}
	}
	if out, code := runBin(t, nil, "protect", "--dates", "shift", "--shift-days", "30", d, filepath.Join(d, "o3")); code != 0 {
		t.Errorf("shift: %d %s", code, out)
	}
}

func TestBinaryRefusesLoginOverPlainHTTP(t *testing.T) {
	t.Parallel()
	out, code := runBin(t, []string{"FHIRCTL_FROM_TOKEN=abc"}, "export", "--from", "http://fhir.example.org/fhir", "--types", "Patient", "--out", t.TempDir())
	if code != 1 || !strings.Contains(out, "unencrypted") {
		t.Fatalf("%d: %s", code, out)
	}
	// Loopback is allowed: local test servers use http.
	s := fhirtest.New()
	defer s.Close()
	s.Token.Store("abc")
	if out, code := runBin(t, []string{"FHIRCTL_FROM_TOKEN=abc"}, "export", "--from", s.URL, "--types", "Patient", "--out", t.TempDir()); code != 0 {
		t.Fatalf("loopback: %d %s", code, out)
	}
}

func TestPlainHTTPRemote(t *testing.T) {
	t.Parallel()
	for u, want := range map[string]bool{
		"http://fhir.example.org": true, "http://10.0.0.5:8080/fhir": true,
		"https://fhir.example.org": false, "http://localhost:8080": false,
		"http://127.0.0.1:9": false, "http://[::1]:9": false, "::bad": false,
	} {
		if got := plainHTTPRemote(u); got != want {
			t.Errorf("%s = %v", u, got)
		}
	}
}

func TestBinaryProtectMasksStructuredFields(t *testing.T) {
	t.Parallel()
	in, out := t.TempDir(), filepath.Join(t.TempDir(), "o")
	_ = os.WriteFile(filepath.Join(in, "Patient.ndjson"), []byte(protectPatient+"\n"), 0o600)
	if msg, code := runBin(t, nil, "protect", in, out); code != 0 {
		t.Fatalf("%d %s", code, msg)
	}
	b, _ := os.ReadFile(filepath.Join(out, "Patient.ndjson"))
	if strings.Contains(string(b), "Okonkwo") || strings.Contains(string(b), "555-201-3344") || !strings.Contains(string(b), `"id":"p1"`) {
		t.Fatalf("structured identifiers kept: %s", b)
	}
	out2 := filepath.Join(t.TempDir(), "o2")
	runBin(t, nil, "protect", "--keep-structured", in, out2)
	b2, _ := os.ReadFile(filepath.Join(out2, "Patient.ndjson"))
	if !strings.Contains(string(b2), "Okonkwo") {
		t.Fatalf("--keep-structured masked anyway: %s", b2)
	}
}
