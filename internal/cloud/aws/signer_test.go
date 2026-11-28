package aws

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/fhir"
)

var _ fhir.RequestSigner = (*Signer)(nil)

// Inputs shared by every case in the AWS SigV4 test suite
// (awslabs/aws-c-auth tests/aws-signing-test-suite/v4).
var suiteCreds = Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}

func suiteTime() time.Time { return time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC) }

const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// TestAWSTestSuiteVectors checks the canonical request and the signature
// against the published values, copied verbatim from the suite's
// header-canonical-request.txt and header-signature.txt files.
func TestAWSTestSuiteVectors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, method, url, body string
		headers                 [][2]string
		signBody                bool
		canon, sig              string
	}{
		{
			name: "get-vanilla", method: "GET", url: "http://example.amazonaws.com/",
			canon: "GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\n" + emptyHash,
			sig:   "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
		},
		{
			name: "get-vanilla-query-order-key-case", method: "GET", url: "http://example.amazonaws.com/?Param2=value2&Param1=value1",
			canon: "GET\n/\nParam1=value1&Param2=value2\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\n" + emptyHash,
			sig:   "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
		},
		{
			name: "get-utf8", method: "GET", url: "http://example.amazonaws.com/%E1%88%B4",
			canon: "GET\n/%E1%88%B4\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\n" + emptyHash,
			sig:   "8318018e0b0f223aa2bbf98705b62bb787dc9c0e678f255a891fd03141be5d85",
		},
		{
			name: "post-header-key-sort", method: "POST", url: "http://example.amazonaws.com/",
			headers: [][2]string{{"My-Header1", "value1"}},
			canon:   "POST\n/\n\nhost:example.amazonaws.com\nmy-header1:value1\nx-amz-date:20150830T123600Z\n\nhost;my-header1;x-amz-date\n" + emptyHash,
			sig:     "c5410059b04c1ee005303aed430f6e6645f61f4dc9e1461ec8f8916fdf18852c",
		},
		{
			name: "post-x-www-form-urlencoded", method: "POST", url: "http://example.amazonaws.com/",
			body: "Param1=value1", signBody: true,
			headers: [][2]string{{"Content-Type", "application/x-www-form-urlencoded"}, {"Content-Length", "13"}},
			canon: "POST\n/\n\ncontent-length:13\ncontent-type:application/x-www-form-urlencoded\nhost:example.amazonaws.com\n" +
				"x-amz-content-sha256:9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e\nx-amz-date:20150830T123600Z\n\n" +
				"content-length;content-type;host;x-amz-content-sha256;x-amz-date\n9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e",
			sig: "d3875051da38690788ef43de4db0d8f280229d82040bfac253562e56c3f20e0b",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req, err := http.NewRequest(tc.method, tc.url, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range tc.headers {
				req.Header.Set(h[0], h[1])
			}
			s := &Signer{Credentials: suiteCreds, Region: "us-east-1", Service: "service", Now: suiteTime, omitContentSHA: !tc.signBody}
			var body []byte
			if tc.body != "" {
				body = []byte(tc.body)
			}
			if err := s.Sign(req, body); err != nil {
				t.Fatal(err)
			}
			if canon, _ := canonicalRequest(req, hashHex(body)); canon != tc.canon {
				t.Errorf("canonical request:\n%s\nwant:\n%s", canon, tc.canon)
			}
			if got := req.Header.Get("Authorization"); !strings.HasSuffix(got, "Signature="+tc.sig) ||
				!strings.HasPrefix(got, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=") {
				t.Errorf("Authorization = %s, want signature %s", got, tc.sig)
			}
		})
	}
}

var authRE = regexp.MustCompile(`^AWS4-HMAC-SHA256 Credential=AKID/\d{8}/eu-west-2/healthlake/aws4_request, SignedHeaders=([a-z0-9-;]+), Signature=[0-9a-f]{64}$`)

// TestPutThroughFHIRClient sends a signed PUT through fhir.Client and checks,
// on the server side, that the headers are present and well-formed and that
// the body hash matches the bytes received. It cannot check that AWS accepts
// the signature; the vector test above covers the arithmetic.
func TestPutThroughFHIRClient(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		buf, _ := io.ReadAll(r.Body)
		m := authRE.FindStringSubmatch(r.Header.Get("Authorization"))
		switch {
		case r.Method != http.MethodPut || r.URL.Path != "/Patient/p-1":
			http.Error(w, "wrong request "+r.Method+" "+r.URL.Path, 400)
		case m == nil:
			http.Error(w, "bad Authorization: "+r.Header.Get("Authorization"), 403)
		case m[1] != "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token":
			http.Error(w, "signed headers: "+m[1], 403)
		case r.Header.Get("X-Amz-Content-Sha256") != hashHex(buf):
			http.Error(w, "payload hash mismatch", 403)
		case r.Header.Get("X-Amz-Date") != "20261128T101500Z" || r.Header.Get("X-Amz-Security-Token") != "TOKEN":
			http.Error(w, "date or token", 403)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	c := fhir.New(srv.URL, nil)
	c.HTTP = srv.Client()
	c.Signer = &Signer{
		Credentials: Credentials{AccessKeyID: "AKID", SecretAccessKey: "SECRET", SessionToken: "TOKEN"},
		Region:      "eu-west-2",
		Now:         func() time.Time { return time.Date(2026, 11, 28, 10, 15, 0, 0, time.UTC) },
	}
	if err := c.Put(context.Background(), []byte(`{"resourceType":"Patient","id":"p-1"}`)); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d", calls.Load())
	}
}

func TestSignReplacesBearerAndChecksConfig(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest("GET", "https://healthlake.us-east-1.amazonaws.com/datastore/abc/r4/Patient?name=a%20b&_count=10", nil)
	req.Header.Set("Authorization", "Bearer x")
	s := &Signer{Credentials: suiteCreds, Region: "us-east-1"}
	if err := s.Sign(req, nil); err != nil {
		t.Fatal(err)
	}
	a := req.Header.Get("Authorization")
	if !strings.Contains(a, "/us-east-1/healthlake/aws4_request") || strings.Contains(a, "Bearer") {
		t.Fatalf("Authorization = %s", a)
	}
	if canon, _ := canonicalRequest(req, emptyHash); !strings.Contains(canon, "\n_count=10&name=a%20b\n") {
		t.Fatalf("query not canonical:\n%s", canon)
	}
	if err := (&Signer{Region: "us-east-1"}).Sign(req, nil); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("missing creds: %v", err)
	}
	if err := (&Signer{Credentials: suiteCreds}).Sign(req, nil); err == nil || !strings.Contains(err.Error(), "AWS_REGION") {
		t.Fatalf("missing region: %v", err)
	}
}

func TestCanonicalHelpers(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest("GET", "http://h/", nil)
	req.URL.Path = ""
	if got := canonicalURI(req.URL); got != "/" {
		t.Errorf("empty path = %q", got)
	}
	if got := canonicalQuery("b=2&&a=2&a=1&c"); got != "a=1&a=2&b=2&c=" {
		t.Errorf("query = %q", got)
	}
	if got := canonicalQuery("a=%zz"); got != "a=%25zz" {
		t.Errorf("bad escape = %q", got)
	}
	if got := uriEncode("a b/~"); got != "a%20b%2F~" {
		t.Errorf("uriEncode = %q", got)
	}
	r2 := httptest.NewRequest("GET", "http://h/", nil)
	r2.Host = ""
	r2.URL.Host = "x.example"
	r2.Header.Set("X-Multi", "  a   b ")
	r2.Header.Add("X-Multi", "c")
	if canon, signed := canonicalRequest(r2, emptyHash); !strings.Contains(canon, "host:x.example\nx-multi:a b,c\n") || signed != "host;x-multi" {
		t.Errorf("canon:\n%s\nsigned %s", canon, signed)
	}
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "credentials")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const credFile = `# comment
[default]
aws_access_key_id = DEFKEY
aws_secret_access_key = DEFSECRET

; other
[prod]
aws_access_key_id=PRODKEY
aws_secret_access_key = PROD/SECRET=
aws_session_token = PRODTOKEN
region = eu-west-1
not a pair
[sso]
sso_start_url = https://example.awsapps.com/start
`

func TestLoadCredentials(t *testing.T) {
	t.Parallel()
	file := writeFile(t, credFile)
	cases := []struct {
		name    string
		env     map[string]string
		want    Credentials
		errPart string
	}{
		{"env", map[string]string{"AWS_ACCESS_KEY_ID": "A", "AWS_SECRET_ACCESS_KEY": "S", "AWS_SESSION_TOKEN": "T", "AWS_SHARED_CREDENTIALS_FILE": file},
			Credentials{"A", "S", "T"}, ""},
		{"env half", map[string]string{"AWS_ACCESS_KEY_ID": "A"}, Credentials{}, "must both be set"},
		{"file default", map[string]string{"AWS_SHARED_CREDENTIALS_FILE": file}, Credentials{"DEFKEY", "DEFSECRET", ""}, ""},
		{"file profile", map[string]string{"AWS_SHARED_CREDENTIALS_FILE": file, "AWS_PROFILE": "prod"}, Credentials{"PRODKEY", "PROD/SECRET=", "PRODTOKEN"}, ""},
		{"home path", map[string]string{"HOME": filepath.Dir(filepath.Dir(file)), "AWS_PROFILE": "nope"}, Credentials{}, "no AWS credentials found"},
		{"profile missing", map[string]string{"AWS_SHARED_CREDENTIALS_FILE": file, "AWS_PROFILE": "nope"}, Credentials{}, `profile "nope" not found`},
		{"profile without keys", map[string]string{"AWS_SHARED_CREDENTIALS_FILE": file, "AWS_PROFILE": "sso"}, Credentials{}, "needs both"},
		{"no file", map[string]string{"AWS_SHARED_CREDENTIALS_FILE": filepath.Join(t.TempDir(), "none")}, Credentials{}, "no AWS credentials found"},
		{"no home", map[string]string{}, Credentials{}, "no AWS credentials found"},
		{"file is a dir", map[string]string{"AWS_SHARED_CREDENTIALS_FILE": t.TempDir()}, Credentials{}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := LoadCredentials(env(tc.env))
			if tc.name == "file is a dir" {
				if err == nil {
					t.Fatal("want an error for a directory")
				}
				return
			}
			if tc.errPart != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errPart) {
					t.Fatalf("err = %v, want %q", err, tc.errPart)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %+v, %v; want %+v", got, err, tc.want)
			}
		})
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("disk error") }

func TestParseCredentialsFileReadError(t *testing.T) {
	t.Parallel()
	if _, err := ParseCredentialsFile(errReader{}, "default"); err == nil {
		t.Fatal("want read error")
	}
}

func TestNewFromEnv(t *testing.T) {
	t.Parallel()
	keys := map[string]string{"AWS_ACCESS_KEY_ID": "A", "AWS_SECRET_ACCESS_KEY": "S"}
	with := func(extra map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range keys {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	s, err := newFromEnv("", env(with(map[string]string{"AWS_REGION": "us-west-2", "AWS_DEFAULT_REGION": "x"})))
	if err != nil || s.Region != "us-west-2" || s.Service != ServiceHealthLake {
		t.Fatalf("%+v %v", s, err)
	}
	if s, _ := newFromEnv("", env(with(map[string]string{"AWS_DEFAULT_REGION": "ap-south-1"}))); s.Region != "ap-south-1" {
		t.Fatalf("default region: %+v", s)
	}
	if s, _ := newFromEnv("eu-central-1", env(with(map[string]string{"AWS_REGION": "us-west-2"}))); s.Region != "eu-central-1" {
		t.Fatalf("explicit region: %+v", s)
	}
	if _, err := newFromEnv("", env(keys)); err == nil || !strings.Contains(err.Error(), "AWS_REGION") {
		t.Fatalf("no region: %v", err)
	}
	if _, err := newFromEnv("us-east-1", env(map[string]string{})); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("no creds: %v", err)
	}
	// NewFromEnv reads the real environment; with an explicit region it either
	// finds credentials or reports them missing, and never panics.
	if s, err := NewFromEnv("us-east-1"); err == nil && s.Region != "us-east-1" {
		t.Fatalf("NewFromEnv region %q", s.Region)
	}
}

func TestSignDefaultClock(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest("GET", "http://h/", nil)
	if err := (&Signer{Credentials: suiteCreds, Region: "us-east-1"}).Sign(req, nil); err != nil {
		t.Fatal(err)
	}
	d, err := time.Parse(timeFormat, req.Header.Get("X-Amz-Date"))
	if err != nil || time.Since(d) > time.Minute {
		t.Fatalf("date %v %v", d, err)
	}
}
