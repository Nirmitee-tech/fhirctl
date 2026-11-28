package aws

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// ServiceHealthLake is the SigV4 service name for AWS HealthLake.
const ServiceHealthLake = "healthlake"

const (
	algorithm  = "AWS4-HMAC-SHA256"
	timeFormat = "20060102T150405Z"
	dateFormat = "20060102"
)

// unsignedHeaders are left out of the signature because the transport or a
// proxy may add or change them after signing.
var unsignedHeaders = map[string]bool{
	"authorization": true, "user-agent": true, "accept": true, "accept-encoding": true,
	"connection": true, "expect": true, "x-amzn-trace-id": true,
}

// Signer implements fhir.RequestSigner with AWS Signature Version 4.
type Signer struct {
	Credentials Credentials
	Region      string
	Service     string           // defaults to ServiceHealthLake
	Now         func() time.Time // defaults to time.Now; replaced in tests

	// omitContentSHA leaves out the x-amz-content-sha256 header. Only the
	// AWS test-suite vectors that were signed without it need this.
	omitContentSHA bool
}

// NewFromEnv builds a HealthLake signer from the environment: credentials as
// described in LoadCredentials and the region from AWS_REGION, then
// AWS_DEFAULT_REGION. A non-empty region argument wins over both.
func NewFromEnv(region string) (*Signer, error) {
	return newFromEnv(region, os.Getenv)
}

func newFromEnv(region string, getenv func(string) string) (*Signer, error) {
	creds, err := LoadCredentials(getenv)
	if err != nil {
		return nil, err
	}
	if region == "" {
		region = getenv("AWS_REGION")
	}
	if region == "" {
		region = getenv("AWS_DEFAULT_REGION")
	}
	if region == "" {
		return nil, errors.New("no AWS region: set AWS_REGION, for example AWS_REGION=us-east-1")
	}
	return &Signer{Credentials: creds, Region: region, Service: ServiceHealthLake}, nil
}

// Sign adds X-Amz-Date, X-Amz-Content-Sha256, X-Amz-Security-Token (when a
// session token is set) and the Authorization header. Any existing
// Authorization header, such as a bearer token, is replaced. body must be the
// exact bytes sent; nil means an empty body.
func (s *Signer) Sign(req *http.Request, body []byte) error {
	if s.Credentials.AccessKeyID == "" || s.Credentials.SecretAccessKey == "" {
		return ErrNoCredentials
	}
	if s.Region == "" {
		return errors.New("no AWS region set on the signer. Set AWS_REGION")
	}
	service := s.Service
	if service == "" {
		service = ServiceHealthLake
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	t := now().UTC()
	stamp, day := t.Format(timeFormat), t.Format(dateFormat)
	payloadHash := hashHex(body)

	req.Header.Del("Authorization")
	req.Header.Set("X-Amz-Date", stamp)
	if !s.omitContentSHA {
		req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	}
	if s.Credentials.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", s.Credentials.SessionToken)
	}

	canon, signed := canonicalRequest(req, payloadHash)
	scope := day + "/" + s.Region + "/" + service + "/aws4_request"
	sts := algorithm + "\n" + stamp + "\n" + scope + "\n" + hashHex([]byte(canon))
	sig := hex.EncodeToString(hmacSHA256(signingKey(s.Credentials.SecretAccessKey, day, s.Region, service), sts))
	req.Header.Set("Authorization", algorithm+" Credential="+s.Credentials.AccessKeyID+"/"+scope+
		", SignedHeaders="+signed+", Signature="+sig)
	return nil
}

// canonicalRequest builds the SigV4 canonical request. It signs host and every
// header on the request except those in unsignedHeaders.
func canonicalRequest(req *http.Request, payloadHash string) (canon, signedHeaders string) {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	vals := map[string][]string{"host": {host}}
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if !unsignedHeaders[lk] && lk != "host" {
			vals[lk] = append(vals[lk], v...)
		}
	}
	names := make([]string, 0, len(vals))
	for k := range vals {
		names = append(names, k)
	}
	sort.Strings(names)
	var hb strings.Builder
	for _, n := range names {
		parts := make([]string, len(vals[n]))
		for i, v := range vals[n] {
			parts[i] = strings.Join(strings.Fields(v), " ")
		}
		hb.WriteString(n + ":" + strings.Join(parts, ",") + "\n")
	}
	signedHeaders = strings.Join(names, ";")
	canon = req.Method + "\n" + canonicalURI(req.URL) + "\n" + canonicalQuery(req.URL.RawQuery) + "\n" +
		hb.String() + "\n" + signedHeaders + "\n" + payloadHash
	return canon, signedHeaders
}

// canonicalURI encodes each decoded path segment once with the RFC 3986
// unreserved set, which is what the published AWS test-suite vectors expect
// (get-utf8: "/ሴ" becomes "/%E1%88%B4"). The AWS documentation and SDKs apply
// a second round for non-S3 services. The two agree whenever a segment holds
// only letters, digits, '-', '.', '_' and '~', which covers every legal FHIR
// resource type and id, so HealthLake paths sign the same either way. A
// segment with other characters (a space, '%', non-ASCII) may be refused by
// the server. Dot segments are not removed.
func canonicalURI(u *url.URL) string {
	if u.Path == "" {
		return "/"
	}
	segs := strings.Split(u.Path, "/")
	for i, s := range segs {
		segs[i] = uriEncode(s)
	}
	return strings.Join(segs, "/")
}

// canonicalQuery decodes each name and value, re-encodes them with the RFC
// 3986 unreserved set, and sorts by name, then by value.
func canonicalQuery(raw string) string {
	type kv struct{ k, v string }
	var pairs []kv
	for _, part := range strings.Split(raw, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		if dv, err := url.QueryUnescape(v); err == nil {
			v = dv
		}
		pairs = append(pairs, kv{uriEncode(k), uriEncode(v)})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = p.k + "=" + p.v
	}
	return strings.Join(out, "&")
}

// uriEncode percent-encodes every byte except A-Z a-z 0-9 - . _ ~ with
// upper-case hex, as SigV4 requires.
func uriEncode(s string) string {
	const hexd = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexd[c>>4])
		b.WriteByte(hexd[c&15])
	}
	return b.String()
}

func signingKey(secret, day, region, service string) []byte {
	k := hmacSHA256([]byte("AWS4"+secret), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	return hmacSHA256(k, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func hashHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
