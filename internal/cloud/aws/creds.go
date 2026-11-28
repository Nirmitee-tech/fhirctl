// Package aws signs FHIR requests to AWS HealthLake with Signature Version 4,
// using only the Go standard library.
package aws

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Credentials are the static keys used to sign a request.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string // optional, for temporary credentials
}

// ErrNoCredentials means no access key was found in any supported place.
var ErrNoCredentials = errors.New("no AWS credentials found: set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, " +
	"or add the profile to the shared credentials file (~/.aws/credentials or AWS_SHARED_CREDENTIALS_FILE)")

// LoadCredentials looks for credentials in this order: the environment
// variables, then the shared credentials file profile. getenv is os.Getenv in
// normal use and a map lookup in tests.
func LoadCredentials(getenv func(string) string) (Credentials, error) {
	id, secret := getenv("AWS_ACCESS_KEY_ID"), getenv("AWS_SECRET_ACCESS_KEY")
	switch {
	case id != "" && secret != "":
		return Credentials{AccessKeyID: id, SecretAccessKey: secret, SessionToken: getenv("AWS_SESSION_TOKEN")}, nil
	case id != "" || secret != "":
		return Credentials{}, errors.New("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must both be set, but only one is")
	}
	path := getenv("AWS_SHARED_CREDENTIALS_FILE")
	if path == "" {
		home := getenv("HOME")
		if home == "" {
			return Credentials{}, ErrNoCredentials
		}
		path = filepath.Join(home, ".aws", "credentials")
	}
	profile := getenv("AWS_PROFILE")
	if profile == "" {
		profile = "default"
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Credentials{}, ErrNoCredentials
		}
		return Credentials{}, fmt.Errorf("read AWS credentials file: %w", err)
	}
	defer f.Close()
	c, err := ParseCredentialsFile(f, profile)
	if err != nil {
		return Credentials{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// ParseCredentialsFile reads one profile from a shared credentials file in INI
// form. It reads only aws_access_key_id, aws_secret_access_key and
// aws_session_token. Other keys (role_arn, sso_*, credential_process) are
// ignored, so a profile that relies on them reports missing keys.
func ParseCredentialsFile(r io.Reader, profile string) (Credentials, error) {
	sc := bufio.NewScanner(r)
	var c Credentials
	found, in := false, false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && line[len(line)-1] == ']' {
			in = strings.TrimSpace(line[1:len(line)-1]) == profile
			found = found || in
			continue
		}
		if !in {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "aws_access_key_id":
			c.AccessKeyID = strings.TrimSpace(v)
		case "aws_secret_access_key":
			c.SecretAccessKey = strings.TrimSpace(v)
		case "aws_session_token":
			c.SessionToken = strings.TrimSpace(v)
		}
	}
	if err := sc.Err(); err != nil {
		return Credentials{}, err
	}
	if !found {
		return Credentials{}, fmt.Errorf("profile %q not found. Set AWS_PROFILE to a profile in the file", profile)
	}
	if c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return Credentials{}, fmt.Errorf("profile %q needs both aws_access_key_id and aws_secret_access_key", profile)
	}
	return c, nil
}
