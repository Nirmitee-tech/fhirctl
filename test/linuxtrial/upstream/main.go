// Command upstream is a helper for the Linux trial job (test/linuxtrial). It
// is not part of fhirctl and is never shipped.
//
//	upstream serve DIR   run the test FHIR server with TLS and a token; write
//	                     DIR/ca.pem, DIR/server.key (0600), DIR/spki and
//	                     DIR/url; run until killed
//	upstream keys DIR    write the gateway log keys: audit.key, audit.pub and
//	                     hmac.key, in hex
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/Nirmitee-tech/fhirctl/internal/fhirtest"
)

// Token is the upstream bearer token the trial writes into the gateway's
// credential file.
const Token = "trial-upstream-token"

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: upstream serve|keys DIR")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2])
	case "keys":
		err = keys(os.Args[2])
	default:
		err = fmt.Errorf("unknown mode %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "upstream:", err)
		os.Exit(1)
	}
}

func serve(dir string) error {
	s := fhirtest.NewWith(fhirtest.Options{TLS: true, Token: Token})
	defer s.Close()
	s.Seed(`{"resourceType":"Patient","id":"p1","gender":"female","birthDate":"1970-01-01"}`,
		`{"resourceType":"Patient","id":"p2","gender":"male"}`)
	u, err := url.Parse(s.URL)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), s.CAPEM(), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "server.key"), s.ServerKeyPEM(), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "spki"), []byte(s.ServerSPKISHA256()+"\n"), 0o644); err != nil {
		return err
	}
	// Written last: the trial waits for this file.
	if err := os.WriteFile(filepath.Join(dir, "url"), []byte("https://localhost:"+u.Port()+"\n"), 0o644); err != nil {
		return err
	}
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM, os.Interrupt)
	<-c
	return nil
}

func keys(dir string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	hk := make([]byte, 32)
	if _, err := rand.Read(hk); err != nil {
		return err
	}
	for name, b := range map[string][]byte{"audit.key": priv, "audit.pub": pub, "hmac.key": hk} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(hex.EncodeToString(b)), 0o600); err != nil {
			return err
		}
	}
	return nil
}
