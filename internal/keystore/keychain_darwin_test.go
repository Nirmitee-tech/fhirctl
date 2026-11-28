//go:build keychain && darwin

package keystore

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
)

// TestRealKeychain writes, reads and deletes a throwaway item in the login
// keychain through the real `security` tool. Run with: go test -tags keychain
func TestRealKeychain(t *testing.T) {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "test-" + hex.EncodeToString(b)
	k := &MacKeychain{Runner: ExecRunner{}}
	t.Cleanup(func() { _ = k.Delete(name) })
	if _, err := k.Get(name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("before set: %v", err)
	}
	secret := []byte("real-keychain\x00\xff secret")
	if err := k.Set(name, secret); err != nil {
		t.Fatal(err)
	}
	if err := k.Set(name, secret); err != nil { // -U replaces
		t.Fatalf("second set: %v", err)
	}
	got, err := k.Get(name)
	if err != nil || string(got) != string(secret) {
		t.Fatalf("get = %q, %v", got, err)
	}
	if err := k.Delete(name); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Get(name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}
