package audit

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
)

func newLog(t *testing.T, n int) (string, ed25519.PublicKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	var buf bytes.Buffer
	w := NewWriter(&buf, priv)
	for i := 0; i < n; i++ {
		if _, err := w.Append("agent:assistant-1", "read", map[string]string{"type": "Observation"}); err != nil {
			t.Fatal(err)
		}
	}
	return buf.String(), pub
}

func TestVerifyGood(t *testing.T) {
	t.Parallel()
	log, pub := newLog(t, 5)
	n, last, err := Verify(strings.NewReader(log), pub)
	if err != nil || n != 5 || last == "genesis" {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	t.Parallel()
	log, pub := newLog(t, 4)
	lines := strings.Split(strings.TrimSpace(log), "\n")
	otherPub, _, _ := ed25519.GenerateKey(nil)
	cases := map[string]struct {
		log string
		key ed25519.PublicKey
	}{
		"edited":    {strings.Replace(log, "Observation", "Patient", 1), pub},
		"removed":   {strings.Join(append([]string{lines[0]}, lines[2:]...), "\n"), pub},
		"reordered": {strings.Join([]string{lines[1], lines[0], lines[2], lines[3]}, "\n"), pub},
		"garbage":   {lines[0] + "\n{oops", pub},
		"wrong key": {log, ed25519.PublicKey(otherPub)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, _, err := Verify(strings.NewReader(c.log), c.key); !errors.Is(err, ErrTampered) {
				t.Fatalf("want ErrTampered, got %v", err)
			}
		})
	}
}

func TestVerifyRejectsBadKeyLength(t *testing.T) {
	t.Parallel()
	if _, _, err := Verify(strings.NewReader(""), ed25519.PublicKey([]byte("short"))); err == nil {
		t.Fatal("want error")
	}
}
