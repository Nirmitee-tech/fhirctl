package mcp

import (
	"context"
	"encoding/json"
	"testing"
)

// FuzzHandle checks that any message gets either no reply or one valid
// JSON-RPC reply, and never a panic.
func FuzzHandle(f *testing.F) {
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":"x","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
		`[1,2]`, `{`, `null`, `{"jsonrpc":"2.0","method":"x"}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, msg []byte) {
		s := newServer()
		b := s.Handle(context.Background(), msg)
		if b != nil && !json.Valid(b) {
			t.Fatalf("invalid reply %s", b)
		}
	})
}
