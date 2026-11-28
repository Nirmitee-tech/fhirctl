// Package mcp is a small Model Context Protocol server over stdio: JSON-RPC
// 2.0, one message per line.
//
// It speaks two eras of the protocol. Legacy clients open with initialize
// and get 2025-11-25 or 2025-06-18. Modern clients (2026-07-28) send the
// revision in params._meta on every request and may probe with
// server/discover. A process that has seen initialize refuses modern
// requests, and one that served a modern request other than server/discover
// refuses initialize.
//
// The server exposes tools only. It declares no resources, prompts,
// logging, sampling, elicitation or extensions, never sends a request to the
// client, and answers every unknown method with -32601.
//
// What it does not do: HTTP transport, headers and sessions (milestone 3).
// The 2026-07-28 result shapes here follow the plan's wording. They were not
// checked against a pinned 2026-07-28 schema file, because none is in the
// repository yet.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
)

// Protocol revisions.
const (
	Modern    = "2026-07-28"
	Legacy1   = "2025-11-25"
	Legacy2   = "2025-06-18"
	metaKey   = "io.modelcontextprotocol/protocolVersion"
	serverKey = "io.modelcontextprotocol/serverInfo"
)

// Supported lists every revision this server speaks, newest first.
var Supported = []string{Modern, Legacy1, Legacy2}

// JSON-RPC error codes. These are the only codes the server sends.
const (
	CodeParse          = -32700
	CodeInvalidRequest = -32600
	CodeNoMethod       = -32601
	CodeInvalidParams  = -32602
	CodeHeaderMismatch = -32020 // HTTP only; listed for completeness
	CodeNoCapability   = -32021 // HTTP only; listed for completeness
	CodeVersion        = -32022
)

// Fixed error messages. The client never sees any other text in an error.
const (
	MsgParse       = "The message is not valid JSON."
	MsgInvalid     = "The message is not a valid JSON-RPC 2.0 request."
	MsgNoMethod    = "Method not found."
	MsgParams      = "The params do not match the request schema."
	MsgUnknownTool = "Unknown tool."
	MsgVersion     = "Unsupported protocol version."
	MsgEra         = "This connection already uses another protocol revision. Start a new connection."
	MsgInitFirst   = "Send initialize first, or name the protocol revision in params._meta."
)

// MaxMessage is the largest message accepted, in bytes.
const MaxMessage = 4 << 20

// Tool is one tool as tools/list shows it.
type Tool struct {
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	InputSchema  json.RawMessage `json:"inputSchema"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
}

// Result is what a tool call returns. Text is the JSON shown as the single
// text item. Structured is set only on a successful call.
type Result struct {
	Text       string
	Structured json.RawMessage
	IsError    bool
}

// Handler serves the tools.
type Handler interface {
	Tools() []Tool
	Call(ctx context.Context, name string, args json.RawMessage) Result
}

// Server is one stdio connection.
type Server struct {
	Name    string
	Version string
	H       Handler

	mu        sync.Mutex
	legacy    bool // saw initialize
	modernUse bool // served a modern request other than server/discover
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  *string         `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

var null = json.RawMessage("null")

// Serve reads requests from r and writes responses to w until r ends or ctx
// is cancelled. Requests are handled one at a time, in order.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), MaxMessage)
	for sc.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		resp := s.Handle(ctx, line)
		if resp == nil {
			continue
		}
		if _, err := w.Write(append(resp, '\n')); err != nil {
			return err
		}
	}
	if errors.Is(sc.Err(), bufio.ErrTooLong) {
		b, _ := json.Marshal(response{JSONRPC: "2.0", ID: null, Error: &rpcError{Code: CodeInvalidRequest, Message: MsgInvalid}})
		_, _ = w.Write(append(b, '\n'))
	}
	return sc.Err()
}

// Handle answers one message. It returns nil for a notification or a
// response sent by the client.
func (s *Server) Handle(ctx context.Context, msg []byte) []byte {
	resp := s.handle(ctx, msg)
	if resp == nil {
		return nil
	}
	b, err := json.Marshal(resp)
	if err != nil { // a handler produced something that cannot be encoded
		b, _ = json.Marshal(response{JSONRPC: "2.0", ID: resp.ID, Error: &rpcError{Code: CodeInvalidRequest, Message: MsgInvalid}})
	}
	return b
}

func fail(id json.RawMessage, code int, msg string, data any) *response {
	return &response{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg, Data: data}}
}

func validID(id json.RawMessage) bool {
	if len(id) == 0 {
		return false
	}
	switch id[0] {
	case '"':
		return true
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		var n json.Number
		return json.Unmarshal(id, &n) == nil
	}
	return false
}

func (s *Server) handle(ctx context.Context, msg []byte) *response {
	if !json.Valid(msg) {
		return fail(null, CodeParse, MsgParse, nil)
	}
	if msg[0] != '{' { // batches and bare values are not requests
		return fail(null, CodeInvalidRequest, MsgInvalid, nil)
	}
	var req request
	if err := json.Unmarshal(msg, &req); err != nil {
		return fail(null, CodeInvalidRequest, MsgInvalid, nil)
	}
	if req.Method == nil {
		return nil // a response from the client; this server sends no requests
	}
	if len(req.ID) == 0 {
		return nil // notification
	}
	if req.JSONRPC != "2.0" || !validID(req.ID) {
		return fail(null, CodeInvalidRequest, MsgInvalid, nil)
	}
	id, method := req.ID, *req.Method

	var params map[string]json.RawMessage
	if len(req.Params) > 0 && !bytes.Equal(req.Params, null) {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return fail(id, CodeInvalidParams, MsgParams, nil)
		}
	}
	version, modern, err := modernVersion(params)
	if err != nil {
		return fail(id, CodeInvalidParams, MsgParams, nil)
	}

	if method == "ping" {
		return s.ok(id, map[string]any{}, modern)
	}
	if method == "initialize" {
		return s.initialize(id, params)
	}
	if modern {
		if version != Modern {
			return fail(id, CodeVersion, MsgVersion, map[string]any{"supported": Supported, "requested": version})
		}
		s.mu.Lock()
		if s.legacy {
			s.mu.Unlock()
			return fail(id, CodeInvalidRequest, MsgEra, nil)
		}
		if method != "server/discover" {
			s.modernUse = true
		}
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		legacy := s.legacy
		s.mu.Unlock()
		if !legacy && method != "server/discover" {
			return fail(id, CodeInvalidRequest, MsgInitFirst, nil)
		}
	}

	switch method {
	case "server/discover":
		return s.ok(id, map[string]any{
			"supportedVersions": Supported,
			"capabilities":      capabilities(),
			"serverInfo":        s.info(),
			"ttlMs":             300000,
			"cacheScope":        "private",
		}, true)
	case "tools/list":
		res := map[string]any{"tools": s.H.Tools()}
		if modern {
			res["ttlMs"] = 300000
			res["cacheScope"] = "private"
		}
		return s.ok(id, res, modern)
	case "tools/call":
		return s.call(ctx, id, params, modern)
	default:
		return fail(id, CodeNoMethod, MsgNoMethod, nil)
	}
}

// modernVersion reads params._meta[protocolVersion]. A request carrying it
// is a modern request.
func modernVersion(params map[string]json.RawMessage) (string, bool, error) {
	raw, ok := params["_meta"]
	if !ok {
		return "", false, nil
	}
	var meta map[string]json.RawMessage
	if err := json.Unmarshal(raw, &meta); err != nil {
		return "", false, err
	}
	v, ok := meta[metaKey]
	if !ok {
		return "", false, nil
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return "", false, err
	}
	return s, true, nil
}

func (s *Server) info() map[string]string {
	return map[string]string{"name": s.Name, "version": s.Version}
}

func capabilities() map[string]any {
	return map[string]any{"tools": map[string]any{"listChanged": false}}
}

func (s *Server) ok(id json.RawMessage, res map[string]any, modern bool) *response {
	if modern {
		res["resultType"] = "complete"
		meta, _ := res["_meta"].(map[string]any)
		if meta == nil {
			meta = map[string]any{}
		}
		meta[serverKey] = s.info()
		res["_meta"] = meta
	}
	return &response{JSONRPC: "2.0", ID: id, Result: res}
}

func (s *Server) initialize(id json.RawMessage, params map[string]json.RawMessage) *response {
	var requested string
	if err := json.Unmarshal(params["protocolVersion"], &requested); err != nil || requested == "" {
		return fail(id, CodeInvalidParams, MsgParams, nil)
	}
	s.mu.Lock()
	if s.modernUse {
		s.mu.Unlock()
		return fail(id, CodeInvalidRequest, MsgEra, nil)
	}
	s.legacy = true
	s.mu.Unlock()
	version := Legacy1
	if requested == Legacy2 {
		version = Legacy2
	}
	return s.ok(id, map[string]any{
		"protocolVersion": version,
		"capabilities":    capabilities(),
		"serverInfo":      s.info(),
	}, false)
}

func (s *Server) call(ctx context.Context, id json.RawMessage, params map[string]json.RawMessage, modern bool) *response {
	var name string
	if err := json.Unmarshal(params["name"], &name); err != nil || name == "" {
		return fail(id, CodeInvalidParams, MsgParams, nil)
	}
	args := params["arguments"]
	if len(args) == 0 || bytes.Equal(args, null) {
		args = json.RawMessage("{}")
	} else if args[0] != '{' {
		return fail(id, CodeInvalidParams, MsgParams, nil)
	}
	known := false
	for _, t := range s.H.Tools() {
		if t.Name == name {
			known = true
			break
		}
	}
	if !known {
		return fail(id, CodeInvalidParams, MsgUnknownTool, nil)
	}
	r := s.H.Call(ctx, name, args)
	res := map[string]any{
		"content": []map[string]string{{"type": "text", "text": r.Text}},
		"isError": r.IsError,
	}
	if !r.IsError && len(r.Structured) > 0 {
		res["structuredContent"] = r.Structured
	}
	return s.ok(id, res, modern)
}
