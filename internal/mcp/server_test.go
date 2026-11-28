package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type fakeHandler struct{ calls int }

func (f *fakeHandler) Tools() []Tool {
	return []Tool{{Name: "echo", Description: "d", InputSchema: json.RawMessage(`{"type":"object"}`)}}
}

func (f *fakeHandler) Call(_ context.Context, name string, args json.RawMessage) Result {
	f.calls++
	if strings.Contains(string(args), "fail") {
		return Result{Text: `{"error":"x"}`, Structured: json.RawMessage(`{"a":1}`), IsError: true}
	}
	return Result{Text: string(args), Structured: args}
}

func newServer() *Server { return &Server{Name: "t", Version: "1", H: &fakeHandler{}} }

type reply struct {
	ID     json.RawMessage `json:"id"`
	Result map[string]any  `json:"result"`
	Error  *struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	} `json:"error"`
}

func send(t *testing.T, s *Server, msg string) reply {
	t.Helper()
	b := s.Handle(context.Background(), []byte(msg))
	if b == nil {
		t.Fatalf("no reply to %s", msg)
	}
	var r reply
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func code(r reply) int {
	if r.Error == nil {
		return 0
	}
	return r.Error.Code
}

const modernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}`

func TestInitializeVersions(t *testing.T) {
	t.Parallel()
	for req, want := range map[string]string{
		"2025-11-25": "2025-11-25", "2025-06-18": "2025-06-18",
		"2024-11-05": "2025-11-25", "2026-07-28": "2025-11-25",
	} {
		s := newServer()
		r := send(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+req+`"}}`)
		if r.Result["protocolVersion"] != want {
			t.Errorf("%s: got %v", req, r.Result)
		}
		caps := r.Result["capabilities"].(map[string]any)
		if len(caps) != 1 || caps["tools"].(map[string]any)["listChanged"] != false {
			t.Errorf("capabilities %v", caps)
		}
		if _, ok := r.Result["resultType"]; ok {
			t.Error("legacy result has resultType")
		}
	}
}

func TestInitializeBadParams(t *testing.T) {
	t.Parallel()
	s := newServer()
	for _, m := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":5}}`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":[1]}`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"_meta":5,"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":5}}}`,
	} {
		if c := code(send(t, s, m)); c != CodeInvalidParams {
			t.Errorf("%s: code %d", m, c)
		}
	}
}

func TestModernUnsupportedVersion(t *testing.T) {
	t.Parallel()
	s := newServer()
	r := send(t, s, `{"jsonrpc":"2.0","id":"a","method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2030-01-01"}}}`)
	if code(r) != CodeVersion || r.Error.Message != MsgVersion {
		t.Fatalf("%+v", r.Error)
	}
	if r.Error.Data["requested"] != "2030-01-01" || len(r.Error.Data["supported"].([]any)) != 3 {
		t.Fatalf("data %v", r.Error.Data)
	}
}

func TestEraLock(t *testing.T) {
	t.Parallel()
	// Saw initialize: refuses modern requests.
	s := newServer()
	send(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if c := code(send(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{`+modernMeta+`}}`)); c != CodeInvalidRequest {
		t.Fatalf("modern after initialize: %d", c)
	}
	// Served a modern tools/list: refuses initialize.
	s = newServer()
	if r := send(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{`+modernMeta+`}}`); r.Result["resultType"] != "complete" || r.Result["cacheScope"] != "private" {
		t.Fatalf("modern list %v", r.Result)
	}
	if c := code(send(t, s, `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)); c != CodeInvalidRequest {
		t.Fatalf("initialize after modern: %d", c)
	}
	// Served only server/discover: accepts initialize.
	s = newServer()
	r := send(t, s, `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{`+modernMeta+`}}`)
	if r.Result["resultType"] != "complete" || r.Result["ttlMs"] == nil || len(r.Result["supportedVersions"].([]any)) != 3 {
		t.Fatalf("discover %v", r.Result)
	}
	meta := r.Result["_meta"].(map[string]any)
	if meta["io.modelcontextprotocol/serverInfo"] == nil {
		t.Fatal("no serverInfo in _meta")
	}
	if c := code(send(t, s, `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)); c != 0 {
		t.Fatalf("initialize after discover: %d", c)
	}
}

func TestDiscoverWithoutMetaAndNoInit(t *testing.T) {
	t.Parallel()
	s := newServer()
	if r := send(t, s, `{"jsonrpc":"2.0","id":1,"method":"server/discover"}`); r.Result["cacheScope"] != "private" {
		t.Fatalf("%v", r)
	}
	if c := code(send(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)); c != CodeInvalidRequest {
		t.Fatalf("list before initialize: %d", c)
	}
	if r := send(t, s, `{"jsonrpc":"2.0","id":3,"method":"ping"}`); r.Result == nil {
		t.Fatal("ping failed")
	}
}

func TestDiscoverIdenticalAcrossSession(t *testing.T) {
	t.Parallel()
	s := newServer()
	a := s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{`+modernMeta+`}}`))
	send(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo",`+modernMeta+`}}`)
	b := s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{`+modernMeta+`}}`))
	if !bytes.Equal(a, b) {
		t.Fatalf("discover changed:\n%s\n%s", a, b)
	}
	if strings.Contains(string(a), "extensions") || strings.Contains(string(a), "resources") || strings.Contains(string(a), "prompts") {
		t.Fatalf("declares more than tools: %s", a)
	}
}

func legacy(t *testing.T) *Server {
	s := newServer()
	send(t, s, `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
	return s
}

func TestToolsCall(t *testing.T) {
	t.Parallel()
	s := legacy(t)
	r := send(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"x":1}}}`)
	if r.Result["isError"] != false || r.Result["structuredContent"] == nil {
		t.Fatalf("%v", r.Result)
	}
	c := r.Result["content"].([]any)[0].(map[string]any)
	if c["type"] != "text" || c["text"] != `{"x":1}` {
		t.Fatalf("content %v", c)
	}
	r = send(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"fail":1}}}`)
	if r.Result["isError"] != true || r.Result["structuredContent"] != nil {
		t.Fatalf("error result %v", r.Result)
	}
	r = send(t, s, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":null}}`)
	if r.Result["isError"] != false {
		t.Fatalf("null args %v", r.Result)
	}
	if r := send(t, s, `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`); len(r.Result["tools"].([]any)) != 1 || r.Result["ttlMs"] != nil {
		t.Fatalf("list %v", r.Result)
	}
}

func TestToolsCallErrors(t *testing.T) {
	t.Parallel()
	s := legacy(t)
	cases := map[string]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nope"}}`:                 MsgUnknownTool,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`:                              MsgParams,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":3}}`:                      MsgParams,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":[1]}}`: MsgParams,
	}
	for m, want := range cases {
		r := send(t, s, m)
		if code(r) != CodeInvalidParams || r.Error.Message != want {
			t.Errorf("%s: %+v", m, r.Error)
		}
	}
}

func TestUnknownAndListen(t *testing.T) {
	t.Parallel()
	s := legacy(t)
	for _, m := range []string{"subscriptions/listen", "resources/list", "prompts/list", "logging/setLevel"} {
		if c := code(send(t, s, `{"jsonrpc":"2.0","id":1,"method":"`+m+`"}`)); c != CodeNoMethod {
			t.Errorf("%s: %d", m, c)
		}
	}
}

func TestMalformed(t *testing.T) {
	t.Parallel()
	s := newServer()
	cases := map[string]int{
		`{bad`: CodeParse,
		`[{"jsonrpc":"2.0","id":1,"method":"x"}]`:     CodeInvalidRequest,
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`:    CodeInvalidRequest,
		`{"jsonrpc":"2.0","id":{},"method":"ping"}`:   CodeInvalidRequest,
		`{"jsonrpc":"2.0","id":true,"method":"ping"}`: CodeInvalidRequest,
		`{"jsonrpc":"2.0","id":1,"method":5}`:         CodeInvalidRequest,
	}
	for m, want := range cases {
		r := send(t, s, m)
		if code(r) != want || string(r.ID) != "null" {
			t.Errorf("%s: %+v id=%s", m, r.Error, r.ID)
		}
	}
	// Notifications and client responses get no reply.
	for _, m := range []string{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":1,"result":{}}`,
	} {
		if b := s.Handle(context.Background(), []byte(m)); b != nil {
			t.Errorf("%s: reply %s", m, b)
		}
	}
	if r := send(t, s, `{"jsonrpc":"2.0","id":-1.5,"method":"ping"}`); string(r.ID) != "-1.5" {
		t.Errorf("numeric id %s", r.ID)
	}
}

type badHandler struct{ fakeHandler }

func (badHandler) Call(context.Context, string, json.RawMessage) Result {
	return Result{Text: "x", Structured: json.RawMessage(`{bad`)}
}

func TestUnencodableResult(t *testing.T) {
	t.Parallel()
	s := &Server{H: &badHandler{}}
	send(t, s, `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
	if c := code(send(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`)); c != CodeInvalidRequest {
		t.Fatalf("code %d", c)
	}
}

func TestServeLoop(t *testing.T) {
	t.Parallel()
	in := strings.NewReader("\n" + `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" + `{bad` + "\n")
	var out bytes.Buffer
	if err := newServer().Serve(context.Background(), in, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %q", out.String())
	}
}

func TestServeTooLong(t *testing.T) {
	t.Parallel()
	in := strings.NewReader(strings.Repeat("x", MaxMessage+10))
	var out bytes.Buffer
	if err := newServer().Serve(context.Background(), in, &out); err == nil || !strings.Contains(out.String(), "-32600") {
		t.Fatalf("err=%v out=%q", err, out.String())
	}
}

func TestServeCancelled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := newServer().Serve(ctx, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"), &bytes.Buffer{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v", err)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestServeWriteError(t *testing.T) {
	t.Parallel()
	if err := newServer().Serve(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"), failWriter{}); err == nil {
		t.Fatal("no error")
	}
}

// Only the listed codes ever appear.
func TestOnlyListedCodes(t *testing.T) {
	t.Parallel()
	allowed := map[int]bool{CodeParse: true, CodeInvalidRequest: true, CodeNoMethod: true, CodeInvalidParams: true,
		CodeHeaderMismatch: true, CodeNoCapability: true, CodeVersion: true}
	s := newServer()
	for _, m := range []string{`x`, `{}`, `{"jsonrpc":"2.0","id":1,"method":"a"}`, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{` + modernMeta + `}}`} {
		if b := s.Handle(context.Background(), []byte(m)); b != nil {
			var r reply
			_ = json.Unmarshal(b, &r)
			if r.Error != nil && !allowed[r.Error.Code] {
				t.Errorf("%s: code %d", m, r.Error.Code)
			}
		}
	}
}
