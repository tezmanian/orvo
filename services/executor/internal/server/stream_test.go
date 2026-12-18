package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type streamFixture struct {
	d       *action.Dispatcher
	logs    *syncBuf
	started chan struct{} // closed when test.stream.block wrote its first frame
	ended   chan error    // receives the context error seen by test.stream.block
	flooded chan error    // receives the write error seen by test.stream.flood
}

const secretLine = "SECRET-LOG-LINE"

func newStreamFixture(t *testing.T) *streamFixture {
	t.Helper()
	f := &streamFixture{logs: &syncBuf{}, started: make(chan struct{}), ended: make(chan error, 1), flooded: make(chan error, 1)}
	reg := action.NewRegistry()
	modeSchema := action.Schema{{Name: "mode", Type: action.Enum, Enum: []string{"ok", "notfound", "late", "limit"}}}
	logs := func(ctx context.Context, c action.Call, w action.StreamWriter) (string, error) {
		switch c.Params.String("mode") {
		case "notfound":
			return "", &action.Error{Code: action.CodeNotFound, Message: "not found", Reason: "detail"}
		case "late":
			_ = w.WriteFrame(action.Frame{Stream: "stdout", Line: secretLine})
			return "", &action.Error{Code: action.CodeUpstreamError, Message: "docker endpoint returned an error", Reason: "detail"}
		case "limit":
			_ = w.WriteFrame(action.Frame{Stream: "stderr", Time: "2024-01-02T03:04:05Z", Line: secretLine})
			return action.EndMaxBytes, nil
		}
		for _, l := range []string{secretLine, "second"} {
			if err := w.WriteFrame(action.Frame{Stream: "stdout", Line: l}); err != nil {
				return action.EndWriteFailed, nil
			}
		}
		return action.EndCompleted, nil
	}
	block := func(ctx context.Context, c action.Call, w action.StreamWriter) (string, error) {
		if err := w.WriteFrame(action.Frame{Stream: "stdout", Line: "hello"}); err != nil {
			return action.EndWriteFailed, nil
		}
		close(f.started)
		<-ctx.Done()
		f.ended <- ctx.Err()
		return action.EndClientGone, nil
	}
	flood := func(ctx context.Context, c action.Call, w action.StreamWriter) (string, error) {
		line := strings.Repeat("x", 32<<10)
		for i := 0; i < 8192; i++ {
			if err := w.WriteFrame(action.Frame{Stream: "stdout", Line: line}); err != nil {
				f.flooded <- err
				return action.EndWriteFailed, nil
			}
		}
		f.flooded <- nil
		return action.EndCompleted, nil
	}
	plain := func(context.Context, action.Call) (any, error) { return "ok", nil }
	for _, s := range []action.Spec{
		{Name: "test.stream.logs", MinRole: action.RoleViewer, Schema: modeSchema, StreamHandler: logs},
		{Name: "test.stream.block", MinRole: action.RoleViewer, StreamHandler: block},
		{Name: "test.stream.flood", MinRole: action.RoleViewer, StreamHandler: flood},
		{Name: "test.stream.wipe", MinRole: action.RoleOperator, Destructive: true, StreamHandler: logs},
		{Name: "test.thing.list", MinRole: action.RoleViewer, Handler: plain},
	} {
		if err := reg.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	f.d = action.NewDispatcher(reg, confirm.New(), audit.New(slog.New(slog.NewJSONHandler(f.logs, nil))))
	return f
}

func envBody(act, mode string) string {
	b := `{"user":"u","role":"viewer","action":"` + act + `","target":"t"`
	if mode != "" {
		b += `,"params":{"mode":"` + mode + `"}`
	}
	return b + `}`
}

func ndjson(t *testing.T, body string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("invalid NDJSON line %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

func TestStreamEndpoint(t *testing.T) {
	f := newStreamFixture(t)
	h := New(fakeRevoker{}, f.d, nil)

	rec := post(h, "/actions/stream", envBody("test.stream.logs", "ok"))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("status = %d, type = %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	lines := ndjson(t, rec.Body.String())
	if len(lines) != 3 || lines[0]["stream"] != "stdout" || lines[0]["line"] != secretLine || lines[1]["line"] != "second" {
		t.Fatalf("lines = %v", lines)
	}
	end, ok := lines[2]["end"].(map[string]any)
	if !ok || end["reason"] != "completed" {
		t.Fatalf("last line = %v", lines[2])
	}

	rec = post(h, "/actions/stream", envBody("test.stream.logs", "limit"))
	lines = ndjson(t, rec.Body.String())
	if len(lines) != 2 || lines[0]["ts"] != "2024-01-02T03:04:05Z" || lines[1]["end"].(map[string]any)["reason"] != "max_bytes" {
		t.Fatalf("lines = %v", lines)
	}
}

func TestStreamErrorsBeforeAndAfterFirstByte(t *testing.T) {
	f := newStreamFixture(t)
	h := New(fakeRevoker{}, f.d, nil)

	// Before the first byte: normal JSON error with status code.
	rec := post(h, "/actions/stream", envBody("test.stream.logs", "notfound"))
	if rec.Code != 404 || errCode(t, rec) != "not_found" || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}

	// After the first byte: status 200 and an error frame without details.
	rec = post(h, "/actions/stream", envBody("test.stream.logs", "late"))
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	lines := ndjson(t, rec.Body.String())
	if len(lines) != 2 {
		t.Fatalf("lines = %v", lines)
	}
	e, ok := lines[1]["error"].(map[string]any)
	if !ok || e["code"] != "upstream_error" || len(e) != 1 {
		t.Fatalf("last line = %v", lines[1])
	}
}

func TestStreamEndpointChecks(t *testing.T) {
	f := newStreamFixture(t)
	h := New(fakeRevoker{}, f.d, nil)
	cases := []struct {
		name, path, body string
		status           int
		code             string
	}{
		{"non-streaming action on stream endpoint", "/actions/stream", envBody("test.thing.list", ""), 400, "invalid_request"},
		{"streaming action on /actions", "/actions", envBody("test.stream.logs", "ok"), 400, "invalid_request"},
		{"unknown action", "/actions/stream", envBody("test.stream.nope", ""), 404, "unknown_action"},
		{"invalid params", "/actions/stream", envBody("test.stream.logs", "weird"), 422, "invalid_params"},
		{"unknown field", "/actions/stream", `{"user":"u","role":"viewer","action":"test.stream.logs","target":"t","cmd":"ls"}`, 400, "invalid_request"},
		{"too large", "/actions/stream", `{"user":"` + strings.Repeat("a", action.MaxBodyBytes) + `"}`, 400, "invalid_request"},
		{"role too low", "/actions/stream", `{"user":"u","role":"viewer","action":"test.stream.wipe","target":"t"}`, 403, "forbidden"},
		{"confirmation required", "/actions/stream", `{"user":"u","role":"operator","action":"test.stream.wipe","target":"t"}`, 409, "confirmation_required"},
		{"bad token", "/actions/stream", `{"user":"u","role":"operator","action":"test.stream.wipe","target":"t","confirmationToken":"x"}`, 403, "confirmation_invalid"},
	}
	for _, tc := range cases {
		rec := post(h, tc.path, tc.body)
		if rec.Code != tc.status || errCode(t, rec) != tc.code {
			t.Errorf("%s: status = %d (%s), want %d %s", tc.name, rec.Code, rec.Body, tc.status, tc.code)
		}
	}
}

func TestStreamEndpointNeedsClientCertificate(t *testing.T) {
	f := newStreamFixture(t)
	rec := httptest.NewRecorder()
	New(fakeRevoker{}, f.d, nil).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/actions/stream", strings.NewReader(envBody("test.stream.logs", "ok"))))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestStreamAuditHasNoLogLines(t *testing.T) {
	f := newStreamFixture(t)
	h := New(fakeRevoker{}, f.d, nil)
	_ = post(h, "/actions/stream", envBody("test.stream.logs", "ok"))
	out := f.logs.String()
	if strings.Contains(out, secretLine) || strings.Contains(out, "second") {
		t.Fatalf("audit log contains log lines: %s", out)
	}
	if !strings.Contains(out, `"event":"stream_start"`) || !strings.Contains(out, `"event":"stream_end"`) ||
		!strings.Contains(out, `"end_reason":"completed"`) {
		t.Fatalf("audit log = %s", out)
	}
}

func TestStreamClientDisconnectCancelsHandler(t *testing.T) {
	f := newStreamFixture(t)
	srv := httptest.NewServer(handleStream(f.d, time.Second))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, strings.NewReader(envBody("test.stream.block", "")))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil || !strings.Contains(line, `"line":"hello"`) {
		t.Fatalf("first line = %q, err = %v", line, err)
	}
	<-f.started
	cancel()
	_ = resp.Body.Close()

	select {
	case err := <-f.ended:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("handler context error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler was not cancelled after the client disconnected")
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(f.logs.String(), `"event":"stream_end"`) {
		if time.Now().After(deadline) {
			t.Fatalf("no stream_end entry: %s", f.logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(f.logs.String(), `"end_reason":"client_disconnect"`) {
		t.Fatalf("audit log = %s", f.logs.String())
	}
}

func TestStreamSlowClientHitsWriteDeadline(t *testing.T) {
	f := newStreamFixture(t)
	srv := httptest.NewServer(handleStream(f.d, 200*time.Millisecond))
	defer srv.Close()

	resp, err := srv.Client().Post(srv.URL, "application/json", strings.NewReader(envBody("test.stream.flood", "")))
	if err != nil {
		t.Fatal(err)
	}
	// The client never reads the body, so the server's writes back up.
	defer resp.Body.Close()
	select {
	case err := <-f.flooded:
		if err == nil {
			t.Fatal("stream of 256 MiB completed although the client did not read")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("stalled client did not end the stream")
	}
}
