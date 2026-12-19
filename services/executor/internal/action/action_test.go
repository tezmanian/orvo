package action

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
)

type fixture struct {
	d     *Dispatcher
	reg   *Registry
	store *confirm.Store
	clock *time.Time
	calls int
	last  Call
	logs  *bytes.Buffer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	f := &fixture{reg: NewRegistry(), clock: &now, logs: &bytes.Buffer{}}
	f.store = confirm.New(confirm.WithClock(func() time.Time { return *f.clock }))
	logger := audit.New(slog.New(slog.NewJSONHandler(f.logs, nil)))
	f.d = NewDispatcher(f.reg, f.store, logger)

	handler := func(_ context.Context, c Call) (any, error) {
		f.calls++
		f.last = c
		return map[string]string{"done": c.Target}, nil
	}
	schema := Schema{
		{Name: "name", Type: String, Required: true, MaxLen: 8, Pattern: regexp.MustCompile(`^[a-z]+$`)},
		{Name: "count", Type: Int, Min: 1, Max: 10},
		{Name: "mode", Type: Enum, Enum: []string{"fast", "slow"}},
		{Name: "force", Type: Bool},
	}
	must := func(s Spec) {
		if err := f.reg.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	must(Spec{Name: "test.thing.list", MinRole: RoleViewer, Schema: schema, Handler: handler})
	must(Spec{Name: "test.thing.restart", MinRole: RoleOperator, Schema: schema, Handler: handler})
	must(Spec{Name: "test.thing.delete", MinRole: RoleAdmin, Destructive: true, Schema: schema, Handler: handler})
	must(Spec{Name: "test.thing.stop", MinRole: RoleOperator, Destructive: true, Handler: handler})
	return f
}

func env(role, act, params, token string) Envelope {
	e := Envelope{User: "u1", Role: role, Action: act, Target: "t1", ConfirmationToken: token}
	if params != "" {
		e.Params = json.RawMessage(params)
	}
	return e
}

func wantCode(t *testing.T, err error, code Code) {
	t.Helper()
	if err == nil || CodeOf(err) != code {
		t.Fatalf("err = %v, want code %s", err, code)
	}
}

func TestRoleOrdering(t *testing.T) {
	roles := []Role{RoleViewer, RoleOperator, RoleAdmin}
	for i, have := range roles {
		for j, min := range roles {
			if have.AtLeast(min) != (i >= j) {
				t.Errorf("%s.AtLeast(%s) = %v", have, min, !(i >= j))
			}
		}
	}
	for _, bad := range []Role{"", "root", "ADMIN", "Admin "} {
		if bad.Valid() || bad.AtLeast(RoleViewer) {
			t.Errorf("role %q must be invalid", bad)
		}
	}
}

func TestExecuteRoleChecks(t *testing.T) {
	f := newFixture(t)
	p := `{"name":"abc"}`
	if _, err := f.d.Execute(context.Background(), env("viewer", "test.thing.list", p, "")); err != nil {
		t.Fatalf("viewer list: %v", err)
	}
	_, err := f.d.Execute(context.Background(), env("viewer", "test.thing.restart", p, ""))
	wantCode(t, err, CodeForbidden)
	if _, err := f.d.Execute(context.Background(), env("operator", "test.thing.restart", p, "")); err != nil {
		t.Fatalf("operator restart: %v", err)
	}
	for _, role := range []string{"", "root", "ADMIN"} {
		_, err := f.d.Execute(context.Background(), env(role, "test.thing.list", p, ""))
		wantCode(t, err, CodeInvalidRequest)
	}
	if f.calls != 2 {
		t.Fatalf("handler calls = %d, want 2", f.calls)
	}
}

func TestUnknownAction(t *testing.T) {
	f := newFixture(t)
	_, err := f.d.Execute(context.Background(), env("admin", "test.thing.nope", "", ""))
	wantCode(t, err, CodeUnknownAction)
	if HTTPStatus(err) != 404 {
		t.Fatalf("status = %d", HTTPStatus(err))
	}
}

func TestInvalidParams(t *testing.T) {
	f := newFixture(t)
	cases := map[string]string{
		"missing required": `{}`,
		"wrong type":       `{"name":5}`,
		"unknown field":    `{"name":"abc","extra":1}`,
		"too long":         `{"name":"abcdefghi"}`,
		"pattern":          `{"name":"ABC"}`,
		"enum":             `{"name":"abc","mode":"turbo"}`,
		"int too big":      `{"name":"abc","count":11}`,
		"int fractional":   `{"name":"abc","count":1.5}`,
		"bool as string":   `{"name":"abc","force":"yes"}`,
		"null value":       `{"name":null}`,
		"not an object":    `["abc"]`,
		"control chars":    `{"name":"a\nb"}`,
		"too large":        `{"name":"abc","pad":"` + strings.Repeat("x", MaxParamsBytes) + `"}`,
	}
	for name, params := range cases {
		_, err := f.d.Execute(context.Background(), env("operator", "test.thing.restart", params, ""))
		if CodeOf(err) != CodeInvalidParams {
			t.Errorf("%s: err = %v, want invalid_params", name, err)
		}
	}
	if f.calls != 0 {
		t.Fatalf("handler ran %d times for invalid params", f.calls)
	}
}

func TestValidParamsAreTyped(t *testing.T) {
	f := newFixture(t)
	_, err := f.d.Execute(context.Background(), env("operator", "test.thing.restart",
		`{"name":"abc","count":3,"mode":"fast","force":true}`, ""))
	if err != nil {
		t.Fatal(err)
	}
	p := f.last.Params
	if p.String("name") != "abc" || p.Int("count") != 3 || p.String("mode") != "fast" || !p.Bool("force") {
		t.Fatalf("params = %v", p)
	}
}

func TestEnvelopeValidation(t *testing.T) {
	f := newFixture(t)
	bad := []Envelope{
		{User: "", Role: "admin", Action: "test.thing.list", Target: "t"},
		{User: "u 1", Role: "admin", Action: "test.thing.list", Target: "t"},
		{User: "u", Role: "admin", Action: "test.thing.list", Target: ""},
		{User: "u", Role: "admin", Action: "test.thing.list", Target: "a b;rm"},
		{User: "u", Role: "admin", Action: "", Target: "t"},
		{User: "u", Role: "admin", Action: "test.thing.list", Target: "t", ConfirmationToken: strings.Repeat("a", 200)},
	}
	for i, e := range bad {
		_, err := f.d.Execute(context.Background(), e)
		if CodeOf(err) != CodeInvalidRequest {
			t.Errorf("case %d: %v, want invalid_request", i, err)
		}
	}
}

func TestDecodeEnvelope(t *testing.T) {
	good := `{"user":"u","role":"admin","action":"a.b.c","target":"t","params":{"x":1}}`
	if _, err := DecodeEnvelope(strings.NewReader(good)); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"unknown field": `{"user":"u","role":"admin","action":"a.b.c","target":"t","sudo":true}`,
		"trailing":      good + `{}`,
		"not json":      `nope`,
		"too large":     `{"user":"` + strings.Repeat("a", MaxBodyBytes) + `"}`,
	} {
		_, err := DecodeEnvelope(strings.NewReader(body))
		if CodeOf(err) != CodeInvalidRequest {
			t.Errorf("%s: %v, want invalid_request", name, err)
		}
	}
}

func issue(t *testing.T, f *fixture, role, act, params string) string {
	t.Helper()
	body := `{"user":"u1","role":"` + role + `","action":"` + act + `","target":"t1"`
	if params != "" {
		body += `,"params":` + params
	}
	body += `}`
	c, err := f.d.HandleConfirmation(context.Background(), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return c.Token
}

func TestDestructiveNeedsToken(t *testing.T) {
	f := newFixture(t)
	p := `{"name":"abc"}`
	_, err := f.d.Execute(context.Background(), env("admin", "test.thing.delete", p, ""))
	wantCode(t, err, CodeConfirmationRequired)

	tok := issue(t, f, "admin", "test.thing.delete", `{"name":"abc"}`)
	if _, err := f.d.Execute(context.Background(), env("admin", "test.thing.delete", p, tok)); err != nil {
		t.Fatalf("with token: %v", err)
	}
	// reuse
	_, err = f.d.Execute(context.Background(), env("admin", "test.thing.delete", p, tok))
	wantCode(t, err, CodeConfirmationInvalid)
	if f.calls != 1 {
		t.Fatalf("calls = %d, want 1", f.calls)
	}
}

func TestConfirmationInvalidCases(t *testing.T) {
	p := `{"name":"abc"}`
	t.Run("expired", func(t *testing.T) {
		f := newFixture(t)
		tok := issue(t, f, "admin", "test.thing.delete", `{"name":"abc"}`)
		*f.clock = f.clock.Add(61 * time.Second)
		_, err := f.d.Execute(context.Background(), env("admin", "test.thing.delete", p, tok))
		wantCode(t, err, CodeConfirmationInvalid)
	})
	t.Run("unknown", func(t *testing.T) {
		f := newFixture(t)
		_, err := f.d.Execute(context.Background(), env("admin", "test.thing.delete", p, "bogus"))
		wantCode(t, err, CodeConfirmationInvalid)
	})
	t.Run("mismatch", func(t *testing.T) {
		f := newFixture(t)
		tok := issue(t, f, "admin", "test.thing.delete", `{"name":"abc"}`)
		e := env("admin", "test.thing.delete", p, tok)
		e.Target = "other"
		_, err := f.d.Execute(context.Background(), e)
		wantCode(t, err, CodeConfirmationInvalid)
		// fail closed: the token is gone for the right target as well
		_, err = f.d.Execute(context.Background(), env("admin", "test.thing.delete", p, tok))
		wantCode(t, err, CodeConfirmationInvalid)
		if f.calls != 0 {
			t.Fatal("handler ran")
		}
	})
	t.Run("other action", func(t *testing.T) {
		f := newFixture(t)
		tok := issue(t, f, "operator", "test.thing.stop", "")
		_, err := f.d.Execute(context.Background(), env("admin", "test.thing.delete", p, tok))
		wantCode(t, err, CodeConfirmationInvalid)
	})
	t.Run("generic message", func(t *testing.T) {
		f := newFixture(t)
		_, err := f.d.Execute(context.Background(), env("admin", "test.thing.delete", p, "bogus"))
		if m := PublicError(err).Message; strings.Contains(m, "expired") && strings.Contains(m, "bound") {
			t.Fatalf("message leaks reason: %q", m)
		}
		if PublicError(err).Reason != "" {
			t.Fatal("reason must not be public")
		}
	})
}

func TestTokenNotConsumedOnRoleOrParamFailure(t *testing.T) {
	f := newFixture(t)
	tok := issue(t, f, "admin", "test.thing.delete", `{"name":"abc"}`)
	_, err := f.d.Execute(context.Background(), env("operator", "test.thing.delete", `{"name":"abc"}`, tok))
	wantCode(t, err, CodeForbidden)
	_, err = f.d.Execute(context.Background(), env("admin", "test.thing.delete", `{}`, tok))
	wantCode(t, err, CodeInvalidParams)
	if _, err := f.d.Execute(context.Background(), env("admin", "test.thing.delete", `{"name":"abc"}`, tok)); err != nil {
		t.Fatalf("token should still be valid: %v", err)
	}
}

func TestNonDestructiveIgnoresToken(t *testing.T) {
	f := newFixture(t)
	if _, err := f.d.Execute(context.Background(), env("operator", "test.thing.restart", `{"name":"abc"}`, "whatever")); err != nil {
		t.Fatal(err)
	}
}

func TestHandleConfirmationRules(t *testing.T) {
	f := newFixture(t)
	post := func(body string) error {
		_, err := f.d.HandleConfirmation(context.Background(), strings.NewReader(body))
		return err
	}
	wantCode(t, post(`{"user":"u","role":"admin","action":"test.thing.list","target":"t"}`), CodeInvalidRequest)
	wantCode(t, post(`{"user":"u","role":"admin","action":"test.thing.nope","target":"t"}`), CodeUnknownAction)
	wantCode(t, post(`{"user":"u","role":"operator","action":"test.thing.delete","target":"t"}`), CodeForbidden)
	wantCode(t, post(`{"user":"u","role":"admin","action":"test.thing.delete","target":"t","x":1}`), CodeInvalidRequest)
	if f.store.Len() != 0 {
		t.Fatal("no token should have been issued")
	}
	wantCode(t, post(`{"user":"u","role":"admin","action":"test.thing.delete","target":"t"}`), CodeInvalidParams)
	wantCode(t, post(`{"user":"u","role":"admin","action":"test.thing.delete","target":"t","params":{"name":"ABC"}}`), CodeInvalidParams)
	if err := post(`{"user":"u","role":"admin","action":"test.thing.delete","target":"t","params":{"name":"abc"}}`); err != nil {
		t.Fatal(err)
	}
}

func TestHandlerErrorsAreGeneric(t *testing.T) {
	f := newFixture(t)
	err := f.reg.Register(Spec{Name: "test.thing.fail", MinRole: RoleViewer, Handler: func(context.Context, Call) (any, error) {
		return nil, errors.New("dial unix /var/run/docker.sock: secret-detail")
	}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.d.Execute(context.Background(), env("viewer", "test.thing.fail", "", ""))
	wantCode(t, err, CodeInternal)
	if strings.Contains(PublicError(err).Message, "secret-detail") {
		t.Fatal("handler error leaked")
	}
}

func TestActionLogHasNoParamsOrTokens(t *testing.T) {
	f := newFixture(t)
	tok := issue(t, f, "admin", "test.thing.delete", `{"name":"abc"}`)
	_, _ = f.d.Execute(context.Background(), env("admin", "test.thing.delete", `{"name":"abc","password":"hunter2"}`, tok))
	_, _ = f.d.Execute(context.Background(), env("admin", "test.thing.delete", `{"name":"abc","secretval":"hunter2"}`, tok))
	out := f.logs.String()
	if strings.Contains(out, "hunter2") || strings.Contains(out, tok) {
		t.Fatalf("log leaks params or token:\n%s", out)
	}
	for _, want := range []string{`"event":"confirmation"`, `"event":"action"`, `"user":"u1"`,
		`"action":"test.thing.delete"`, `"target":"t1"`, `"outcome":"denied"`, `"error_code":"invalid_params"`} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s:\n%s", want, out)
		}
	}
}

func TestRegisterRules(t *testing.T) {
	h := func(context.Context, Call) (any, error) { return nil, nil }
	r := NewRegistry()
	if err := r.Register(Spec{Name: "docker.container.restart", MinRole: RoleOperator, Handler: h}); err != nil {
		t.Fatal(err)
	}
	bad := []Spec{
		{Name: "docker.container.restart", MinRole: RoleOperator, Handler: h}, // duplicate
		{Name: "restart", MinRole: RoleOperator, Handler: h},
		{Name: "Docker.container.restart", MinRole: RoleOperator, Handler: h},
		{Name: "a.b.c.d", MinRole: RoleOperator, Handler: h},
		{Name: "a.b.c", MinRole: "root", Handler: h},
		{Name: "a.b.c", MinRole: RoleAdmin},
		{Name: "a.b.c", MinRole: RoleAdmin, Handler: h, Schema: Schema{{Name: "x", Type: String}}},
		{Name: "a.b.c", MinRole: RoleAdmin, Handler: h, Schema: Schema{{Name: "x", Type: Enum}}},
		{Name: "a.b.c", MinRole: RoleAdmin, Handler: h, Schema: Schema{{Name: "x", Type: Int}}},
		{Name: "a.b.c", MinRole: RoleAdmin, Handler: h, Schema: Schema{{Name: "x", Type: Bool}, {Name: "x", Type: Bool}}},
		{Name: "a.b.c", MinRole: RoleAdmin, Handler: h, Schema: Schema{{Name: "command", Type: Bool}}},
		{Name: "a.b.c", MinRole: RoleAdmin, Handler: h, Schema: Schema{{Name: "url", Type: Bool}}},
	}
	for i, s := range bad {
		if err := r.Register(s); err == nil {
			t.Errorf("case %d (%q) was accepted", i, s.Name)
		}
	}
}

// Guard: no generic command or HTTP passthrough action may exist.
func TestNoPassthroughActionNames(t *testing.T) {
	h := func(context.Context, Call) (any, error) { return nil, nil }
	r := NewRegistry()
	for _, w := range []string{"exec", "command", "shell", "http", "proxy", "request"} {
		for _, name := range []string{w + ".thing.run", "docker." + w + ".run", "docker.container." + w} {
			if err := r.Register(Spec{Name: name, MinRole: RoleAdmin, Handler: h}); err == nil {
				t.Errorf("passthrough-like name %q was accepted", name)
			}
		}
	}
	if len(r.Names()) != 0 {
		t.Fatalf("registry not empty: %v", r.Names())
	}
}

func TestMultilineField(t *testing.T) {
	plain := Schema{{Name: "text", Type: String, MaxLen: 64}}
	multi := Schema{{Name: "text", Type: String, MaxLen: 64, Multiline: true}}
	const withNewline = `{"text":"a\nb\tc\r\n"}`
	if _, err := plain.Validate(json.RawMessage(withNewline)); CodeOf(err) != CodeInvalidParams {
		t.Errorf("plain string accepted newline: %v", err)
	}
	p, err := multi.Validate(json.RawMessage(withNewline))
	if err != nil {
		t.Fatalf("multiline rejected newline: %v", err)
	}
	if p.String("text") != "a\nb\tc\r\n" {
		t.Errorf("text = %q", p.String("text"))
	}
	// Other control characters stay forbidden, and errors do not echo values.
	_, err = multi.Validate(json.RawMessage(`{"text":"a\u0000b"}`))
	if CodeOf(err) != CodeInvalidParams || strings.Contains(err.Error(), "a\x00b") {
		t.Errorf("NUL accepted or echoed: %v", err)
	}
	if _, err := multi.Validate(json.RawMessage(`{"text":"a\u001bb"}`)); CodeOf(err) != CodeInvalidParams {
		t.Errorf("ESC accepted: %v", err)
	}
	reg := NewRegistry()
	bad := Spec{Name: "test.thing.bad", MinRole: RoleViewer, Handler: func(context.Context, Call) (any, error) { return nil, nil }}
	bad.Schema = Schema{{Name: "n", Type: Int, Min: 0, Max: 1, Multiline: true}}
	if err := reg.Register(bad); err == nil {
		t.Error("multiline on an int field accepted")
	}
}

func TestPerActionParamsLimit(t *testing.T) {
	f := newFixture(t)
	h := func(context.Context, Call) (any, error) { return "ok", nil }
	schema := Schema{{Name: "blob", Type: String, MaxLen: 100000}}
	for _, s := range []Spec{
		{Name: "test.big.write", MinRole: RoleViewer, Schema: schema, Handler: h, MaxParamsBytes: 64 << 10},
		{Name: "test.small.write", MinRole: RoleViewer, Schema: schema, Handler: h},
	} {
		if err := f.reg.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	params := `{"blob":"` + strings.Repeat("a", 32<<10) + `"}`
	if _, err := f.d.Execute(context.Background(), env("viewer", "test.big.write", params, "")); err != nil {
		t.Errorf("opt-in limit: %v", err)
	}
	_, err := f.d.Execute(context.Background(), env("viewer", "test.small.write", params, ""))
	wantCode(t, err, CodeInvalidParams)

	for _, limit := range []int{-1, MaxParamsBytesCeiling + 1} {
		s := Spec{Name: "test.bad.write", MinRole: RoleViewer, Handler: h, MaxParamsBytes: limit}
		if err := NewRegistry().Register(s); err == nil {
			t.Errorf("limit %d accepted", limit)
		}
	}
}

func TestUpstreamAndNotFoundCodes(t *testing.T) {
	cases := map[Code]int{
		CodeNotFound:            404,
		CodeUpstreamUnavailable: 502,
		CodeUpstreamError:       502,
		CodeUpstreamTimeout:     504,
	}
	for code, status := range cases {
		err := &Error{Code: code, Message: "generic", Reason: "dial unix /secret/path: no such file"}
		if got := HTTPStatus(err); got != status {
			t.Errorf("HTTPStatus(%s) = %d, want %d", code, got, status)
		}
		pub := PublicError(err)
		if pub.Code != code || pub.Reason != "" || pub.Message != "generic" {
			t.Errorf("PublicError(%s) = %+v", code, pub)
		}
	}
}

func TestUpstreamFailureIsLoggedAsErrorWithReason(t *testing.T) {
	f := newFixture(t)
	if err := f.reg.Register(Spec{Name: "test.thing.fetch", MinRole: RoleViewer, Handler: func(context.Context, Call) (any, error) {
		return nil, &Error{Code: CodeUpstreamUnavailable, Message: "endpoint unreachable", Reason: "dial unix /run/x.sock: ENOENT"}
	}}); err != nil {
		t.Fatal(err)
	}
	_, err := f.d.Execute(context.Background(), env("viewer", "test.thing.fetch", "", ""))
	wantCode(t, err, CodeUpstreamUnavailable)
	out := f.logs.String()
	for _, want := range []string{`"outcome":"error"`, `"error_code":"upstream_unavailable"`, "/run/x.sock"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s:\n%s", want, out)
		}
	}
}

type sliceWriter struct{ frames []Frame }

func (s *sliceWriter) WriteFrame(f Frame) error {
	s.frames = append(s.frames, f)
	return nil
}

func registerStreams(t *testing.T, f *fixture) {
	t.Helper()
	h := func(_ context.Context, c Call, w StreamWriter) (string, error) {
		f.calls++
		if err := w.WriteFrame(Frame{Stream: "stdout", Line: "SECRET-LOG-LINE"}); err != nil {
			return EndWriteFailed, nil
		}
		return EndCompleted, nil
	}
	schema := Schema{{Name: "name", Type: String, Required: true, MaxLen: 8, Pattern: regexp.MustCompile(`^[a-z]+$`)}}
	for _, s := range []Spec{
		{Name: "test.stream.read", MinRole: RoleViewer, Schema: schema, StreamHandler: h},
		{Name: "test.stream.wipe", MinRole: RoleOperator, Destructive: true, Schema: schema, StreamHandler: h},
	} {
		if err := f.reg.Register(s); err != nil {
			t.Fatal(err)
		}
	}
}

func openBody(e Envelope) *strings.Reader {
	b, _ := json.Marshal(e)
	return strings.NewReader(string(b))
}

func TestRegisterStreamHandlerRules(t *testing.T) {
	h := func(context.Context, Call) (any, error) { return nil, nil }
	sh := func(context.Context, Call, StreamWriter) (string, error) { return "", nil }
	r := NewRegistry()
	if err := r.Register(Spec{Name: "a.b.c", MinRole: RoleViewer, StreamHandler: sh}); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(Spec{Name: "a.b.d", MinRole: RoleViewer, Handler: h, StreamHandler: sh}); err == nil {
		t.Error("Handler and StreamHandler together were accepted")
	}
	if err := r.Register(Spec{Name: "a.b.e", MinRole: RoleViewer}); err == nil {
		t.Error("spec without any handler was accepted")
	}
	if err := r.Register(Spec{Name: "a.b.f", MinRole: RoleViewer, StreamHandler: sh, Schema: Schema{{Name: "url", Type: Bool}}}); err == nil {
		t.Error("forbidden parameter name was accepted for a streaming action")
	}
}

func TestOpenStreamRunsSameChecks(t *testing.T) {
	f := newFixture(t)
	registerStreams(t, f)
	ctx := context.Background()

	open := func(e Envelope) (*Stream, error) { return f.d.OpenStream(ctx, openBody(e)) }

	_, err := open(env("viewer", "test.stream.x", `{"name":"a"}`, ""))
	wantCode(t, err, CodeUnknownAction)
	_, err = open(env("viewer", "test.stream.wipe", `{"name":"a"}`, ""))
	wantCode(t, err, CodeForbidden)
	_, err = open(env("operator", "test.stream.read", `{"name":"A"}`, ""))
	wantCode(t, err, CodeInvalidParams)
	_, err = open(env("operator", "test.stream.wipe", `{"name":"a"}`, ""))
	wantCode(t, err, CodeConfirmationRequired)
	_, err = open(env("operator", "test.stream.wipe", `{"name":"a"}`, "bogus"))
	wantCode(t, err, CodeConfirmationInvalid)
	// Wrong kind of action for the endpoint.
	_, err = open(env("viewer", "test.thing.list", `{"name":"a"}`, ""))
	wantCode(t, err, CodeInvalidRequest)
	_, err = f.d.Execute(ctx, env("viewer", "test.stream.read", `{"name":"a"}`, ""))
	wantCode(t, err, CodeInvalidRequest)
	if f.calls != 0 {
		t.Fatalf("handler ran %d times", f.calls)
	}

	// A valid token is consumed on open and cannot be reused.
	tok, _, err := f.store.Issue("u1", "test.stream.wipe", "t1", Params{"name": "a"}.Digest())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := open(env("operator", "test.stream.wipe", `{"name":"a"}`, tok)); err != nil {
		t.Fatal(err)
	}
	_, err = open(env("operator", "test.stream.wipe", `{"name":"a"}`, tok))
	wantCode(t, err, CodeConfirmationInvalid)
}

func TestStreamAudit(t *testing.T) {
	f := newFixture(t)
	registerStreams(t, f)
	st, err := f.d.OpenStream(context.Background(), openBody(env("viewer", "test.stream.read", `{"name":"secretp"}`, "")))
	if err != nil {
		t.Fatal(err)
	}
	w := &sliceWriter{}
	reason, err := st.Run(context.Background(), w)
	if err != nil || reason != EndCompleted || len(w.frames) != 1 {
		t.Fatalf("reason = %q, err = %v, frames = %d", reason, err, len(w.frames))
	}
	out := f.logs.String()
	if strings.Contains(out, "SECRET-LOG-LINE") || strings.Contains(out, "secretp") {
		t.Fatalf("audit log leaks content: %s", out)
	}
	var start, end map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatal(err)
		}
		switch m["event"] {
		case "stream_start":
			start = m
		case "stream_end":
			end = m
		}
	}
	if start == nil || end == nil {
		t.Fatalf("missing start or end entry: %s", out)
	}
	if start["outcome"] != "ok" || end["outcome"] != "ok" || end["end_reason"] != EndCompleted ||
		end["bytes"] != float64(len("SECRET-LOG-LINE")) || end["action"] != "test.stream.read" {
		t.Fatalf("entries: %v / %v", start, end)
	}
}

func TestStreamHandlerErrorIsGenericAndAudited(t *testing.T) {
	f := newFixture(t)
	bad := func(context.Context, Call, StreamWriter) (string, error) { return "", errors.New("boom with details") }
	if err := f.reg.Register(Spec{Name: "test.stream.bad", MinRole: RoleViewer, StreamHandler: bad}); err != nil {
		t.Fatal(err)
	}
	st, err := f.d.OpenStream(context.Background(), openBody(env("viewer", "test.stream.bad", "", "")))
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Run(context.Background(), &sliceWriter{})
	wantCode(t, err, CodeInternal)
	if strings.Contains(PublicError(err).Message, "boom") {
		t.Fatal("handler error leaked")
	}
	if !strings.Contains(f.logs.String(), `"event":"stream_end"`) || !strings.Contains(f.logs.String(), `"outcome":"error"`) {
		t.Fatalf("log = %s", f.logs.String())
	}
}

func TestTokenBoundToParams(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	run := func(p, tok string) error {
		_, err := f.d.Execute(ctx, env("admin", "test.thing.delete", p, tok))
		return err
	}
	// Other params: rejected, and the token is burnt.
	tok := issue(t, f, "admin", "test.thing.delete", `{"name":"abc"}`)
	wantCode(t, run(`{"name":"abd"}`, tok), CodeConfirmationInvalid)
	wantCode(t, run(`{"name":"abc"}`, tok), CodeConfirmationInvalid)
	// Missing optional params differ from present ones.
	tok = issue(t, f, "admin", "test.thing.delete", `{"name":"abc","count":2}`)
	wantCode(t, run(`{"name":"abc"}`, tok), CodeConfirmationInvalid)
	if f.calls != 0 {
		t.Fatal("handler ran")
	}
	// Key order and whitespace do not matter.
	tok = issue(t, f, "admin", "test.thing.delete", `{"name":"abc","count":2}`)
	if err := run(`{ "count": 2, "name": "abc" }`, tok); err != nil {
		t.Fatalf("reordered params: %v", err)
	}
	if err := run(`{"count":2,"name":"abc"}`, tok); CodeOf(err) != CodeConfirmationInvalid {
		t.Fatalf("reuse = %v", err)
	}
	// An action without params works with and without an empty object.
	tok = issue(t, f, "operator", "test.thing.stop", "")
	if _, err := f.d.Execute(ctx, env("operator", "test.thing.stop", `{}`, tok)); err != nil {
		t.Fatalf("no params: %v", err)
	}
}

func TestAuditDetails(t *testing.T) {
	f := newFixture(t)
	handler := func(ctx context.Context, c Call) (any, error) {
		AddAuditDetail(ctx, "site", "default")
		AddAuditDetail(ctx, "site", "second-wins-not")
		AddAuditDetail(ctx, "mac", "aa:bb:cc:00:00:01")
		AddAuditDetail(ctx, "password", "hunter2")
		AddAuditDetail(ctx, "extra", strings.Repeat("x", 65))
		AddAuditDetail(ctx, "mac2", "line\nbreak")
		return map[string]string{"done": c.Target}, nil
	}
	if err := f.reg.Register(Spec{Name: "test.dev.restart", MinRole: RoleOperator, Destructive: true, AuditKeys: []string{"site", "mac", "long", "ctrl"}, Handler: func(ctx context.Context, c Call) (any, error) {
		AddAuditDetail(ctx, "long", strings.Repeat("x", 65))
		AddAuditDetail(ctx, "ctrl", "a\nb")
		return handler(ctx, c)
	}}); err != nil {
		t.Fatal(err)
	}
	if err := f.reg.Register(Spec{Name: "test.dev.status", MinRole: RoleViewer, Handler: handler}); err != nil {
		t.Fatal(err)
	}
	if err := f.reg.Register(Spec{Name: "test.dev.badkey", MinRole: RoleViewer, AuditKeys: []string{"Bad Key"}, Handler: handler}); err == nil {
		t.Fatal("invalid audit key accepted")
	}

	// Rejected calls carry no details.
	_, _ = f.d.Execute(context.Background(), env("viewer", "test.dev.restart", "", ""))
	_, _ = f.d.Execute(context.Background(), env("operator", "test.dev.restart", "", ""))
	_, _ = f.d.Execute(context.Background(), env("operator", "test.dev.restart", "", "bogus"))
	if strings.Contains(f.logs.String(), "details") {
		t.Fatalf("rejected call logged details:\n%s", f.logs)
	}

	body := `{"user":"u1","role":"operator","action":"test.dev.restart","target":"t1"}`
	c, err := f.d.HandleConfirmation(context.Background(), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	f.logs.Reset()
	if _, err := f.d.Execute(context.Background(), env("operator", "test.dev.restart", "", c.Token)); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(f.logs.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	det, _ := m["details"].(map[string]any)
	if len(det) != 2 || det["site"] != "default" || det["mac"] != "aa:bb:cc:00:00:01" {
		t.Errorf("details = %v", m["details"])
	}
	if strings.Contains(f.logs.String(), "hunter2") {
		t.Error("undeclared key was logged")
	}

	// An action without declared keys never logs details.
	f.logs.Reset()
	if _, err := f.d.Execute(context.Background(), env("viewer", "test.dev.status", "", "")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.logs.String(), "details") {
		t.Errorf("action without AuditKeys logged details:\n%s", f.logs)
	}
}

func TestAddAuditDetailWithoutCollectorIsNoop(t *testing.T) {
	AddAuditDetail(context.Background(), "site", "x")
}
