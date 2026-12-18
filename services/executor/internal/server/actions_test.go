package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
)

func actionHandler(t *testing.T) http.Handler {
	t.Helper()
	reg := action.NewRegistry()
	h := func(_ context.Context, c action.Call) (any, error) { return map[string]string{"target": c.Target}, nil }
	for _, s := range []action.Spec{
		{Name: "test.thing.list", MinRole: action.RoleViewer, Handler: h},
		{Name: "test.thing.delete", MinRole: action.RoleAdmin, Destructive: true, Handler: h},
	} {
		if err := reg.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	d := action.NewDispatcher(reg, confirm.New(), audit.New(nil))
	return New(fakeRevoker{}, d, nil)
}

func post(h http.Handler, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.TLS = authedRequest(http.MethodGet, "/").TLS
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func errCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var b struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil {
		t.Fatalf("invalid error body %q: %v", rec.Body.String(), err)
	}
	return b.Error.Code
}

func TestActionsEndpoint(t *testing.T) {
	h := actionHandler(t)
	cases := []struct {
		name, body string
		status     int
		code       string
	}{
		{"ok", `{"user":"u","role":"viewer","action":"test.thing.list","target":"t"}`, 200, ""},
		{"unknown action", `{"user":"u","role":"admin","action":"test.thing.x","target":"t"}`, 404, "unknown_action"},
		{"forbidden", `{"user":"u","role":"viewer","action":"test.thing.delete","target":"t"}`, 403, "forbidden"},
		{"confirmation required", `{"user":"u","role":"admin","action":"test.thing.delete","target":"t"}`, 409, "confirmation_required"},
		{"bad token", `{"user":"u","role":"admin","action":"test.thing.delete","target":"t","confirmationToken":"x"}`, 403, "confirmation_invalid"},
		{"invalid params", `{"user":"u","role":"viewer","action":"test.thing.list","target":"t","params":{"a":1}}`, 422, "invalid_params"},
		{"unknown envelope field", `{"user":"u","role":"viewer","action":"test.thing.list","target":"t","cmd":"ls"}`, 400, "invalid_request"},
		{"body too large", `{"user":"` + strings.Repeat("a", action.MaxBodyBytes) + `"}`, 400, "invalid_request"},
		{"empty body", ``, 400, "invalid_request"},
	}
	for _, tc := range cases {
		rec := post(h, "/actions", tc.body)
		if rec.Code != tc.status {
			t.Errorf("%s: status = %d, want %d (%s)", tc.name, rec.Code, tc.status, rec.Body)
		}
		if tc.code != "" && errCode(t, rec) != tc.code {
			t.Errorf("%s: code = %q, want %q", tc.name, errCode(t, rec), tc.code)
		}
	}
}

func TestConfirmationFlow(t *testing.T) {
	h := actionHandler(t)
	rec := post(h, "/confirmations", `{"user":"u","role":"admin","action":"test.thing.delete","target":"t"}`)
	if rec.Code != 200 {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	var c struct{ Token, ExpiresAt string }
	if err := json.Unmarshal(rec.Body.Bytes(), &c); err != nil || c.Token == "" || c.ExpiresAt == "" {
		t.Fatalf("body = %s (%v)", rec.Body, err)
	}
	run := `{"user":"u","role":"admin","action":"test.thing.delete","target":"t","confirmationToken":"` + c.Token + `"}`
	if rec := post(h, "/actions", run); rec.Code != 200 {
		t.Fatalf("with token: %d %s", rec.Code, rec.Body)
	}
	if rec := post(h, "/actions", run); rec.Code != 403 || errCode(t, rec) != "confirmation_invalid" {
		t.Fatalf("reuse: %d %s", rec.Code, rec.Body)
	}
}

func TestConfirmationEndpointErrors(t *testing.T) {
	h := actionHandler(t)
	cases := map[string]struct {
		body   string
		status int
	}{
		"non-destructive": {`{"user":"u","role":"admin","action":"test.thing.list","target":"t"}`, 400},
		"unknown":         {`{"user":"u","role":"admin","action":"test.thing.x","target":"t"}`, 404},
		"role too low":    {`{"user":"u","role":"operator","action":"test.thing.delete","target":"t"}`, 403},
		"unknown field":   {`{"user":"u","role":"admin","action":"test.thing.delete","target":"t","a":1}`, 400},
	}
	for name, tc := range cases {
		if rec := post(h, "/confirmations", tc.body); rec.Code != tc.status {
			t.Errorf("%s: status = %d, want %d", name, rec.Code, tc.status)
		}
	}
}

func TestActionEndpointsNeedClientCertificate(t *testing.T) {
	h := actionHandler(t)
	for _, p := range []string{"/actions", "/confirmations"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, p, strings.NewReader("{}")))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without cert = %d, want 401", p, rec.Code)
		}
	}
}
