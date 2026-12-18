package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
	"github.com/tezmanian/orvo/services/executor/internal/credactions"
	"github.com/tezmanian/orvo/services/executor/internal/credstore"
)

const secretMarker = "SECRET-MARKER-123"

func credentialHandler(t *testing.T, logs *bytes.Buffer) http.Handler {
	t.Helper()
	store, err := credstore.Open(t.TempDir(), bytes.Repeat([]byte{3}, credstore.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	reg := action.NewRegistry()
	if err := credactions.Register(reg, store); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	d := action.NewDispatcher(reg, confirm.New(), audit.New(logger))
	return New(fakeRevoker{}, d, logger)
}

func envelope(role, act, target string, params map[string]string, token string) string {
	e := map[string]any{"user": "u", "role": role, "action": act, "target": target}
	if params != nil {
		e["params"] = params
	}
	if token != "" {
		e["confirmationToken"] = token
	}
	b, _ := json.Marshal(e)
	return string(b)
}

func TestCredentialSecretNeverLeaks(t *testing.T) {
	var logs bytes.Buffer
	h := credentialHandler(t, &logs)
	p := func(name string) map[string]string { return map[string]string{"name": name, "secret": secretMarker} }

	var all []*httptest.ResponseRecorder
	run := func(body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		rec := post(h, "/actions", body)
		all = append(all, rec)
		if rec.Code != status {
			t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body)
		}
		return rec
	}

	rec := run(envelope("admin", "credentials.entry.create", "proxmox.token", p("main"), ""), 200)
	var created struct {
		Result struct{ ID string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.Result.ID == "" {
		t.Fatalf("create body = %s (%v)", rec.Body, err)
	}
	id := created.Result.ID

	run(envelope("admin", "credentials.entry.replace", id, map[string]string{"secret": secretMarker + "-2"}, ""), 200)
	run(envelope("admin", "credentials.entry.list", "all", nil, ""), 200)
	// Error paths that carry the secret in the request.
	run(envelope("admin", "credentials.entry.create", "evil.type", p("x"), ""), 422)
	run(envelope("admin", "credentials.entry.create", "proxmox.token", p("main"), ""), 422) // duplicate
	big := map[string]string{"name": "big", "secret": strings.Repeat("A", credstore.DefaultMaxSecretBytes) + secretMarker}
	run(envelope("admin", "credentials.entry.create", "docker.endpoint", big, ""), 422)
	run(envelope("operator", "credentials.entry.create", "proxmox.token", p("y"), ""), 403)
	run(envelope("admin", "credentials.entry.replace", "missing", map[string]string{"secret": secretMarker}, ""), 404)
	run(envelope("admin", "credentials.entry.delete", id, nil, "bad-token"), 403)
	run(envelope("admin", "credentials.entry.delete", id, nil, ""), 409)

	// Delete with a real token.
	conf := post(h, "/confirmations", `{"user":"u","role":"admin","action":"credentials.entry.delete","target":"`+id+`"}`)
	var c struct{ Token string }
	if err := json.Unmarshal(conf.Body.Bytes(), &c); err != nil || c.Token == "" {
		t.Fatalf("confirmation = %s (%v)", conf.Body, err)
	}
	run(envelope("admin", "credentials.entry.delete", id, nil, c.Token), 200)

	for i, r := range all {
		if strings.Contains(r.Body.String(), secretMarker) {
			t.Errorf("response %d contains the secret: %s", i, r.Body)
		}
	}
	if strings.Contains(logs.String(), secretMarker) {
		t.Errorf("log contains the secret: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "credentials.entry.create") {
		t.Error("action log has no entry for the create action")
	}
}

func TestNoCredentialsRoutes(t *testing.T) {
	var logs bytes.Buffer
	h := credentialHandler(t, &logs)
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete} {
		for _, path := range []string{"/credentials", "/credentials/abc"} {
			req := httptest.NewRequest(m, path, strings.NewReader("{}"))
			req.TLS = authedRequest(http.MethodGet, "/").TLS
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s = %d, want 404", m, path, rec.Code)
			}
		}
	}
}
