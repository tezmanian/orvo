package unifi

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
)

const (
	testMAC    = "aa:bb:cc:00:00:01"
	testParams = `{"site":"default","mac":"aa:bb:cc:00:00:01"}`
)

// restartEnv bundles a dispatcher with a controllable token clock.
type restartEnv struct {
	d     *action.Dispatcher
	f     *fakeController
	clock *time.Time
	logs  *bytes.Buffer
}

func newRestartEnv(t *testing.T, variant string, secrets Secrets) *restartEnv {
	t.Helper()
	f := newFakeController(t, variant)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	e := &restartEnv{f: f, clock: &now, logs: &bytes.Buffer{}}
	reg := action.NewRegistry()
	if err := registerClients(reg, map[string]*Client{"main": f.client(t, secrets), "other": f.client(t, secrets)}); err != nil {
		t.Fatal(err)
	}
	store := confirm.New(confirm.WithClock(func() time.Time { return *e.clock }))
	e.d = action.NewDispatcher(reg, store, audit.New(slog.New(slog.NewJSONHandler(e.logs, nil))))
	return e
}

func (e *restartEnv) token(t *testing.T, target, params string) string {
	t.Helper()
	body := `{"user":"u1","role":"operator","action":"` + ActionDeviceRestart + `","target":"` + target + `","params":` + params + `}`
	c, err := e.d.HandleConfirmation(context.Background(), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return c.Token
}

func (e *restartEnv) restart(role, target, params, token string) (any, error) {
	env := action.Envelope{User: "u1", Role: role, Action: ActionDeviceRestart, Target: target, ConfirmationToken: token}
	if params != "" {
		env.Params = json.RawMessage(params)
	}
	return e.d.Execute(context.Background(), env)
}

func TestRestartSpec(t *testing.T) {
	reg := action.NewRegistry()
	if err := registerClients(reg, nil); err != nil {
		t.Fatal(err)
	}
	spec, ok := reg.Lookup(ActionDeviceRestart)
	if !ok || !spec.Destructive || spec.MinRole != action.RoleOperator {
		t.Fatalf("spec = %+v", spec)
	}
}

func TestRestartRejectedWithoutValidToken(t *testing.T) {
	e := newRestartEnv(t, VariantUniFiOS, apiKeySecrets())
	// Valid tokens bound to something else.
	otherEndpoint := e.token(t, "other", testParams)
	otherSite := e.token(t, "main", `{"site":"abc12def","mac":"aa:bb:cc:00:00:01"}`)
	otherMAC := e.token(t, "main", `{"site":"default","mac":"aa:bb:cc:00:00:02"}`)
	expired := e.token(t, "main", testParams)
	*e.clock = e.clock.Add(confirm.TTL + time.Second)

	cases := []struct {
		name, token string
		code        action.Code
	}{
		{"missing", "", action.CodeConfirmationRequired},
		{"unknown", "not-a-token", action.CodeConfirmationInvalid},
		{"other endpoint", otherEndpoint, action.CodeConfirmationInvalid},
		{"other site", otherSite, action.CodeConfirmationInvalid},
		{"other mac", otherMAC, action.CodeConfirmationInvalid},
		{"expired", expired, action.CodeConfirmationInvalid},
	}
	for _, tc := range cases {
		_, err := e.restart("operator", "main", testParams, tc.token)
		if action.CodeOf(err) != tc.code {
			t.Errorf("%s: err = %v, want %s", tc.name, err, tc.code)
		}
	}
	if n := len(e.f.recorded()); n != 0 {
		t.Fatalf("rejected calls reached the controller: %v", e.f.recorded())
	}
}

func TestRestartTokenIsSingleUse(t *testing.T) {
	e := newRestartEnv(t, VariantUniFiOS, apiKeySecrets())
	tok := e.token(t, "main", testParams)
	if _, err := e.restart("operator", "main", testParams, tok); err != nil {
		t.Fatal(err)
	}
	_, err := e.restart("operator", "main", testParams, tok)
	wantCode(t, err, action.CodeConfirmationInvalid)
	if n := e.f.restartCount(); n != 1 {
		t.Fatalf("restarts = %d, want 1", n)
	}
}

func TestRestartViewerForbiddenKeepsToken(t *testing.T) {
	e := newRestartEnv(t, VariantUniFiOS, apiKeySecrets())
	tok := e.token(t, "main", testParams)
	for _, role := range []string{"viewer", "", "guest"} {
		if _, err := e.restart(role, "main", testParams, tok); err == nil {
			t.Fatalf("role %q was allowed", role)
		}
	}
	_, err := e.restart("viewer", "main", testParams, tok)
	wantCode(t, err, action.CodeForbidden)
	if n := len(e.f.recorded()); n != 0 {
		t.Fatalf("rejected calls reached the controller: %v", e.f.recorded())
	}
	// The token was not burnt by the rejected calls.
	if _, err := e.restart("operator", "main", testParams, tok); err != nil {
		t.Fatal(err)
	}
	// A viewer cannot even get a token.
	body := `{"user":"u1","role":"viewer","action":"` + ActionDeviceRestart + `","target":"main","params":` + testParams + `}`
	_, err = e.d.HandleConfirmation(context.Background(), strings.NewReader(body))
	wantCode(t, err, action.CodeForbidden)
}

func TestRestartSendsExactlyOnePost(t *testing.T) {
	for _, variant := range []string{VariantUniFiOS, VariantClassic} {
		for _, role := range []string{"operator", "admin"} {
			t.Run(variant+"/"+role, func(t *testing.T) {
				e := newRestartEnv(t, variant, apiKeySecrets())
				tok := e.token(t, "main", testParams)
				res, err := e.restart(role, "main", testParams, tok)
				if err != nil {
					t.Fatal(err)
				}
				want := DeviceRestartResult{Site: "default", MAC: testMAC, Action: "restart", State: "restarting"}
				if res.(DeviceRestartResult) != want {
					t.Fatalf("result = %+v", res)
				}
				recs := e.f.restartRecords()
				if len(recs) != 1 || len(e.f.recorded()) != 1 {
					t.Fatalf("restarts = %v, requests = %v", recs, e.f.recorded())
				}
				if recs[0].Path != e.f.prefix+"/api/s/default/cmd/devmgr" {
					t.Errorf("path = %q", recs[0].Path)
				}
				if recs[0].Body != `{"cmd":"restart","mac":"`+testMAC+`"}` {
					t.Errorf("body = %s", recs[0].Body)
				}
				if recs[0].APIKey != testAPIKey {
					t.Error("API key header missing")
				}
			})
		}
	}
}

// The digest of the token request and of the execution must agree no matter
// how the caller orders keys or spaces the JSON; non-canonical MACs are
// rejected on both paths so they can never produce a diverging digest.
func TestRestartParamsDigestIsCanonical(t *testing.T) {
	e := newRestartEnv(t, VariantUniFiOS, apiKeySecrets())
	tok := e.token(t, "main", testParams)
	if _, err := e.restart("operator", "main", `{ "mac" : "aa:bb:cc:00:00:01", "site":"default" }`, tok); err != nil {
		t.Fatal(err)
	}
	for _, mac := range []string{"AA:BB:CC:00:00:01", "aa:bb:cc:00:00:0A"} {
		p := `{"site":"default","mac":"` + mac + `"}`
		body := `{"user":"u1","role":"operator","action":"` + ActionDeviceRestart + `","target":"main","params":` + p + `}`
		_, err := e.d.HandleConfirmation(context.Background(), strings.NewReader(body))
		wantCode(t, err, action.CodeInvalidParams)
		_, err = e.restart("operator", "main", p, "x")
		wantCode(t, err, action.CodeInvalidParams)
	}
	if n := e.f.restartCount(); n != 1 {
		t.Fatalf("restarts = %d", n)
	}
}

func TestRestartInvalidParamsNoRequest(t *testing.T) {
	e := newRestartEnv(t, VariantUniFiOS, apiKeySecrets())
	bad := []string{
		`{"site":"default","mac":"aa:bb:cc:00:00"}`,
		`{"site":"default","mac":"aa-bb-cc-00-00-01"}`,
		`{"site":"default","mac":"aabbcc000001"}`,
		`{"site":"default","mac":"aa:bb:cc:00:00:0g"}`,
		`{"site":"default","mac":" aa:bb:cc:00:00:01"}`,
		`{"site":"default","mac":"aa:bb:cc:00:00:01\n"}`,
		`{"site":"default","mac":"aa:bb:cc:00:00:01/../x"}`,
		`{"site":"default","mac":"aa:bb:cc:00:00:01?x=1"}`,
		`{"site":"default","mac":"aa:bb:cc:00:00:01\",\"cmd\":\"x"}`,
		`{"site":"default"}`,
		`{"mac":"aa:bb:cc:00:00:01"}`,
		`{"site":"../x","mac":"aa:bb:cc:00:00:01"}`,
		`{"site":"default","mac":"aa:bb:cc:00:00:01","cmd":"upgrade"}`,
		`{"site":"default","mac":1}`,
	}
	for _, p := range bad {
		_, err := e.restart("operator", "main", p, "tok")
		if action.CodeOf(err) != action.CodeInvalidParams {
			t.Errorf("%s: err = %v", p, err)
		}
	}
	if n := len(e.f.recorded()); n != 0 {
		t.Fatalf("requests = %v", e.f.recorded())
	}
	// The client itself is strict as well.
	c := e.f.client(t, apiKeySecrets())
	for _, mac := range []string{"", "aa:bb:cc:00:00:01 ", "aa:bb:cc:00:00:01/x", "aa:bb:cc:00:00"} {
		wantCode(t, c.RestartDevice(context.Background(), "default", mac), action.CodeInvalidParams)
	}
	wantCode(t, c.RestartDevice(context.Background(), "a/b", testMAC), action.CodeInvalidParams)
	if n := len(e.f.recorded()); n != 0 {
		t.Fatalf("requests = %v", e.f.recorded())
	}
	if got, err := checkMAC("AA:BB:CC:00:00:0A"); err != nil || got != "aa:bb:cc:00:00:0a" {
		t.Errorf("checkMAC = %q, %v", got, err)
	}
}

func TestRestartUnknownEndpoint(t *testing.T) {
	e := newRestartEnv(t, VariantUniFiOS, apiKeySecrets())
	tok := e.token(t, "missing", testParams)
	_, err := e.restart("operator", "missing", testParams, tok)
	wantCode(t, err, action.CodeNotFound)
	if len(e.f.recorded()) != 0 {
		t.Error("request sent for unknown endpoint")
	}
}

func TestRestartCookieLoginCSRFAndRelogin(t *testing.T) {
	for _, variant := range []string{VariantUniFiOS, VariantClassic} {
		t.Run(variant, func(t *testing.T) {
			e := newRestartEnv(t, variant, loginSecrets())
			if _, err := e.restart("operator", "main", testParams, e.token(t, "main", testParams)); err != nil {
				t.Fatal(err)
			}
			recs := e.f.restartRecords()
			if len(recs) != 1 || !strings.HasPrefix(recs[0].CSRF, "csrf-sess-") {
				t.Fatalf("restarts = %+v", recs)
			}
			// Expired session: one re-login, then exactly one more restart.
			e.f.expireSession()
			if _, err := e.restart("operator", "main", testParams, e.token(t, "main", testParams)); err != nil {
				t.Fatal(err)
			}
			if e.f.loginCount() != 2 || e.f.restartCount() != 2 {
				t.Fatalf("logins = %d, restarts = %d", e.f.loginCount(), e.f.restartCount())
			}
		})
	}
}

func TestRestartReloginIsBoundedAndNotRetriedOnTimeout(t *testing.T) {
	e := newRestartEnv(t, VariantUniFiOS, loginSecrets())
	e.f.setOverride(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == e.f.loginP {
			e.f.handle(w, r)
			return
		}
		http.Error(w, "no", http.StatusUnauthorized)
	})
	_, err := e.restart("operator", "main", testParams, e.token(t, "main", testParams))
	wantCode(t, err, action.CodeUpstreamError)
	posts := 0
	for _, r := range e.f.recorded() {
		if strings.HasPrefix(r, "POST ") && !strings.HasSuffix(r, e.f.loginP) {
			posts++
		}
	}
	if posts != 2 || e.f.loginCount() != 2 {
		t.Fatalf("restart POSTs = %d, logins = %d, want 2 and 2", posts, e.f.loginCount())
	}

	// Timeout: reported, never repeated.
	e2 := newRestartEnv(t, VariantUniFiOS, apiKeySecrets())
	c := e2.f.client(t, apiKeySecrets())
	c.timeout = 50 * time.Millisecond
	e2.f.setOverride(func(w http.ResponseWriter, r *http.Request) { time.Sleep(300 * time.Millisecond) })
	wantCode(t, c.RestartDevice(context.Background(), "default", testMAC), action.CodeUpstreamTimeout)
	time.Sleep(400 * time.Millisecond)
	if n := len(e2.f.recorded()); n != 1 {
		t.Fatalf("requests = %d, want 1 (no retry)", n)
	}
}

func TestRestartUpstreamErrors(t *testing.T) {
	cases := []struct {
		name string
		h    http.HandlerFunc
		code action.Code
	}{
		{"500", status(500), action.CodeUpstreamError},
		{"404", status(404), action.CodeNotFound},
		{"403", status(403), action.CodeUpstreamError},
		{"rc error", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"meta":{"rc":"error","msg":"api.err.Invalid"},"data":[]}`))
		}, action.CodeUpstreamError},
		{"no meta", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[]}`))
		}, action.CodeUpstreamError},
		{"wrong content type", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
		}, action.CodeUpstreamError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newRestartEnv(t, VariantUniFiOS, apiKeySecrets())
			e.f.setOverride(tc.h)
			_, err := e.restart("operator", "main", testParams, e.token(t, "main", testParams))
			wantCode(t, err, tc.code)
			noLeak(t, err)
		})
	}
}

func auditLines(t *testing.T, logs *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad log line %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

func TestRestartAuditEntry(t *testing.T) {
	e := newRestartEnv(t, VariantUniFiOS, loginSecrets())
	tok := e.token(t, "main", testParams)
	// Rejected calls first: they must not carry details.
	_, _ = e.restart("viewer", "main", testParams, tok)
	_, _ = e.restart("operator", "main", testParams, "")
	if _, err := e.restart("operator", "main", testParams, tok); err != nil {
		t.Fatal(err)
	}
	var okEntry map[string]any
	for _, m := range auditLines(t, e.logs) {
		if m["event"] != "action" {
			continue
		}
		if m["outcome"] != "ok" {
			if _, has := m["details"]; has {
				t.Errorf("rejected call carries details: %v", m)
			}
			continue
		}
		okEntry = m
	}
	if okEntry == nil {
		t.Fatalf("no ok entry:\n%s", e.logs)
	}
	det, _ := okEntry["details"].(map[string]any)
	if okEntry["action"] != ActionDeviceRestart || okEntry["target"] != "main" || okEntry["user"] != "u1" ||
		okEntry["destructive"] != true || det["site"] != "default" || det["mac"] != testMAC || len(det) != 2 {
		t.Errorf("entry = %v", okEntry)
	}
	for _, s := range []string{testAPIKey, testPassword, testUser, "sess-", "csrf-", tok, "https://", "127.0.0.1", "devmgr"} {
		if strings.Contains(e.logs.String(), s) {
			t.Errorf("log leaks %q:\n%s", s, e.logs)
		}
	}
}

func TestRestartFailureIsAuditedWithDetails(t *testing.T) {
	e := newRestartEnv(t, VariantUniFiOS, apiKeySecrets())
	e.f.setOverride(status(500))
	_, err := e.restart("operator", "main", testParams, e.token(t, "main", testParams))
	wantCode(t, err, action.CodeUpstreamError)
	found := false
	for _, m := range auditLines(t, e.logs) {
		if m["event"] == "action" && m["outcome"] == "error" {
			det, _ := m["details"].(map[string]any)
			found = det["mac"] == testMAC && det["site"] == "default"
		}
	}
	if !found {
		t.Errorf("no error entry with details:\n%s", e.logs)
	}
}

// MethodPost may appear in client.go only, exactly twice: login and restart.
func TestSourcePostsOnlyLoginAndRestart(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	banned := []string{"MethodPut", "MethodDelete", "MethodPatch", "http.Post", ".Post(", ".PostForm(", `"POST"`, `"PUT"`, `"DELETE"`, `"PATCH"`}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		src := string(data)
		for _, b := range banned {
			if strings.Contains(src, b) {
				t.Errorf("%s contains %s", name, b)
			}
		}
		n := strings.Count(src, "MethodPost")
		switch {
		case name == "client.go":
			if n != 2 {
				t.Errorf("client.go uses MethodPost %d times, want 2 (login, restart)", n)
			}
			if strings.Count(src, "http.MethodPost, c.base+c.loginP") != 1 || strings.Count(src, `http.MethodPost, c.prefix+"/api/s/"+url.PathEscape(site)+"/cmd/devmgr"`) != 1 {
				t.Error("MethodPost is not pinned to login and restart")
			}
		case n > 0:
			t.Errorf("%s uses MethodPost", name)
		}
	}
}
