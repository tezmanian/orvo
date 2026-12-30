package dococd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

func code(err error) action.Code { return action.CodeOf(err) }

// foreignCA writes a self-signed CA certificate that did not sign the fake
// server's certificate.
func foreignCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "foreign test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return writeCert(t, der)
}

func TestTLSWithCA(t *testing.T) {
	f := newFakeDoco(t)
	h, err := f.client(t).Health(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if h.Status != "healthy" {
		t.Errorf("health = %+v", h)
	}
	keys := f.apiKeys()
	if len(keys) != 1 || keys[0] != testSecret {
		t.Errorf("x-api-key header = %v", keys)
	}
}

func TestTLSWithWrongCA(t *testing.T) {
	f := newFakeDoco(t)
	ep := f.caEndpoint(t)
	ep.CACert = foreignCA(t)
	c, err := NewClient(ep, newFakeSecrets(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	c.timeout = 2 * time.Second
	_, err = c.Health(context.Background())
	if code(err) != action.CodeUpstreamUnavailable {
		t.Fatalf("err = %v", err)
	}
	if len(f.seen()) != 0 {
		t.Errorf("request reached the server despite a wrong CA: %v", f.seen())
	}
}

func TestTLSPin(t *testing.T) {
	f := newFakeDoco(t)
	c, err := NewClient(f.pinEndpoint(f.fingerprint()), newFakeSecrets(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	c.timeout = 2 * time.Second
	if _, err := c.Health(context.Background()); err != nil {
		t.Fatalf("correct pin: %v", err)
	}
	// A second request (possibly resuming the TLS session) is also verified.
	if _, err := c.Health(context.Background()); err != nil {
		t.Fatalf("correct pin, second request: %v", err)
	}
}

func TestTLSWrongPinFailsClosed(t *testing.T) {
	f := newFakeDoco(t)
	c, err := NewClient(f.pinEndpoint(strings.Repeat("00", 32)), newFakeSecrets(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	c.timeout = 2 * time.Second
	_, err = c.Health(context.Background())
	if code(err) != action.CodeUpstreamUnavailable {
		t.Fatalf("err = %v", err)
	}
	if len(f.seen()) != 0 {
		t.Errorf("request reached the server despite a wrong pin: %v", f.seen())
	}
}

func TestVerifyPinNoCertificate(t *testing.T) {
	if err := verifyPin(tls.ConnectionState{}, make([]byte, 32)); err == nil {
		t.Error("connection without certificate accepted")
	}
	cert := &x509.Certificate{Raw: []byte("leaf")}
	if err := verifyPin(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}, make([]byte, 32)); err == nil {
		t.Error("wrong pin accepted")
	}
}

func TestInsecureSkipVerifyOnlyWithVerifyConnection(t *testing.T) {
	f := newFakeDoco(t)
	cfg, err := tlsConfig(f.pinEndpoint(f.fingerprint()))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.InsecureSkipVerify || cfg.VerifyConnection == nil || cfg.MinVersion < tls.VersionTLS12 {
		t.Errorf("pin config: skip=%v verify=%v min=%x", cfg.InsecureSkipVerify, cfg.VerifyConnection != nil, cfg.MinVersion)
	}
	cfg, err = tlsConfig(f.caEndpoint(t))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.InsecureSkipVerify || cfg.RootCAs == nil {
		t.Error("CA mode must verify against the configured CA")
	}
	if _, err := tlsConfig(Endpoint{}); err == nil {
		t.Error("config without CA and pin accepted")
	}
}

func TestPlainHTTPOnlyLoopback(t *testing.T) {
	var gotKey atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey.Store(r.Header.Get("x-api-key"))
		_, _ = w.Write(fixture(t, "health.json"))
	}))
	defer srv.Close()
	// httptest listens on 127.0.0.1.
	ep := Endpoint{Name: "main", URL: srv.URL, CredentialID: testCredID}
	c, err := NewClient(ep, newFakeSecrets(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotKey.Load() != testSecret {
		t.Error("API key not sent")
	}
	for _, u := range []string{"http://doco.lan:8080", "http://localhost:8080", "http://10.0.0.5"} {
		if _, err := NewClient(Endpoint{Name: "x", URL: u, CredentialID: testCredID}, newFakeSecrets(testSecret)); err == nil {
			t.Errorf("NewClient accepted %s", u)
		}
	}
}

func TestStatusMapping(t *testing.T) {
	cases := []struct {
		status int
		code   action.Code
	}{
		{http.StatusUnauthorized, action.CodeUpstreamError},
		{http.StatusForbidden, action.CodeUpstreamError},
		{http.StatusNotFound, action.CodeNotFound},
		{http.StatusConflict, action.CodeUpstreamError},
		{http.StatusServiceUnavailable, action.CodeUpstreamUnavailable},
		{http.StatusInternalServerError, action.CodeUpstreamError},
		{http.StatusTeapot, action.CodeUpstreamError},
		{http.StatusNoContent, action.CodeUpstreamError},
	}
	messages := map[int]string{}
	for _, tc := range cases {
		f := newFakeDoco(t)
		status := tc.status
		f.setHandler(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"upstream-detail ` + testSecret + `"}`))
		})
		_, err := f.client(t).Health(context.Background())
		if code(err) != tc.code {
			t.Errorf("status %d: code = %s, want %s", tc.status, code(err), tc.code)
			continue
		}
		pub := action.PublicError(err)
		if strings.Contains(pub.Message, "upstream-detail") || strings.Contains(err.Error(), "upstream-detail") {
			t.Errorf("status %d: upstream body passed on", tc.status)
		}
		var ae *action.Error
		if e, ok := err.(*action.Error); ok {
			ae = e
		}
		if ae == nil || strings.Contains(ae.Reason, "upstream-detail") {
			t.Errorf("status %d: reason leaks body", tc.status)
		}
		messages[tc.status] = pub.Message
	}
	// 401, 403 and 409 have distinct fixed messages.
	if messages[401] == messages[403] || messages[403] == messages[409] || messages[401] == messages[409] {
		t.Errorf("messages not distinct: %v", messages)
	}
}

// TestAPIKeyNeverLeaks is the sentinel test: whatever goes wrong, the API key
// is in no error, reason or log text.
func TestAPIKeyNeverLeaks(t *testing.T) {
	check := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: no error", name)
			return
		}
		var texts []string
		texts = append(texts, err.Error(), fmt.Sprintf("%v %+v %#v", err, err, err))
		if ae, ok := err.(*action.Error); ok {
			texts = append(texts, ae.Message, ae.Reason)
		}
		pub := action.PublicError(err)
		texts = append(texts, pub.Message, pub.Reason)
		for _, s := range texts {
			if strings.Contains(s, testSecret) {
				t.Errorf("%s: API key leaked: %q", name, s)
			}
		}
	}
	echo := func(status int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			// A hostile or sloppy upstream echoing the key must not matter.
			_, _ = w.Write([]byte(r.Header.Get("x-api-key")))
		}
	}
	for _, status := range []int{401, 403, 404, 409, 503, 500} {
		f := newFakeDoco(t)
		f.setHandler(echo(status))
		_, err := f.client(t).Health(context.Background())
		check(fmt.Sprintf("status %d", status), err)
		_, err = f.client(t).GetRun(context.Background(), runID1)
		check(fmt.Sprintf("status %d run", status), err)
	}

	// Timeout.
	f := newFakeDoco(t)
	f.setHandler(func(w http.ResponseWriter, r *http.Request) { time.Sleep(300 * time.Millisecond) })
	c := f.client(t)
	c.timeout = 50 * time.Millisecond
	_, err := c.Health(context.Background())
	if code(err) != action.CodeUpstreamTimeout {
		t.Errorf("timeout code = %s", code(err))
	}
	check("timeout", err)

	// TLS failure (wrong pin).
	f = newFakeDoco(t)
	c, cerr := NewClient(f.pinEndpoint(strings.Repeat("11", 32)), newFakeSecrets(testSecret))
	if cerr != nil {
		t.Fatal(cerr)
	}
	_, err = c.Health(context.Background())
	check("tls failure", err)

	// Redirect.
	f = newFakeDoco(t)
	f.setHandler(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/?k="+r.Header.Get("x-api-key"), http.StatusFound)
	})
	_, err = f.client(t).Health(context.Background())
	check("redirect", err)

	// Connection refused.
	f = newFakeDoco(t)
	c = f.client(t)
	f.srv.Close()
	_, err = c.Health(context.Background())
	if code(err) != action.CodeUpstreamUnavailable {
		t.Errorf("refused code = %s", code(err))
	}
	check("connection refused", err)

	// Context cancelled by the caller.
	f = newFakeDoco(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = f.client(t).Health(ctx)
	check("cancelled", err)

	// Invalid key in the vault: no request, error without the key.
	f = newFakeDoco(t)
	sec := newFakeSecrets(testSecret)
	c, cerr = NewClient(f.caEndpoint(t), sec)
	if cerr != nil {
		t.Fatal(cerr)
	}
	sec.secrets[testCredID] = []byte(testSecret + " with space")
	_, err = c.Health(context.Background())
	check("malformed key", err)
	if len(f.seen()) != 0 {
		t.Error("request sent with a malformed key")
	}
	_, cerr = NewClient(f.caEndpoint(t), sec)
	if cerr == nil || strings.Contains(cerr.Error(), testSecret) {
		t.Errorf("NewClient with malformed key: %v", cerr)
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer other.Close()
	f := newFakeDoco(t)
	f.setHandler(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusTemporaryRedirect)
	})
	_, err := f.client(t).Health(context.Background())
	if code(err) != action.CodeUpstreamError {
		t.Errorf("err = %v", err)
	}
	if hits.Load() != 0 {
		t.Error("redirect was followed")
	}
	if len(f.seen()) != 1 {
		t.Errorf("requests = %v", f.seen())
	}
}

func TestResponseSizeLimit(t *testing.T) {
	f := newFakeDoco(t)
	c := f.client(t)
	c.maxBody = 64
	f.setHandler(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"content":"` + strings.Repeat("a", 200) + `"}`))
	})
	if _, err := c.Health(context.Background()); code(err) != action.CodeUpstreamError {
		t.Errorf("oversize response: %v", err)
	}
	f.setHandler(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"content":"healthy"}`)) })
	if _, err := c.Health(context.Background()); err != nil {
		t.Errorf("response within the limit: %v", err)
	}
}

func TestNoProxyFromEnvironment(t *testing.T) {
	f := newFakeDoco(t)
	rt, ok := f.client(t).http.Transport.(*http.Transport)
	if !ok || rt.Proxy != nil {
		t.Error("transport must not use a proxy")
	}
}

func TestAPIKeyReadPerRequest(t *testing.T) {
	f := newFakeDoco(t)
	sec := newFakeSecrets(testSecret)
	c, err := NewClient(f.caEndpoint(t), sec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	sec.secrets[testCredID] = []byte("rotated-key-123")
	_, err = c.Health(context.Background())
	if code(err) != action.CodeUpstreamError {
		t.Errorf("rotated key should be rejected by the fake: %v", err)
	}
	keys := f.apiKeys()
	if len(keys) != 2 || keys[1] != "rotated-key-123" {
		t.Errorf("keys = %v", keys)
	}
}

func TestNewClientCredentialChecks(t *testing.T) {
	f := newFakeDoco(t)
	ep := f.caEndpoint(t)
	if _, err := NewClient(ep, nil); err == nil {
		t.Error("nil secret source accepted")
	}
	missing := ep
	missing.CredentialID = "nope"
	if _, err := NewClient(missing, newFakeSecrets(testSecret)); err == nil {
		t.Error("missing credential accepted")
	}
	wrong := newFakeSecrets(testSecret)
	wrong.metas[0].Type = "proxmox.token"
	if _, err := NewClient(ep, wrong); err == nil {
		t.Error("wrong credential type accepted")
	}
	if _, err := NewClient(ep, newFakeSecrets("")); err == nil {
		t.Error("empty key accepted")
	}
}

// TestAllowlistIsPinned fixes the exact set of requests the package can send.
// Adding a route (or a method other than GET) must be a conscious change here.
func TestAllowlistIsPinned(t *testing.T) {
	var got []string
	for _, r := range allowedRoutes {
		got = append(got, r.method+" "+r.path)
		if r.method != http.MethodGet && r.method != http.MethodPost {
			t.Errorf("route with method %s %s", r.method, r.path)
		}
	}
	sort.Strings(got)
	want := []string{
		"GET /v1/api/jobs",
		"GET /v1/api/project/{name}",
		"GET /v1/api/projects",
		"GET /v1/api/run/{id}",
		"GET /v1/api/runs",
		"GET /v1/api/sync-windows",
		"GET /v1/health",
		"POST /v1/api/job/{job}/run",
		"POST /v1/api/poll/run",
		"POST /v1/api/project/{name}/recreate",
		"POST /v1/api/project/{name}/restart",
		"POST /v1/api/project/{name}/start",
		"POST /v1/api/project/{name}/stop",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("allowlist changed:\n got %v\nwant %v", got, want)
	}
	for _, r := range allowedRoutes {
		if strings.Contains(r.path, "compact") || strings.Contains(r.path, "stack") || strings.Contains(r.path, "mcp") {
			t.Errorf("forbidden route %s", r.path)
		}
	}
}

func TestBuildPath(t *testing.T) {
	if p, err := buildPath(routeProject, map[string]string{"name": "web-1"}); err != nil || p != "/v1/api/project/web-1" {
		t.Errorf("project path = %q, %v", p, err)
	}
	if p, err := buildPath(routeRun, map[string]string{"id": "run-1"}); err != nil || p != "/v1/api/run/run-1" {
		t.Errorf("run path = %q, %v", p, err)
	}
	if _, err := buildPath(route{http.MethodPost, "/v1/api/runs"}, nil); err == nil {
		t.Error("POST accepted")
	}
	if _, err := buildPath(route{http.MethodGet, "/v1/api/other"}, nil); err == nil {
		t.Error("route outside the allowlist accepted")
	}
	for _, bad := range []string{"", "../x", "a/b", "a?b", "A B", "%2e%2e", "web\n", strings.Repeat("a", 101)} {
		if _, err := buildPath(routeProject, map[string]string{"name": bad}); err == nil {
			t.Errorf("project name %q accepted", bad)
		}
	}
	if _, err := buildPath(routeRun, nil); err == nil {
		t.Error("missing path value accepted")
	}
}

func TestInvalidInputNeverReachesUpstream(t *testing.T) {
	f := newFakeDoco(t)
	c := f.client(t)
	ctx := context.Background()
	runCases := []RunQuery{
		{Limit: -1}, {Limit: 201}, {Status: "bogus"}, {Status: "success"}, {Trigger: "bogus"}, {Trigger: "manual"},
	}
	for _, q := range runCases {
		if _, err := c.ListRuns(ctx, q); code(err) != action.CodeInvalidParams {
			t.Errorf("ListRuns(%+v): %v", q, err)
		}
	}
	for _, id := range []string{"", "../x", "a/b", "a b", "run?x=1", strings.Repeat("a", 65)} {
		if _, err := c.GetRun(ctx, id); code(err) != action.CodeInvalidParams {
			t.Errorf("GetRun(%q): %v", id, err)
		}
	}
	for _, name := range []string{"", "../x", "Web", "a/b", "a b"} {
		if _, err := c.GetProject(ctx, name, ""); code(err) != action.CodeInvalidParams {
			t.Errorf("GetProject(%q): %v", name, err)
		}
	}
	if _, err := c.GetProject(ctx, "web", "evil"); code(err) != action.CodeInvalidParams {
		t.Errorf("GetProject with foreign context: %v", err)
	}
	if _, err := c.ListProjects(ctx, "evil"); code(err) != action.CodeInvalidParams {
		t.Errorf("ListProjects with foreign context: %v", err)
	}
	if n := len(f.seen()); n != 0 {
		t.Errorf("fake API saw %d requests: %v", n, f.seen())
	}
}

func TestQueryIsEncoded(t *testing.T) {
	f := newFakeDoco(t)
	c := f.client(t)
	if _, err := c.ListRuns(context.Background(), RunQuery{Limit: 5, Status: "failed", Trigger: "scheduled_job"}); err != nil {
		t.Fatal(err)
	}
	seen := f.seen()
	if len(seen) != 1 {
		t.Fatalf("requests = %v", seen)
	}
	u, err := url.ParseRequestURI(strings.TrimPrefix(seen[0], "GET "))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Path != "/v1/api/runs" || q.Get("limit") != "5" || q.Get("status") != "failed" ||
		q.Get("trigger") != "scheduled_job" || len(q) != 3 {
		t.Errorf("request = %s", seen[0])
	}
}
