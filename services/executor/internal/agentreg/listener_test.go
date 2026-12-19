package agentreg

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
	"github.com/tezmanian/orvo/services/executor/internal/pki"
)

// startAgentServer runs the real agent handler with the real TLS
// configuration on loopback.
func startAgentServer(t *testing.T, dataDir string, reg *Registry, hub *Hub, opts ListenerOptions) *httptest.Server {
	t.Helper()
	cfg, err := LoadTLSConfig(pki.PKIDir(dataDir), reg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(NewListener(reg, hub, opts).Handler())
	ts.TLS = cfg
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

func httpClient(t *testing.T, dataDir string, cert *tls.Certificate) *http.Client {
	t.Helper()
	caPEM, err := os.ReadFile(filepath.Join(pki.PKIDir(dataDir), pki.CACertFile))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	tr := &http.Transport{TLSClientConfig: cfg}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func postEnrol(t *testing.T, c *http.Client, base, token, csr string) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"token": token, "csr": csr})
	resp, err := c.Post(base+"/agent/v1/enrol", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func TestEnrolOverHTTP(t *testing.T) {
	reg, dataDir := newRegistry(t, nil)
	ts := startAgentServer(t, dataDir, reg, NewHub(), ListenerOptions{})
	c := httpClient(t, dataDir, nil)

	token, _, _ := reg.CreateToken("host-a")
	_, der := newCSR(t)
	code, body := postEnrol(t, c, ts.URL, token, csrPEM(der))
	if code != http.StatusOK {
		t.Fatalf("status = %d: %s", code, body)
	}
	var res enrolResponse
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatal(err)
	}
	if !pki.ValidAgentID(res.AgentID) || !strings.Contains(res.Certificate, "BEGIN CERTIFICATE") || !strings.Contains(res.CA, "BEGIN CERTIFICATE") {
		t.Fatalf("incomplete response: %+v", res)
	}
	if strings.Contains(body, "PRIVATE KEY") {
		t.Fatal("response contains key material")
	}
}

func TestEnrolTokenFailuresAreIndistinguishable(t *testing.T) {
	clock := newClock()
	reg, dataDir := newRegistry(t, clock)
	ts := startAgentServer(t, dataDir, reg, NewHub(), ListenerOptions{Now: clock.Now, EnrolPerIPPerMinute: 1000, EnrolGlobalPerMinute: 1000})
	c := httpClient(t, dataDir, nil)
	_, der := newCSR(t)
	csr := csrPEM(der)

	used, _, _ := reg.CreateToken("used")
	if code, body := postEnrol(t, c, ts.URL, used, csr); code != http.StatusOK {
		t.Fatalf("first use: %d %s", code, body)
	}
	expired, _, _ := reg.CreateToken("expired")
	clock.Advance(TokenTTL)

	var first string
	for name, tok := range map[string]string{"used": used, "expired": expired, "wrong": "wrong-token", "empty": ""} {
		code, body := postEnrol(t, c, ts.URL, tok, csr)
		if code != http.StatusUnauthorized {
			t.Fatalf("%s: status = %d, want 401", name, code)
		}
		if first == "" {
			first = body
		}
		if body != first {
			t.Fatalf("%s: body %q differs from %q", name, body, first)
		}
	}
}

func TestEnrolLimits(t *testing.T) {
	reg, dataDir := newRegistry(t, nil)
	ts := startAgentServer(t, dataDir, reg, NewHub(), ListenerOptions{})
	c := httpClient(t, dataDir, nil)

	// Body limit: 16 KiB.
	big := bytes.Repeat([]byte("a"), MaxEnrolBodyBytes+1)
	resp, err := c.Post(ts.URL+"/agent/v1/enrol", "application/json", bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: status = %d, want 413", resp.StatusCode)
	}

	// Strict JSON: unknown fields and garbage are rejected.
	for _, body := range []string{`{"token":"x","csr":"y","extra":1}`, `nope`, `{"token":"x","csr":"y"} {}`} {
		resp, err := c.Post(ts.URL+"/agent/v1/enrol", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("body %q: status = %d, want 400", body, resp.StatusCode)
		}
	}
}

func TestEnrolRateLimit(t *testing.T) {
	clock := newClock()
	reg, dataDir := newRegistry(t, clock)
	ts := startAgentServer(t, dataDir, reg, NewHub(), ListenerOptions{Now: clock.Now})
	c := httpClient(t, dataDir, nil)
	_, der := newCSR(t)
	csr := csrPEM(der)

	for i := 0; i < 10; i++ {
		if code, _ := postEnrol(t, c, ts.URL, "bad", csr); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status = %d, want 401", i, code)
		}
	}
	if code, _ := postEnrol(t, c, ts.URL, "bad", csr); code != http.StatusTooManyRequests {
		t.Fatalf("11th attempt: status = %d, want 429", code)
	}
	clock.Advance(time.Minute)
	if code, _ := postEnrol(t, c, ts.URL, "bad", csr); code != http.StatusUnauthorized {
		t.Fatalf("after the window: status = %d, want 401", code)
	}
}

func TestRateLimiterGlobalCap(t *testing.T) {
	clock := newClock()
	rl := newRateLimiter(clock.Now, 10, 3)
	for i, ip := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		if !rl.allow(ip) {
			t.Fatalf("request %d denied", i)
		}
	}
	if rl.allow("4.4.4.4") {
		t.Fatal("global cap not enforced")
	}
	clock.Advance(time.Minute)
	if !rl.allow("4.4.4.4") {
		t.Fatal("limiter did not reset")
	}
}

func TestAPIClientCertificateRejectedOnAgentListener(t *testing.T) {
	reg, dataDir := newRegistry(t, nil)
	ts := startAgentServer(t, dataDir, reg, NewHub(), ListenerOptions{PollWait: 50 * time.Millisecond})
	pkiDir := pki.PKIDir(dataDir)
	api, err := tls.LoadX509KeyPair(filepath.Join(pkiDir, pki.ClientCertFile), filepath.Join(pkiDir, pki.ClientKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	c := httpClient(t, dataDir, &api)
	for _, path := range []string{"/agent/v1/jobs", "/agent/v1/enrol"} {
		resp, err := c.Get(ts.URL + path)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("API client certificate accepted on %s (status %d)", path, resp.StatusCode)
		}
	}
}

func TestJobEndpointsNeedClientCertificate(t *testing.T) {
	reg, dataDir := newRegistry(t, nil)
	ts := startAgentServer(t, dataDir, reg, NewHub(), ListenerOptions{PollWait: 50 * time.Millisecond})
	c := httpClient(t, dataDir, nil)
	resp, err := c.Get(ts.URL + "/agent/v1/jobs")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
}

func TestRevokedAgentRejectedOnHandshakeAndKeepAlive(t *testing.T) {
	reg, dataDir := newRegistry(t, nil)
	hub := NewHub()
	ts := startAgentServer(t, dataDir, reg, hub, ListenerOptions{PollWait: 50 * time.Millisecond})
	res, cert := enrolAgent(t, reg, "host-a")
	c := httpClient(t, dataDir, &cert)

	reused := false
	poll := func() (int, error) {
		trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}
		req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, ts.URL+"/agent/v1/jobs", nil)
		resp, err := c.Do(req)
		if err != nil {
			return 0, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	if code, err := poll(); err != nil || code != http.StatusNoContent {
		t.Fatalf("poll before revoke: %d, %v", code, err)
	}

	if err := reg.Revoke(res.AgentID); err != nil {
		t.Fatal(err)
	}
	hub.Revoke(res.AgentID)

	// Same client, same kept-alive connection: rejected per request.
	code, err := poll()
	if err != nil {
		t.Fatalf("poll after revoke: %v", err)
	}
	if code != http.StatusForbidden {
		t.Fatalf("poll after revoke: status = %d, want 403", code)
	}
	if !reused {
		t.Error("the connection was not reused; the keep-alive case was not exercised")
	}

	// A new connection fails already in the handshake.
	fresh := httpClient(t, dataDir, &cert)
	if resp, err := fresh.Get(ts.URL + "/agent/v1/jobs"); err == nil {
		resp.Body.Close()
		t.Fatalf("revoked agent completed a handshake (status %d)", resp.StatusCode)
	}
}

func TestRevokeEndsLongPoll(t *testing.T) {
	reg, dataDir := newRegistry(t, nil)
	hub := NewHub()
	ts := startAgentServer(t, dataDir, reg, hub, ListenerOptions{PollWait: 20 * time.Second})
	res, cert := enrolAgent(t, reg, "host-a")
	c := httpClient(t, dataDir, &cert)

	type answer struct {
		code int
		err  error
	}
	done := make(chan answer, 1)
	go func() {
		resp, err := c.Get(ts.URL + "/agent/v1/jobs")
		if err != nil {
			done <- answer{err: err}
			return
		}
		resp.Body.Close()
		done <- answer{code: resp.StatusCode}
	}()
	time.Sleep(200 * time.Millisecond) // let the poll start waiting
	if err := reg.Revoke(res.AgentID); err != nil {
		t.Fatal(err)
	}
	hub.Revoke(res.AgentID)
	select {
	case a := <-done:
		if a.err != nil || a.code != http.StatusForbidden {
			t.Fatalf("poll ended with %d, %v; want 403", a.code, a.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long poll was not ended by the revocation")
	}
}

func TestResultSizeLimitAndUnknownJob(t *testing.T) {
	reg, dataDir := newRegistry(t, nil)
	ts := startAgentServer(t, dataDir, reg, NewHub(), ListenerOptions{})
	_, cert := enrolAgent(t, reg, "host-a")
	c := httpClient(t, dataDir, &cert)
	url := ts.URL + "/agent/v1/jobs/" + strings.Repeat("a", 32) + "/result"

	big := `{"ok":true,"data":{"x":"` + strings.Repeat("a", MaxResultBytes) + `"}}`
	resp, err := c.Post(url, "application/json", strings.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized result: status = %d, want 413", resp.StatusCode)
	}

	resp, err = c.Post(url, "application/json", strings.NewReader(`{"ok":true,"data":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown job: status = %d, want 404", resp.StatusCode)
	}

	resp, err = c.Post(ts.URL+"/agent/v1/jobs/not-an-id/result", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad job id: status = %d, want 400", resp.StatusCode)
	}
}

func TestQueueLimit(t *testing.T) {
	hub := NewHub()
	validate := func(json.RawMessage) (any, error) { return nil, nil }
	var wg sync.WaitGroup
	for i := 0; i < MaxQueuePerAgent; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = hub.Submit(context.Background(), "agent", "host.system.info", json.RawMessage("{}"), 5*time.Second, validate)
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		hub.mu.Lock()
		n := len(hub.queue("agent").jobs)
		hub.mu.Unlock()
		if n == MaxQueuePerAgent {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("queue holds %d jobs, want %d", n, MaxQueuePerAgent)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := hub.Submit(context.Background(), "agent", "host.system.info", json.RawMessage("{}"), time.Second, validate); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("err = %v, want ErrQueueFull", err)
	}
	hub.Revoke("agent") // releases the waiting submitters
	wg.Wait()
}

func TestHubCompleteChecksOwnerAndSchema(t *testing.T) {
	hub := NewHub()
	validate := validateServiceStatus("sshd.service")
	type result struct {
		v   any
		err error
	}
	done := make(chan result, 1)
	go func() {
		v, err := hub.Submit(context.Background(), "agent-a", ActionServiceStatus, json.RawMessage(`{"unit":"sshd.service"}`), 5*time.Second, validate)
		done <- result{v, err}
	}()
	job, err := hub.Next(context.Background(), "agent-a")
	if err != nil {
		t.Fatal(err)
	}
	// Another agent cannot answer the job.
	if err := hub.Complete("agent-b", job.ID, true, json.RawMessage(`{}`)); !errors.Is(err, ErrUnknownJob) {
		t.Fatalf("foreign result: %v, want ErrUnknownJob", err)
	}
	// Wrong unit in the answer: schema mismatch.
	bad := json.RawMessage(`{"unit":"other.service","activeState":"active","subState":"running"}`)
	if err := hub.Complete("agent-a", job.ID, true, bad); !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("bad result: %v, want ErrInvalidResult", err)
	}
	if r := <-done; !errors.Is(r.err, ErrInvalidResult) {
		t.Fatalf("submitter got %v, want ErrInvalidResult", r.err)
	}
}

// fakeAgent polls and answers jobs until the test ends.
func fakeAgent(t *testing.T, c *http.Client, base string, answer func(Job) (bool, any)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	t.Cleanup(func() { cancel(); wg.Wait() })
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/agent/v1/jobs", nil)
			resp, err := c.Do(req)
			if err != nil {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			var job Job
			ok := resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&job) == nil
			resp.Body.Close()
			if !ok {
				continue
			}
			success, data := answer(job)
			body, _ := json.Marshal(map[string]any{"ok": success, "data": data})
			r, err := c.Post(base+"/agent/v1/jobs/"+job.ID+"/result", "application/json", bytes.NewReader(body))
			if err == nil {
				r.Body.Close()
			}
		}
	}()
}

type env struct {
	disp  *action.Dispatcher
	svc   *Service
	reg   *Registry
	log   *bytes.Buffer
	conf  *confirm.Store
	agent string
	base  string
	c     *http.Client
}

// newEnv wires registry, hub, listener, actions and dispatcher, and enrols one
// agent.
func newEnv(t *testing.T, units ...string) *env {
	t.Helper()
	reg, dataDir := newRegistry(t, nil)
	hub := NewHub()
	ts := startAgentServer(t, dataDir, reg, hub, ListenerOptions{PollWait: 100 * time.Millisecond})
	list, err := NewAllowlist(units)
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{Registry: reg, Hub: hub, Units: list, JobTimeout: 3 * time.Second}
	actions := action.NewRegistry()
	if err := Register(actions, svc); err != nil {
		t.Fatal(err)
	}
	buf := &bytes.Buffer{}
	conf := confirm.New()
	disp := action.NewDispatcher(actions, conf, audit.New(slog.New(slog.NewJSONHandler(buf, nil))))
	res, cert := enrolAgent(t, reg, "host-a")
	return &env{disp: disp, svc: svc, reg: reg, log: buf, conf: conf, agent: res.AgentID, base: ts.URL, c: httpClient(t, dataDir, &cert)}
}

func (e *env) run(role, name, target, params string) (any, error) {
	envl := action.Envelope{User: "alice", Role: role, Action: name, Target: target}
	if params != "" {
		envl.Params = json.RawMessage(params)
	}
	return e.disp.Execute(context.Background(), envl)
}

func codeOf(t *testing.T, err error) action.Code {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error")
	}
	return action.CodeOf(err)
}

func TestHostActionsEndToEnd(t *testing.T) {
	e := newEnv(t, "sshd.service")
	fakeAgent(t, e.c, e.base, func(j Job) (bool, any) {
		switch j.Action {
		case ActionSystemInfo:
			return true, map[string]any{"os": "Debian GNU/Linux 12", "kernel": "6.1.0", "uptimeSeconds": 4242}
		case ActionServiceStatus:
			var p struct{ Unit string }
			_ = json.Unmarshal(j.Params, &p)
			return true, map[string]any{"unit": p.Unit, "activeState": "active", "subState": "running"}
		}
		return false, nil
	})

	// viewer is enough for host actions.
	got, err := e.run("viewer", ActionSystemInfo, e.agent, "")
	if err != nil {
		t.Fatal(err)
	}
	if info, ok := got.(SystemInfo); !ok || info.OS != "Debian GNU/Linux 12" || info.UptimeSeconds != 4242 {
		t.Fatalf("system info = %#v", got)
	}
	got, err = e.run("viewer", ActionServiceStatus, e.agent, `{"unit":"sshd.service"}`)
	if err != nil {
		t.Fatal(err)
	}
	if st, ok := got.(ServiceStatus); !ok || st.Unit != "sshd.service" || st.ActiveState != "active" {
		t.Fatalf("service status = %#v", got)
	}
}

func TestServiceStatusParameterChecks(t *testing.T) {
	e := newEnv(t, "sshd.service")
	cases := map[string]string{
		"not allowlisted": `{"unit":"nginx.service"}`,
		"unknown param":   `{"unit":"sshd.service","extra":"x"}`,
		"missing unit":    `{}`,
		"bad pattern":     `{"unit":"sshd.service; reboot"}`,
		"wrong type":      `{"unit":1}`,
	}
	for name, params := range cases {
		_, err := e.run("viewer", ActionServiceStatus, e.agent, params)
		if c := codeOf(t, err); c != action.CodeInvalidParams {
			t.Errorf("%s: code = %s, want invalid_params", name, c)
		}
	}
	// With the default (empty) allowlist everything is rejected.
	empty := newEnv(t)
	if _, err := empty.run("viewer", ActionServiceStatus, empty.agent, `{"unit":"sshd.service"}`); codeOf(t, err) != action.CodeInvalidParams {
		t.Error("empty allowlist accepted a unit")
	}
	// host.system.info takes no parameters.
	if _, err := e.run("viewer", ActionSystemInfo, e.agent, `{"x":1}`); codeOf(t, err) != action.CodeInvalidParams {
		t.Error("host.system.info accepted a parameter")
	}
}

func TestHostActionErrors(t *testing.T) {
	e := newEnv(t, "sshd.service")
	// Not polling: the job times out as upstream_unavailable.
	e.svc.JobTimeout = 100 * time.Millisecond
	if _, err := e.run("viewer", ActionSystemInfo, e.agent, ""); codeOf(t, err) != action.CodeUpstreamUnavailable {
		t.Errorf("silent agent: code = %s", action.CodeOf(err))
	}
	if _, err := e.run("viewer", ActionSystemInfo, "00000000000000000000000000000000", ""); codeOf(t, err) != action.CodeNotFound {
		t.Error("unknown agent not reported as not_found")
	}
	if _, err := e.run("viewer", ActionSystemInfo, "not-an-agent-id", ""); codeOf(t, err) != action.CodeInvalidRequest {
		t.Error("malformed agent ID accepted")
	}

	// Schema mismatch in the answer is an upstream error, never passed through.
	e.svc.JobTimeout = 3 * time.Second
	fakeAgent(t, e.c, e.base, func(Job) (bool, any) {
		return true, map[string]any{"os": "x", "kernel": "y", "uptimeSeconds": 1, "shell": "/bin/sh"}
	})
	if _, err := e.run("viewer", ActionSystemInfo, e.agent, ""); codeOf(t, err) != action.CodeUpstreamError {
		t.Errorf("bad result: code = %s", action.CodeOf(err))
	}
}

func TestUnknownActionRejected(t *testing.T) {
	e := newEnv(t, "sshd.service")
	for _, name := range []string{"host.system.exec", "host.shell.run", "agents.token.delete", "host.info.get"} {
		if _, err := e.run("admin", name, e.agent, ""); codeOf(t, err) != action.CodeUnknownAction {
			t.Errorf("%s: code = %s, want unknown_action", name, action.CodeOf(err))
		}
	}
	// Generic passthrough names cannot even be registered.
	reg := action.NewRegistry()
	for _, name := range []string{"host.system.exec", "host.shell.run", "host.command.run"} {
		err := reg.Register(action.Spec{Name: name, MinRole: action.RoleViewer, Handler: func(context.Context, action.Call) (any, error) { return nil, nil }})
		if err == nil {
			t.Errorf("registry accepted %s", name)
		}
	}
}

func TestAdminActionsAndAudit(t *testing.T) {
	e := newEnv(t, "sshd.service")

	if _, err := e.run("operator", ActionTokenCreate, FixedTarget, `{"name":"host-b"}`); codeOf(t, err) != action.CodeForbidden {
		t.Error("operator created a token")
	}
	res, err := e.run("admin", ActionTokenCreate, FixedTarget, `{"name":"host-b"}`)
	if err != nil {
		t.Fatal(err)
	}
	token, _ := res.(map[string]any)["token"].(string)
	if token == "" {
		t.Fatalf("no token in result: %#v", res)
	}

	listed, err := e.run("admin", ActionList, FixedTarget, "")
	if err != nil {
		t.Fatal(err)
	}
	m := listed.(map[string]any)
	if views := m["agents"].([]agentView); len(views) != 1 || views[0].Status != "active" || views[0].ID != e.agent {
		t.Fatalf("list = %#v", m)
	}
	if m["openTokens"].(int) != 1 {
		t.Errorf("openTokens = %v, want 1", m["openTokens"])
	}

	// Revoking needs a confirmation token.
	if _, err := e.run("admin", ActionRevoke, e.agent, ""); codeOf(t, err) != action.CodeConfirmationRequired {
		t.Error("revoke without confirmation was not refused")
	}
	if a, _ := e.reg.Get(e.agent); a.Revoked() {
		t.Fatal("agent revoked without confirmation")
	}
	creq, _ := json.Marshal(map[string]string{"user": "alice", "role": "admin", "action": ActionRevoke, "target": e.agent})
	conf, err := e.disp.HandleConfirmation(context.Background(), bytes.NewReader(creq))
	if err != nil {
		t.Fatal(err)
	}
	envl := action.Envelope{User: "alice", Role: "admin", Action: ActionRevoke, Target: e.agent, ConfirmationToken: conf.Token}
	if _, err := e.disp.Execute(context.Background(), envl); err != nil {
		t.Fatal(err)
	}
	if a, _ := e.reg.Get(e.agent); !a.Revoked() {
		t.Fatal("agent not revoked")
	}
	// A revoked agent no longer gets jobs.
	if _, err := e.run("viewer", ActionSystemInfo, e.agent, ""); codeOf(t, err) != action.CodeNotFound {
		t.Error("revoked agent still reachable")
	}

	logged := e.log.String()
	if strings.Contains(logged, token) {
		t.Fatal("enrolment token found in the audit log")
	}
	if strings.Contains(logged, conf.Token) {
		t.Fatal("confirmation token found in the audit log")
	}
	for _, want := range []string{ActionTokenCreate, ActionRevoke} {
		if !strings.Contains(logged, want) {
			t.Errorf("audit log has no entry for %s", want)
		}
	}
}

func TestAuditOfEnrolment(t *testing.T) {
	reg, dataDir := newRegistry(t, nil)
	buf := &bytes.Buffer{}
	ts := startAgentServer(t, dataDir, reg, NewHub(), ListenerOptions{Audit: audit.New(slog.New(slog.NewJSONHandler(buf, nil)))})
	c := httpClient(t, dataDir, nil)
	token, _, _ := reg.CreateToken("host-a")
	_, der := newCSR(t)
	if code, _ := postEnrol(t, c, ts.URL, token, csrPEM(der)); code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	postEnrol(t, c, ts.URL, "wrong-token-value", csrPEM(der))
	logged := buf.String()
	if !strings.Contains(logged, `"enrolment"`) || strings.Contains(logged, token) || strings.Contains(logged, "wrong-token-value") {
		t.Fatalf("unexpected audit output: %s", logged)
	}
}

func TestResolveAddr(t *testing.T) {
	type tc struct {
		name    string
		env     string
		flag    bool
		lan     bool
		want    string
		enabled bool
		wantErr bool
	}
	for _, c := range []tc{
		{name: "disabled by default"},
		{name: "flag uses loopback default", flag: true, want: "127.0.0.1:4101", enabled: true},
		{name: "env enables", env: "127.0.0.1:9000", want: "127.0.0.1:9000", enabled: true},
		{name: "ipv6 loopback", env: "[::1]:9000", want: "[::1]:9000", enabled: true},
		{name: "lan needs the explicit option", env: "192.168.1.5:4101", wantErr: true},
		{name: "wildcard needs the explicit option", env: ":4101", wantErr: true},
		{name: "wildcard v4 needs the explicit option", env: "0.0.0.0:4101", flag: true, wantErr: true},
		{name: "lan with the option", env: "192.168.1.5:4101", lan: true, want: "192.168.1.5:4101", enabled: true},
		{name: "invalid port", env: "127.0.0.1:99999", wantErr: true},
		{name: "no port", env: "127.0.0.1", wantErr: true},
	} {
		addr, enabled, err := ResolveAddr(c.env, c.flag, c.lan)
		if (err != nil) != c.wantErr || addr != c.want || enabled != c.enabled {
			t.Errorf("%s: got (%q, %v, %v), want (%q, %v, err=%v)", c.name, addr, enabled, err, c.want, c.enabled, c.wantErr)
		}
	}
}

func TestAllowlistFile(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	path := filepath.Join(dir, UnitsFile)

	a, err := LoadAllowlist(path)
	if err != nil || a.Len() != 0 || a.Allowed("sshd.service") {
		t.Fatalf("missing file: %v, len=%d", err, a.Len())
	}
	if err := os.WriteFile(path, []byte(`{"units":["sshd.service","docker.service"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err = LoadAllowlist(path)
	if err != nil || !a.Allowed("sshd.service") || a.Allowed("nginx.service") {
		t.Fatalf("valid file: %v", err)
	}
	for _, bad := range []string{`{"units":["../etc/passwd"]}`, `{"units":["a b.service"]}`, `{"units":[],"x":1}`, `nope`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadAllowlist(path); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := os.WriteFile(path, []byte(`{"units":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAllowlist(path); err == nil {
		t.Error("accepted a world-writable allowlist")
	}
}
