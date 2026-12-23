package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/agent/internal/actions"
	"github.com/tezmanian/orvo/services/agent/internal/state"
)

const (
	testAgent = "00112233445566778899aabbccddeeff"
	testJob   = "0123456789abcdef0123456789abcdef"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (c *testCA) issue(t *testing.T, tmpl *x509.Certificate) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return key, der
}

func (c *testCA) material(t *testing.T) *state.Material {
	t.Helper()
	key, der := c.issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "orvo-agent-" + testAgent},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{{Scheme: "urn", Opaque: "orvo:agent:" + testAgent}},
	})
	return &state.Material{
		Key:     key,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		CAPEM:   c.pem,
		AgentID: testAgent,
	}
}

// listener is a fake agent listener: TLS 1.3, client certificate required.
type listener struct {
	srv *httptest.Server

	mu      sync.Mutex
	polls   int
	results [][]byte
	// onPoll decides the answer to the n-th poll (1-based).
	onPoll func(n int, w http.ResponseWriter, r *http.Request)
	// onResult is called after a result was stored.
	onResult func()
	// resultStatus is the status of result posts (default 204).
	resultStatus int
}

func newListener(t *testing.T, serverCA, clientCA *testCA, adjust func(*tls.Config)) *listener {
	t.Helper()
	l := &listener{}
	leafKey, der := serverCA.issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "executor"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	})
	pool := x509.NewCertPool()
	pool.AddCert(clientCA.cert)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /agent/v1/jobs", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.PeerCertificates) != 1 {
			http.Error(w, "bad tls", http.StatusBadRequest)
			return
		}
		l.mu.Lock()
		l.polls++
		n := l.polls
		l.mu.Unlock()
		l.onPoll(n, w, r)
	})
	mux.HandleFunc("POST /agent/v1/jobs/{id}/result", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		l.mu.Lock()
		l.results = append(l.results, body)
		cb := l.onResult
		status := http.StatusNoContent
		if l.resultStatus != 0 {
			status = l.resultStatus
		}
		l.mu.Unlock()
		w.WriteHeader(status)
		if cb != nil {
			cb()
		}
	})
	l.srv = httptest.NewUnstartedServer(mux)
	l.srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: leafKey}},
	}
	if adjust != nil {
		adjust(l.srv.TLS)
	}
	l.srv.StartTLS()
	t.Cleanup(l.srv.Close)
	return l
}

func (l *listener) pollCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.polls
}

type fakeActions struct {
	mu    sync.Mutex
	calls []string
	res   actions.Result
}

func (f *fakeActions) Execute(_ context.Context, action string, _ json.RawMessage) actions.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, action)
	return f.res
}

func (f *fakeActions) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func jobJSON(id, action string) string {
	return `{"id":"` + id + `","action":"` + action + `","params":{}}`
}

func writeJob(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(body))
}

func runWithTimeout(t *testing.T, c Config) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, c) }()
	select {
	case err := <-done:
		return err
	case <-time.After(15 * time.Second):
		t.Fatal("Run did not return")
		return nil
	}
}

func TestPollNoContentThenJobThenResult(t *testing.T) {
	ca := newTestCA(t)
	l := newListener(t, ca, ca, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l.onPoll = func(n int, w http.ResponseWriter, _ *http.Request) {
		switch n {
		case 1:
			w.WriteHeader(http.StatusNoContent)
		case 2:
			writeJob(w, jobJSON(testJob, actions.ActionSystemInfo))
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}
	l.onResult = cancel
	fa := &fakeActions{res: actions.Result{OK: true, Data: json.RawMessage(`{"os":"x"}`)}}
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{ExecutorURL: l.srv.URL, Material: ca.material(t), Actions: fa})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout")
	}
	if got := fa.callList(); !reflect.DeepEqual(got, []string{actions.ActionSystemInfo}) {
		t.Errorf("calls %v", got)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.results) != 1 || string(l.results[0]) != `{"ok":true,"data":{"os":"x"}}` {
		t.Errorf("results %q", l.results)
	}
	if l.polls < 2 {
		t.Errorf("polls %d", l.polls)
	}
}

func TestForbiddenEndsTheLoop(t *testing.T) {
	ca := newTestCA(t)
	l := newListener(t, ca, ca, nil)
	l.onPoll = func(_ int, w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "certificate rejected", http.StatusForbidden)
	}
	sleeps := 0
	err := runWithTimeout(t, Config{
		ExecutorURL: l.srv.URL,
		Material:    ca.material(t),
		Actions:     &fakeActions{},
		Sleep: func(context.Context, time.Duration) error {
			sleeps++
			return nil
		},
	})
	if err != ErrRevoked {
		t.Fatalf("got %v", err)
	}
	if l.pollCount() != 1 || sleeps != 0 {
		t.Errorf("polls %d sleeps %d", l.pollCount(), sleeps)
	}
}

func TestBackoffGrowsAndResets(t *testing.T) {
	ca := newTestCA(t)
	l := newListener(t, ca, ca, nil)
	l.onPoll = func(n int, w http.ResponseWriter, _ *http.Request) {
		if n == 3 {
			w.WriteHeader(http.StatusNoContent) // success resets the backoff
			return
		}
		http.Error(w, "boom", http.StatusInternalServerError)
	}
	var slept []time.Duration
	err := runWithTimeout(t, Config{
		ExecutorURL: l.srv.URL,
		Material:    ca.material(t),
		Actions:     &fakeActions{},
		Jitter:      func() float64 { return 1 },
		Sleep: func(ctx context.Context, d time.Duration) error {
			slept = append(slept, d)
			if len(slept) == 3 {
				return context.Canceled
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// polls 1,2 fail (1 s, 2 s), poll 3 succeeds, poll 4 fails (1 s again).
	want := []time.Duration{time.Second, 2 * time.Second, time.Second}
	if !reflect.DeepEqual(slept, want) {
		t.Errorf("slept %v want %v", slept, want)
	}
}

func TestBackoffSequence(t *testing.T) {
	b := &backoff{jitter: func() float64 { return 1 }}
	var got []time.Duration
	for i := 0; i < 9; i++ {
		got = append(got, b.next())
	}
	s := time.Second
	want := []time.Duration{s, 2 * s, 4 * s, 8 * s, 16 * s, 32 * s, 60 * s, 60 * s, 60 * s}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	b.reset()
	if d := b.next(); d != s {
		t.Errorf("after reset %v", d)
	}
	low := &backoff{jitter: func() float64 { return 0 }}
	if d := low.next(); d != s/2 {
		t.Errorf("min jitter %v", d)
	}
	for i := 0; i < 100; i++ {
		low.next()
	}
	if d := low.next(); d > 60*s || d < 30*s {
		t.Errorf("capped backoff out of range: %v", d)
	}
}

func TestContextCancelEndsLongPoll(t *testing.T) {
	ca := newTestCA(t)
	l := newListener(t, ca, ca, nil)
	started := make(chan struct{}, 1)
	l.onPoll = func(_ int, _ http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{ExecutorURL: l.srv.URL, Material: ca.material(t), Actions: &fakeActions{}})
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("poll never started")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop after cancel")
	}
}

func TestInvalidJobsAreNotExecuted(t *testing.T) {
	ca := newTestCA(t)
	l := newListener(t, ca, ca, nil)
	bodies := []string{
		jobJSON("../../x", "host.system.info"),
		jobJSON("ABCDEF0123456789abcdef0123456789", "host.system.info"),
		jobJSON("short", "host.system.info"),
		`{"id":"` + testJob + `","action":"host.system.info","params":{},"extra":1}`,
		`not json`,
		jobJSON(testJob, "host.system.info") + `{}`,
	}
	l.onPoll = func(n int, w http.ResponseWriter, _ *http.Request) {
		writeJob(w, bodies[(n-1)%len(bodies)])
	}
	fa := &fakeActions{}
	count := 0
	err := runWithTimeout(t, Config{
		ExecutorURL: l.srv.URL,
		Material:    ca.material(t),
		Actions:     fa,
		Sleep: func(context.Context, time.Duration) error {
			count++
			if count == len(bodies) {
				return context.Canceled
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls := fa.callList(); len(calls) != 0 {
		t.Errorf("invalid jobs executed: %v", calls)
	}
}

func TestOversizedResultIsReplaced(t *testing.T) {
	payload := make([]byte, 0, 80<<10)
	payload = append(payload, `{"x":"`...)
	for len(payload) < 70<<10 {
		payload = append(payload, 'a')
	}
	payload = append(payload, `"}`...)
	ca := newTestCA(t)
	l := newListener(t, ca, ca, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l.onPoll = func(n int, w http.ResponseWriter, _ *http.Request) {
		if n == 1 {
			writeJob(w, jobJSON(testJob, actions.ActionSystemInfo))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
	l.onResult = cancel
	fa := &fakeActions{res: actions.Result{OK: true, Data: payload}}
	if err := Run(ctx, Config{ExecutorURL: l.srv.URL, Material: ca.material(t), Actions: fa}); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.results) != 1 || len(l.results[0]) > maxResultBytes {
		t.Errorf("oversized result sent: %d results", len(l.results))
	}
}

func TestRejectsTLS12Server(t *testing.T) {
	ca := newTestCA(t)
	l := newListener(t, ca, ca, func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS12
		c.MaxVersion = tls.VersionTLS12
	})
	l.onPoll = func(_ int, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	count := 0
	err := runWithTimeout(t, Config{
		ExecutorURL: l.srv.URL,
		Material:    ca.material(t),
		Actions:     &fakeActions{},
		Sleep: func(context.Context, time.Duration) error {
			count++
			if count == 2 {
				return context.Canceled
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if l.pollCount() != 0 || count == 0 {
		t.Errorf("polls %d, backoffs %d", l.pollCount(), count)
	}
}

func TestRejectsServerWithForeignCA(t *testing.T) {
	genuine := newTestCA(t)
	evil := newTestCA(t)
	// The server certificate is valid for 127.0.0.1 but issued by another CA.
	l := newListener(t, evil, genuine, nil)
	l.onPoll = func(_ int, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	count := 0
	err := runWithTimeout(t, Config{
		ExecutorURL: l.srv.URL,
		Material:    genuine.material(t),
		Actions:     &fakeActions{},
		Sleep: func(context.Context, time.Duration) error {
			count++
			return context.Canceled
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if l.pollCount() != 0 || count != 1 {
		t.Errorf("polls %d, backoffs %d", l.pollCount(), count)
	}
}

func TestRunValidatesConfig(t *testing.T) {
	ca := newTestCA(t)
	if err := Run(context.Background(), Config{ExecutorURL: "http://127.0.0.1:1", Material: ca.material(t), Actions: &fakeActions{}}); err == nil {
		t.Error("http URL accepted")
	}
	if err := Run(context.Background(), Config{ExecutorURL: "https://127.0.0.1:1", Actions: &fakeActions{}}); err == nil {
		t.Error("missing material accepted")
	}
}

// A result with a one-time secret (wireguard.peer.add) is posted at most once:
// when the post fails it is dropped, not retried, and never logged.
func TestSecretResultIsNotRetriedOrLogged(t *testing.T) {
	const secret = "SECRET-PRIVATE-KEY"
	ca := newTestCA(t)
	l := newListener(t, ca, ca, nil)
	l.resultStatus = http.StatusInternalServerError
	l.onPoll = func(n int, w http.ResponseWriter, _ *http.Request) {
		if n == 1 {
			writeJob(w, jobJSON(testJob, actions.ActionWireGuardPeerAdd))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logs bytes.Buffer
	fa := &fakeActions{res: actions.Result{OK: true, Data: json.RawMessage(`{"privateKey":"` + secret + `"}`)}}
	err := Run(ctx, Config{
		ExecutorURL: l.srv.URL, Material: ca.material(t), Actions: fa,
		Logger: slog.New(slog.NewTextHandler(&logs, nil)),
		Sleep:  func(context.Context, time.Duration) error { cancel(); return errors.New("stop") },
	})
	if err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.results) != 1 {
		t.Errorf("result posted %d times, want exactly once", len(l.results))
	}
	if strings.Contains(logs.String(), secret) {
		t.Error("secret found in the agent log")
	}
	if got := fa.callList(); len(got) != 1 {
		t.Errorf("job executed %d times", len(got))
	}
}
