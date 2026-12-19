package unifi

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/tezmanian/orvo/services/executor/internal/credstore"
)

const (
	testAPIKey   = "k-API-SECRET-0123456789"
	testUser     = "orvo-ro"
	testPassword = "pw-SECRET-xyz"
	testCredID   = "unifi-main"
)

// fakeSecrets is an in-memory credential source.
type fakeSecrets struct {
	mu      sync.Mutex
	entries map[string]credstore.Meta
	secrets map[string][]byte
}

func newSecrets() *fakeSecrets {
	return &fakeSecrets{entries: map[string]credstore.Meta{}, secrets: map[string][]byte{}}
}

func (s *fakeSecrets) set(id, typ string, secret string) *fakeSecrets {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[id] = credstore.Meta{ID: id, Type: typ, Name: id}
	s.secrets[id] = []byte(secret)
	return s
}

func (s *fakeSecrets) List() []credstore.Meta {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []credstore.Meta
	for _, m := range s.entries {
		out = append(out, m)
	}
	return out
}

func (s *fakeSecrets) Decrypt(id string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.secrets[id]
	if !ok {
		return nil, credstore.ErrNotFound
	}
	return append([]byte(nil), b...), nil
}

func apiKeySecrets() *fakeSecrets {
	return newSecrets().set(testCredID, credstore.TypeUnifiLogin, fmt.Sprintf(`{"apiKey":%q}`, testAPIKey))
}

func loginSecrets() *fakeSecrets {
	return newSecrets().set(testCredID, credstore.TypeUnifiLogin, fmt.Sprintf(`{"username":%q,"password":%q}`, testUser, testPassword))
}

// restartRecord is one authorised restart POST the fake accepted.
type restartRecord struct {
	Path   string
	Body   string
	CSRF   string
	APIKey string
}

// fakeController is a TLS UniFi controller. It records every request so tests
// can prove which methods and paths arrive.
type fakeController struct {
	srv     *httptest.Server
	variant string
	prefix  string
	loginP  string

	mu       sync.Mutex
	requests []string // "METHOD path"
	apiKeys  []string // X-API-KEY values seen
	logins   int
	session  string // valid session cookie value ("" = none)
	restarts []restartRecord
	override http.HandlerFunc
}

func newFakeController(t *testing.T, variant string) *fakeController {
	t.Helper()
	f := &fakeController{variant: variant, prefix: "/proxy/network", loginP: "/api/auth/login"}
	if variant == VariantClassic {
		f.prefix, f.loginP = "", "/api/login"
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeController) setOverride(h http.HandlerFunc) {
	f.mu.Lock()
	f.override = h
	f.mu.Unlock()
}

func (f *fakeController) expireSession() {
	f.mu.Lock()
	f.session = ""
	f.mu.Unlock()
}

func (f *fakeController) recorded() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

func (f *fakeController) loginCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logins
}

func (f *fakeController) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	if k := r.Header.Get("X-API-KEY"); k != "" {
		f.apiKeys = append(f.apiKeys, k)
	}
	override := f.override
	f.mu.Unlock()
	if override != nil {
		override(w, r)
		return
	}
	f.handle(w, r)
}

func (f *fakeController) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if strings.HasSuffix(r.URL.Path, "/cmd/devmgr") {
			f.handleRestart(w, r)
			return
		}
		f.handleLogin(w, r)
		return
	}
	if !f.authorised(r) {
		http.Error(w, "unauthorised", http.StatusUnauthorized)
		return
	}
	body := ""
	switch strings.TrimPrefix(r.URL.Path, f.prefix) {
	case "/api/self/sites":
		body = "sites.json"
	case "/api/s/default/stat/device":
		body = "devices.json"
	case "/api/s/default/stat/sta":
		body = "clients.json"
	default:
		http.NotFound(w, r)
		return
	}
	if f.variant == VariantUniFiOS && !strings.HasPrefix(r.URL.Path, "/proxy/network/") {
		http.NotFound(w, r)
		return
	}
	if f.variant == VariantClassic && strings.HasPrefix(r.URL.Path, "/proxy/") {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(mustRead(body))
}

func mustRead(name string) []byte {
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		panic(err)
	}
	return b
}

// authorised accepts the API key, or a valid session cookie plus CSRF token.
func (f *fakeController) authorised(r *http.Request) bool {
	if k := r.Header.Get("X-API-KEY"); k != "" {
		return k == testAPIKey
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	ck, err := r.Cookie("TOKEN")
	if err != nil || f.session == "" || ck.Value != f.session {
		return false
	}
	return r.Header.Get("X-CSRF-Token") == "csrf-"+f.session
}

// restartCount is the number of restart POSTs the fake accepted.
func (f *fakeController) restartCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.restarts)
}

func (f *fakeController) restartRecords() []restartRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]restartRecord(nil), f.restarts...)
}

// handleRestart accepts POST <prefix>/api/s/{site}/cmd/devmgr with the fixed
// body {"cmd":"restart","mac":"..."} after the same authentication as reads.
func (f *fakeController) handleRestart(w http.ResponseWriter, r *http.Request) {
	if !f.authorised(r) {
		http.Error(w, "unauthorised", http.StatusUnauthorized)
		return
	}
	p := strings.TrimPrefix(r.URL.Path, f.prefix)
	if f.variant == VariantUniFiOS && p == r.URL.Path {
		http.NotFound(w, r)
		return
	}
	if !strings.HasPrefix(p, "/api/s/") || strings.Count(p, "/") != 5 || r.Header.Get("Content-Type") != "application/json" {
		http.NotFound(w, r)
		return
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var in struct{ Cmd, MAC string }
	if dec.Decode(&in) != nil || in.Cmd != "restart" || in.MAC == "" {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.restarts = append(f.restarts, restartRecord{Path: r.URL.Path, Body: string(raw), CSRF: r.Header.Get("X-CSRF-Token"), APIKey: r.Header.Get("X-API-KEY")})
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
}

func (f *fakeController) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in struct{ Username, Password string }
	if r.URL.Path != f.loginP || json.NewDecoder(r.Body).Decode(&in) != nil ||
		in.Username != testUser || in.Password != testPassword {
		http.Error(w, "bad login", http.StatusForbidden)
		return
	}
	f.mu.Lock()
	f.logins++
	f.session = fmt.Sprintf("sess-%d", f.logins)
	sess := f.session
	f.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: sess, Path: "/", Secure: true, HttpOnly: true})
	w.Header().Set("X-CSRF-Token", "csrf-"+sess)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{}`))
}

func (f *fakeController) pin() string {
	sum := sha256.Sum256(f.srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func (f *fakeController) writeCA(t *testing.T) string {
	t.Helper()
	return writeCert(t, f.srv.Certificate())
}

func writeCert(t *testing.T, c *x509.Certificate) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// endpoint returns a pin-mode endpoint for the fake.
func (f *fakeController) endpoint() Endpoint {
	ep := Endpoint{Name: "main", URL: f.srv.URL, Credential: testCredID, Variant: f.variant}
	ep.FingerprintSHA256 = f.pin()
	return ep
}

func (f *fakeController) client(t *testing.T, s Secrets) *Client {
	t.Helper()
	c, err := NewClient(f.endpoint(), s)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
