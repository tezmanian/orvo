package dococd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/credstore"
)

// testSecret is the API key the fake accepts. Tests assert it never leaks.
const testSecret = "dcd_SENTINEL-7f3a91c2e8b44d05"

const testCredID = "doco-key-1"

// Run ids (doco-cd job ids) used by the fixtures.
const (
	runID1 = "11111111-1111-4111-8111-111111111111"
	runID2 = "22222222-2222-4222-8222-222222222222"
	runID3 = "33333333-3333-4333-8333-333333333333"
)

// fakeSecrets is an in-memory SecretSource.
type fakeSecrets struct {
	metas   []credstore.Meta
	secrets map[string][]byte
}

func newFakeSecrets(secret string) *fakeSecrets {
	return &fakeSecrets{
		metas:   []credstore.Meta{{ID: testCredID, Type: credstore.TypeDocoCDAPIKey, Name: "test"}},
		secrets: map[string][]byte{testCredID: []byte(secret)},
	}
}

func (f *fakeSecrets) List() []credstore.Meta { return f.metas }

func (f *fakeSecrets) Decrypt(id string) ([]byte, error) {
	s, ok := f.secrets[id]
	if !ok {
		return nil, credstore.ErrNotFound
	}
	return append([]byte(nil), s...), nil
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeDoco is a TLS doco-cd API. It checks the x-api-key header, only serves
// GET for known paths and the six POST routes and records every request.
type fakeDoco struct {
	srv *httptest.Server

	mu           sync.Mutex
	requests     []string // "METHOD URI"
	keys         []string
	override     http.HandlerFunc
	fixtures     map[string][]byte
	bodies       []string // POST bodies
	contentTypes []string
	t            *testing.T
}

func newFakeDoco(t *testing.T) *fakeDoco {
	t.Helper()
	f := &fakeDoco{fixtures: map[string][]byte{}, t: t}
	f.fixtures["/v1/health"] = fixture(t, "health.json")
	f.fixtures["/v1/api/runs"] = fixture(t, "runs.json")
	f.fixtures["/v1/api/run/11111111-1111-4111-8111-111111111111"] = fixture(t, "run.json")
	f.fixtures["/v1/api/projects"] = fixture(t, "projects.json")
	f.fixtures["/v1/api/project/web"] = fixture(t, "project.json")
	f.fixtures["/v1/api/jobs"] = fixture(t, "jobs.json")
	f.fixtures["/v1/api/sync-windows"] = fixture(t, "syncwindows.json")
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeDoco) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	f.keys = append(f.keys, r.Header.Get("x-api-key"))
	override := f.override
	f.mu.Unlock()
	if override != nil {
		override(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodPost {
		f.servePost(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("x-api-key") != testSecret {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"bad key upstream-detail"}`))
		return
	}
	f.mu.Lock()
	body, ok := f.fixtures[r.URL.Path]
	f.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"no such thing upstream-detail"}`))
		return
	}
	_, _ = w.Write(body)
}

// servePost answers the six write routes. It checks the key like GET does
// and records the body and Content-Type for the tests.
func (f *fakeDoco) servePost(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	f.mu.Lock()
	f.bodies = append(f.bodies, string(data))
	f.contentTypes = append(f.contentTypes, r.Header.Get("Content-Type"))
	f.mu.Unlock()
	if r.Header.Get("x-api-key") != testSecret {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"bad key upstream-detail"}`))
		return
	}
	p := r.URL.Path
	switch {
	case p == "/v1/api/poll/run", strings.HasPrefix(p, "/v1/api/job/") && strings.HasSuffix(p, "/run"):
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"content":"accepted","job_id":"` + runID1 + `"}`))
	case strings.HasPrefix(p, "/v1/api/project/"):
		_, _ = w.Write([]byte(`{"content":"ok","job_id":"` + runID2 + `"}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeDoco) postBodies() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.bodies...)
}

func (f *fakeDoco) postContentTypes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.contentTypes...)
}

func (f *fakeDoco) setHandler(h http.HandlerFunc) {
	f.mu.Lock()
	f.override = h
	f.mu.Unlock()
}

func (f *fakeDoco) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

func (f *fakeDoco) apiKeys() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.keys...)
}

func (f *fakeDoco) url() string { return f.srv.URL }

func (f *fakeDoco) fingerprint() string {
	sum := sha256.Sum256(f.srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func writeCert(t *testing.T, der []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func (f *fakeDoco) caEndpoint(t *testing.T) Endpoint {
	ep := Endpoint{Name: "main", URL: f.url(), CredentialID: testCredID, DockerContexts: []string{"prod", "lab"}}
	ep.CACert = writeCert(t, f.srv.Certificate().Raw)
	return ep
}

func (f *fakeDoco) pinEndpoint(fp string) Endpoint {
	return Endpoint{Name: "main", URL: f.url(), CredentialID: testCredID, FingerprintSHA256: fp, DockerContexts: []string{"prod", "lab"}}
}

func (f *fakeDoco) client(t *testing.T) *Client {
	t.Helper()
	c, err := NewClient(f.caEndpoint(t), newFakeSecrets(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	c.timeout = 2 * time.Second
	return c
}
