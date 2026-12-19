package proxmox

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/credstore"
)

// testSecret is the token the fake accepts. Tests assert it never leaks.
const testSecret = "orvo@pve!monitor=3f2b8c1e-9d4a-4b7e-8a61-5c0d2e7f9a10"

const testCredID = "px-token-1"

// fakeSecrets is an in-memory SecretSource.
type fakeSecrets struct {
	metas   []credstore.Meta
	secrets map[string][]byte
}

func newFakeSecrets(secret string) *fakeSecrets {
	return &fakeSecrets{
		metas:   []credstore.Meta{{ID: testCredID, Type: credstore.TypeProxmoxToken, Name: "test"}},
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

// fakeProxmox is a TLS Proxmox API. It checks the Authorization header, only
// serves GET for known paths and records every request.
type fakeProxmox struct {
	srv *httptest.Server

	mu       sync.Mutex
	requests []string // "METHOD URI"
	auths    []string
	override http.HandlerFunc
	fixtures map[string][]byte
	t        *testing.T
}

// powerPathRE matches the four power endpoints the fake accepts via POST.
var powerPathRE = regexp.MustCompile(`^/api2/json/nodes/[A-Za-z0-9-]+/(qemu|lxc)/[0-9]+/status/(start|shutdown|reboot|stop)$`)

const (
	taskStatusPath  = "/api2/json/nodes/pve1/tasks/UPID:pve1:000A1B2C:0123ABCD:67A1B2C3:qmstart:100:orvo@pve!power:/status"
	taskStatusPath2 = "/api2/json/nodes/pve2/tasks/UPID:pve1:000A1B2C:0123ABCD:67A1B2C3:qmstart:100:orvo@pve!power:/status"
	qemu100Status   = "/api2/json/nodes/pve1/qemu/100/status/current"
	lxc200Status    = "/api2/json/nodes/pve2/lxc/200/status/current"
)

// setFixture replaces the recorded response of a GET path.
func (f *fakeProxmox) setFixture(path, file string) {
	b := fixture(f.t, file)
	f.mu.Lock()
	f.fixtures[path] = b
	f.mu.Unlock()
}

// posts returns the recorded POST requests.
func (f *fakeProxmox) posts() []string {
	var out []string
	for _, r := range f.seen() {
		if strings.HasPrefix(r, "POST ") {
			out = append(out, r)
		}
	}
	return out
}

func newFakeProxmox(t *testing.T) *fakeProxmox {
	t.Helper()
	f := &fakeProxmox{fixtures: map[string][]byte{}, t: t}
	add := func(path, file string) { f.fixtures[path] = fixture(t, file) }
	add("/api2/json/cluster/status", "cluster_status.json")
	add("/api2/json/nodes", "nodes.json")
	add("/api2/json/cluster/resources", "resources_vm.json")
	add("/api2/json/nodes/pve1/qemu/100/status/current", "guest_status_qemu.json")
	add("/api2/json/nodes/pve2/lxc/200/status/current", "guest_status_lxc.json")
	add(taskStatusPath, "task_status_ok.json")
	add(taskStatusPath2, "task_status_ok.json")
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeProxmox) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	f.auths = append(f.auths, r.Header.Get("Authorization"))
	override := f.override
	f.mu.Unlock()
	if override != nil {
		override(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodPost && powerPathRE.MatchString(r.URL.Path) && r.URL.RawQuery == "" {
		if r.Header.Get("Authorization") != "PVEAPIToken="+testSecret {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write(rawBody(`{"data":null}`))
			return
		}
		_, _ = w.Write(fixture(f.t, "power_task_upid.json"))
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Authorization") != "PVEAPIToken="+testSecret {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write(rawBody(`{"data":null}`))
		return
	}
	f.mu.Lock()
	body, ok := f.fixtures[r.URL.Path]
	f.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write(rawBody(`{"data":null,"message":"no such thing secret-detail"}`))
		return
	}
	_, _ = w.Write(body)
}

func rawBody(s string) []byte { return []byte(s) }

func (f *fakeProxmox) setHandler(h http.HandlerFunc) {
	f.mu.Lock()
	f.override = h
	f.mu.Unlock()
}

func (f *fakeProxmox) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

func (f *fakeProxmox) authHeaders() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.auths...)
}

func (f *fakeProxmox) host() string { return f.srv.Listener.Addr().String() }

func (f *fakeProxmox) fingerprint() string {
	sum := sha256.Sum256(f.srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

// writeCA stores the fake server certificate as a PEM file and returns its path.
func (f *fakeProxmox) writeCA(t *testing.T) string {
	t.Helper()
	return writeCert(t, f.srv.Certificate().Raw)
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

// caCluster is a cluster config verifying the fake through its CA file.
func (f *fakeProxmox) caCluster(t *testing.T) Cluster {
	return Cluster{Name: "lab", Host: f.host(), CredentialID: testCredID, CACert: f.writeCA(t)}
}

func (f *fakeProxmox) pinCluster(fp string) Cluster {
	return Cluster{Name: "lab", Host: f.host(), CredentialID: testCredID, FingerprintSHA256: fp}
}

func (f *fakeProxmox) client(t *testing.T) *Client {
	t.Helper()
	c, err := NewClient(f.caCluster(t), newFakeSecrets(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	c.timeout = 2 * time.Second
	return c
}

func fileWith(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "f.pem")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// foreignCA writes a self-signed CA certificate that did not sign the fake
// server's certificate (httptest servers all share one built-in certificate,
// so another server cannot serve as the "other" CA).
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
