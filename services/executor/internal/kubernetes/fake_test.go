package kubernetes

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// Markers that must never show up in errors or logs.
const (
	secretToken      = "tok-SECRETMARKER-0123456789"
	secretCertMarker = "CERTMARKER"
)

const namespacesJSON = `{
  "kind": "NamespaceList",
  "metadata": {"resourceVersion": "1"},
  "items": [
    {"metadata": {"name": "default", "creationTimestamp": "2026-01-02T03:04:05Z", "annotations": {"secret": "x"}}, "status": {"phase": "Active"}},
    {"metadata": {"name": "kube-system", "creationTimestamp": "2026-01-02T03:04:06Z"}, "status": {"phase": "Active"}}
  ]
}`

const deploymentsJSON = `{
  "items": [
    {"metadata": {"name": "web", "namespace": "default", "creationTimestamp": "2026-02-01T00:00:00Z"}, "spec": {"replicas": 3, "template": {"spec": {"containers": [{"env": [{"name": "PASSWORD", "value": "hunter2"}]}]}}}, "status": {"readyReplicas": 2}},
    {"metadata": {"name": "idle", "namespace": "default"}, "spec": {}, "status": {}}
  ]
}`

const statefulSetsJSON = `{
  "items": [
    {"metadata": {"name": "db", "namespace": "default"}, "spec": {"replicas": 1}, "status": {"readyReplicas": 1}}
  ]
}`

const daemonSetsJSON = `{
  "items": [
    {"metadata": {"name": "agent", "namespace": "default"}, "status": {"desiredNumberScheduled": 4, "numberReady": 3}}
  ]
}`

const podsJSON = `{
  "metadata": {"continue": "more"},
  "items": [
    {"metadata": {"name": "web-1", "namespace": "default", "creationTimestamp": "2026-02-01T00:00:00Z"}, "spec": {"nodeName": "node-a"}, "status": {"phase": "Running", "containerStatuses": [{"ready": true, "restartCount": 2}, {"ready": false, "restartCount": 1}]}},
    {"metadata": {"name": "web-2", "namespace": "default"}, "spec": {}, "status": {"phase": "Pending"}}
  ]
}`

// recorded is one request seen by the fake API server.
type recorded struct {
	Method string
	Path   string
	Query  string
	Auth   string
	Body   string
	CType  string
}

// fakeAPI is a fake Kubernetes API server (TLS, optional client certificate).
type fakeAPI struct {
	srv   *httptest.Server
	mu    sync.Mutex
	reqs  []recorded
	token string

	// override, if set, answers every request instead of the fixtures. Guarded
	// by mu.
	override http.HandlerFunc
}

func (f *fakeAPI) setOverride(h http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.override = h
}

func newFakeAPI(t *testing.T, token string, clientCert *x509.Certificate) *fakeAPI {
	t.Helper()
	f := &fakeAPI{token: token}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	if clientCert != nil {
		srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
		srv.TLS.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 || string(raw[0]) != string(clientCert.Raw) {
				return errors.New("unexpected client certificate")
			}
			return nil
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	f.srv = srv
	return f
}

func (f *fakeAPI) requests() []recorded {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recorded(nil), f.reqs...)
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	reqBody, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	f.reqs = append(f.reqs, recorded{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Auth: r.Header.Get("Authorization"), Body: string(reqBody), CType: r.Header.Get("Content-Type")})
	r.Body = io.NopCloser(bytes.NewReader(reqBody))
	override := f.override
	f.mu.Unlock()
	if override != nil {
		override(w, r)
		return
	}
	if f.token != "" && r.Header.Get("Authorization") != "Bearer "+f.token {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"bad token ` + f.token + `"}`))
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body := ""
	switch r.URL.Path {
	case "/api/v1/namespaces":
		body = namespacesJSON
	case "/apis/apps/v1/namespaces/default/deployments":
		body = deploymentsJSON
	case "/apis/apps/v1/namespaces/default/statefulsets":
		body = statefulSetsJSON
	case "/apis/apps/v1/namespaces/default/daemonsets":
		body = daemonSetsJSON
	case "/api/v1/namespaces/default/pods":
		body = podsJSON
	case "/api/v1/namespaces/secret-ns/pods":
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"forbidden for ` + secretToken + `"}`))
		return
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"not found"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(body))
}

// caPEM returns the PEM of the fake server certificate (the CA to trust).
func (f *fakeAPI) caPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw})
}

// newClientCert makes a self-signed client certificate and key (PEM).
func newClientCert(t *testing.T) (cert *x509.Certificate, certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: secretCertMarker},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return cert, certPEM, keyPEM
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// kubeconfigDoc builds a kubeconfig document as a map so tests can tweak it.
func kubeconfigDoc(server string, ca []byte, user map[string]any) map[string]any {
	cluster := map[string]any{"server": server}
	if ca != nil {
		cluster["certificate-authority-data"] = b64(ca)
	}
	return map[string]any{
		"apiVersion":      "v1",
		"kind":            "Config",
		"preferences":     map[string]any{},
		"current-context": "ctx",
		"clusters":        []any{map[string]any{"name": "c", "cluster": cluster}},
		"users":           []any{map[string]any{"name": "u", "user": user}},
		"contexts":        []any{map[string]any{"name": "ctx", "context": map[string]any{"cluster": "c", "user": "u"}}},
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// tokenClient returns a client for a fake API that authenticates by token.
func tokenClient(t *testing.T, opts ...Option) (*Client, *fakeAPI) {
	t.Helper()
	f := newFakeAPI(t, secretToken, nil)
	cfg, err := ParseKubeconfig(mustJSON(t, kubeconfigDoc(f.srv.URL, f.caPEM(), map[string]any{"token": secretToken})))
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(cfg, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c, f
}
