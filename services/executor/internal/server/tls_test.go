package server

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/tezmanian/orvo/services/executor/internal/pki"
)

// startServer runs the real handler with the real mTLS config on loopback.
func startServer(t *testing.T, pkiDir string) *httptest.Server {
	t.Helper()
	cfg, revoker, err := LoadTLSConfig(pkiDir)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(New(revoker, nil, nil))
	ts.TLS = cfg
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

func newPKI(t *testing.T) string {
	t.Helper()
	dir, err := pki.Init(t.TempDir(), pki.InitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func clientFor(t *testing.T, caDir, certDir string, withCert bool, maxVersion uint16) *http.Client {
	t.Helper()
	caPEM, err := os.ReadFile(filepath.Join(caDir, pki.CACertFile))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, MaxVersion: maxVersion}
	if withCert {
		cert, err := tls.LoadX509KeyPair(filepath.Join(certDir, pki.ClientCertFile), filepath.Join(certDir, pki.ClientKeyFile))
		if err != nil {
			t.Fatal(err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	tr := &http.Transport{TLSClientConfig: cfg}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

func get(c *http.Client, url string) (int, error) {
	resp, err := c.Get(url + "/health")
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

func TestValidClientCertificateAccepted(t *testing.T) {
	dir := newPKI(t)
	ts := startServer(t, dir)
	code, err := get(clientFor(t, dir, dir, true, tls.VersionTLS13), ts.URL)
	if err != nil || code != http.StatusOK {
		t.Fatalf("code=%d err=%v, want 200", code, err)
	}
}

func TestRequestWithoutClientCertificateRejected(t *testing.T) {
	dir := newPKI(t)
	ts := startServer(t, dir)
	if code, err := get(clientFor(t, dir, dir, false, tls.VersionTLS13), ts.URL); err == nil {
		t.Fatalf("request without client certificate succeeded with %d", code)
	}
}

func TestClientCertificateFromOtherCARejected(t *testing.T) {
	dir := newPKI(t)
	other := newPKI(t)
	ts := startServer(t, dir)
	if code, err := get(clientFor(t, dir, other, true, tls.VersionTLS13), ts.URL); err == nil {
		t.Fatalf("certificate from foreign CA accepted with %d", code)
	}
}

func TestTLS12ClientRejected(t *testing.T) {
	dir := newPKI(t)
	ts := startServer(t, dir)
	if code, err := get(clientFor(t, dir, dir, true, tls.VersionTLS12), ts.URL); err == nil {
		t.Fatalf("TLS 1.2 client accepted with %d", code)
	}
}

func TestRevokedClientCertificateRejectedAfterRotation(t *testing.T) {
	dir := newPKI(t)
	ts := startServer(t, dir)

	oldClient := clientFor(t, dir, dir, true, tls.VersionTLS13)
	if code, err := get(oldClient, ts.URL); err != nil || code != http.StatusOK {
		t.Fatalf("before rotation: code=%d err=%v", code, err)
	}

	// Keep a copy of the old certificate, then rotate without restarting.
	oldDir := t.TempDir()
	if err := pki.ExportClient(dir, oldDir); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.RotateClient(dir); err != nil {
		t.Fatal(err)
	}

	// The kept-alive connection is stopped by the per-request check ...
	if code, err := get(oldClient, ts.URL); err == nil && code != http.StatusForbidden {
		t.Fatalf("old cert on kept-alive connection: code=%d, want 403 or error", code)
	}
	// ... and a fresh handshake with the old certificate fails.
	if code, err := get(clientFor(t, dir, oldDir, true, tls.VersionTLS13), ts.URL); err == nil {
		t.Fatalf("revoked certificate accepted with %d", code)
	}
	// The new certificate works.
	if code, err := get(clientFor(t, dir, dir, true, tls.VersionTLS13), ts.URL); err != nil || code != http.StatusOK {
		t.Fatalf("new cert: code=%d err=%v", code, err)
	}
}

func TestDefectiveDenyListFailsClosed(t *testing.T) {
	dir := newPKI(t)
	ts := startServer(t, dir)
	if err := os.WriteFile(filepath.Join(dir, pki.RevokedFile), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, err := get(clientFor(t, dir, dir, true, tls.VersionTLS13), ts.URL); err == nil {
		t.Fatalf("request succeeded with %d despite defective deny list", code)
	}
}

func TestLoadTLSConfigRequiresPKIAndSafePermissions(t *testing.T) {
	if _, _, err := LoadTLSConfig(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing PKI accepted")
	}
	dir := newPKI(t)
	if err := os.Chmod(filepath.Join(dir, pki.CAKeyFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadTLSConfig(dir); err == nil {
		t.Error("world-readable CA key accepted")
	}
}
