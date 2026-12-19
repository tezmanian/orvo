package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/pki"
)

// issueAgentCert returns a valid agent certificate (signed by the PKI's CA)
// together with its parsed form.
func issueAgentCert(t *testing.T, pkiDir string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	signer, err := pki.LoadSigner(pkiDir)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := pki.NewAgentID()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, cert, err := signer.IssueAgent(&key.PublicKey, id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	return tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key}, cert
}

func TestAgentCertificateRejectedOnAPIListener(t *testing.T) {
	dir := newPKI(t)
	ts := startServer(t, dir)
	agentCert, _ := issueAgentCert(t, dir)

	caPEM, err := os.ReadFile(filepath.Join(dir, pki.CACertFile))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	tr := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs:      pool,
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{agentCert},
	}}
	t.Cleanup(tr.CloseIdleConnections)
	if code, err := get(&http.Client{Transport: tr}, ts.URL); err == nil {
		t.Fatalf("agent certificate accepted on the API listener (status %d)", code)
	}

	// The API client certificate still works on the same listener.
	if code, err := get(clientFor(t, dir, dir, true, tls.VersionTLS13), ts.URL); err != nil || code != http.StatusOK {
		t.Fatalf("API client: code=%d err=%v", code, err)
	}
}

func TestMiddlewareRejectsAgentIdentity(t *testing.T) {
	dir := newPKI(t)
	_, revoker, err := LoadTLSConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, agentCert := issueAgentCert(t, dir)

	called := false
	h := identityMiddleware(revoker, nil, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{agentCert}}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if called || rec.Code != http.StatusForbidden {
		t.Fatalf("called=%v code=%d, want handler not called and 403", called, rec.Code)
	}
}
