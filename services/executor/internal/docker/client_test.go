package docker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

func writeSelfSigned(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "orvo-test-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, "client.crt")
	keyPath = filepath.Join(dir, "client.key")
	writePEM(t, certPath, "CERTIFICATE", der)
	writePEM(t, keyPath, "EC PRIVATE KEY", keyDER)
	return certPath, keyPath
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTCPWithMutualTLS(t *testing.T) {
	var peers atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) == 1 {
			peers.Add(1)
		}
		engineHandler(w, r)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	defer srv.Close()

	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	writePEM(t, caPath, "CERTIFICATE", srv.Certificate().Raw)
	certPath, keyPath := writeSelfSigned(t, dir)

	c, err := NewClient(Endpoint{Name: "remote", Host: srv.Listener.Addr().String(), CACert: caPath, ClientCert: certPath, ClientKey: keyPath})
	if err != nil {
		t.Fatal(err)
	}
	info, err := c.HostInfo(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "nas" || peers.Load() != 1 {
		t.Fatalf("info = %+v, client certs seen = %d", info, peers.Load())
	}
}

func TestTCPRejectsUntrustedServerCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(engineHandler))
	defer srv.Close()

	dir := t.TempDir()
	certPath, keyPath := writeSelfSigned(t, dir)
	// The CA file does not contain the server certificate.
	c, err := NewClient(Endpoint{Name: "remote", Host: srv.Listener.Addr().String(), CACert: certPath, ClientCert: certPath, ClientKey: keyPath})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.HostInfo(t.Context())
	wantCode(t, err, action.CodeUpstreamUnavailable)
}

func TestNewClientTLSFileErrors(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeSelfSigned(t, dir)
	bad := filepath.Join(dir, "bad.crt")
	if err := os.WriteFile(bad, []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []Endpoint{
		{Name: "a", Host: "127.0.0.1:2376", CACert: filepath.Join(dir, "missing"), ClientCert: certPath, ClientKey: keyPath},
		{Name: "b", Host: "127.0.0.1:2376", CACert: bad, ClientCert: certPath, ClientKey: keyPath},
		{Name: "c", Host: "127.0.0.1:2376", CACert: certPath, ClientCert: bad, ClientKey: keyPath},
	}
	for _, ep := range cases {
		if _, err := NewClient(ep); err == nil {
			t.Errorf("endpoint %s: expected error", ep.Name)
		}
	}
}
