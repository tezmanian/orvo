package agentreg

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/pki"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Now().Truncate(time.Second)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func skipOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes")
	}
}

// newRegistry creates a PKI and an open registry in a fresh data directory.
func newRegistry(t *testing.T, clock *fakeClock) (*Registry, string) {
	t.Helper()
	dataDir := t.TempDir()
	if _, err := pki.Init(dataDir, pki.InitOptions{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now
	if clock != nil {
		now = clock.Now
	}
	reg, err := Open(dataDir, now)
	if err != nil {
		t.Fatal(err)
	}
	return reg, dataDir
}

func newCSR(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Subject and SAN try to claim the API identity; the executor ignores them.
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: pki.APIClientName},
		DNSNames: []string{pki.APIClientName},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, der
}

func csrPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// enrolAgent creates a token and enrols a new agent.
func enrolAgent(t *testing.T, reg *Registry, name string) (*Enrolment, tls.Certificate) {
	t.Helper()
	token, _, err := reg.CreateToken(name)
	if err != nil {
		t.Fatal(err)
	}
	key, der := newCSR(t)
	res, err := reg.Enrol(token, der)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(res.CertPEM)
	if block == nil {
		t.Fatal("no certificate in enrolment result")
	}
	return res, tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key}
}

func TestTokenIsSingleUse(t *testing.T) {
	reg, _ := newRegistry(t, nil)
	token, _, err := reg.CreateToken("host-a")
	if err != nil {
		t.Fatal(err)
	}
	_, der := newCSR(t)
	res, err := reg.Enrol(token, der)
	if err != nil {
		t.Fatalf("first use: %v", err)
	}
	if !pki.ValidAgentID(res.AgentID) {
		t.Errorf("agent ID %q", res.AgentID)
	}
	if _, err := reg.Enrol(token, der); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("second use: err = %v, want ErrInvalidToken", err)
	}
	if agents, _ := reg.List(); len(agents) != 1 {
		t.Errorf("agents = %d, want 1", len(agents))
	}
}

func TestTokenExpiresAfterFifteenMinutes(t *testing.T) {
	clock := newClock()
	reg, _ := newRegistry(t, clock)
	_, der := newCSR(t)

	token, exp, err := reg.CreateToken("host-a")
	if err != nil {
		t.Fatal(err)
	}
	if want := clock.Now().Add(15 * time.Minute); !exp.Equal(want) {
		t.Errorf("expiry = %v, want %v", exp, want)
	}
	clock.Advance(15*time.Minute - time.Second)
	// Still valid one second before the end, so use a second token for the
	// boundary and expire this one for real.
	if _, err := reg.Enrol(token, der); err != nil {
		t.Fatalf("token one second before expiry rejected: %v", err)
	}

	token2, _, err := reg.CreateToken("host-b")
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(15 * time.Minute)
	if _, err := reg.Enrol(token2, der); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("token at exactly 15 minutes: err = %v, want ErrInvalidToken", err)
	}
}

func TestAllTokenFailuresShareOneError(t *testing.T) {
	clock := newClock()
	reg, _ := newRegistry(t, clock)
	_, der := newCSR(t)

	used, _, _ := reg.CreateToken("used")
	if _, err := reg.Enrol(used, der); err != nil {
		t.Fatal(err)
	}
	expired, _, _ := reg.CreateToken("expired")
	clock.Advance(TokenTTL + time.Minute)
	valid, _, _ := reg.CreateToken("valid")

	// A token that is one character off a real one.
	wrong := valid[:len(valid)-1] + "A"
	if wrong == valid {
		wrong = valid[:len(valid)-1] + "B"
	}
	var msgs []string
	for name, tok := range map[string]string{
		"used": used, "expired": expired, "wrong": wrong, "unknown": "does-not-exist", "empty": "",
		"huge": strings.Repeat("x", 5000),
	} {
		_, err := reg.Enrol(tok, der)
		if !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("%s: err = %v, want ErrInvalidToken", name, err)
		}
		msgs = append(msgs, err.Error())
	}
	for _, m := range msgs {
		if m != msgs[0] {
			t.Fatalf("error messages differ: %q vs %q", m, msgs[0])
		}
	}
}

func TestRegistryStoresOnlyTokenHash(t *testing.T) {
	reg, dataDir := newRegistry(t, nil)
	token, _, err := reg.CreateToken("host-a")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dataDir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), token) {
		t.Fatal("plaintext token found in the registry file")
	}
	if !strings.Contains(string(raw), hashToken(token)) {
		t.Fatal("token hash missing from the registry file")
	}
	if len(token) < 43 { // 32 bytes, base64url without padding
		t.Errorf("token too short: %d chars", len(token))
	}
}

func TestOpenTokenLimit(t *testing.T) {
	clock := newClock()
	reg, _ := newRegistry(t, clock)
	for i := 0; i < MaxOpenTokens; i++ {
		if _, _, err := reg.CreateToken("host"); err != nil {
			t.Fatalf("token %d: %v", i, err)
		}
	}
	if _, _, err := reg.CreateToken("host"); !errors.Is(err, ErrTooManyTokens) {
		t.Fatalf("err = %v, want ErrTooManyTokens", err)
	}
	// Expired tokens no longer count.
	clock.Advance(TokenTTL)
	if _, _, err := reg.CreateToken("host"); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
}

func TestInvalidTokenName(t *testing.T) {
	reg, _ := newRegistry(t, nil)
	for _, name := range []string{"", "-x", "a b", "a/b", strings.Repeat("a", 64)} {
		if _, _, err := reg.CreateToken(name); !errors.Is(err, ErrInvalidName) {
			t.Errorf("name %q: err = %v, want ErrInvalidName", name, err)
		}
	}
}

func TestConsumptionFailsClosedOnWriteError(t *testing.T) {
	reg, _ := newRegistry(t, nil)
	token, _, err := reg.CreateToken("host-a")
	if err != nil {
		t.Fatal(err)
	}
	reg.persist = func(string, []byte) error { return errors.New("disk full") }
	_, der := newCSR(t)
	res, err := reg.Enrol(token, der)
	if err == nil || res != nil {
		t.Fatalf("enrolment succeeded although the token could not be consumed: %v", err)
	}
	if errors.Is(err, ErrInvalidToken) {
		t.Fatal("write failure must not look like a token failure")
	}
	if agents, _ := reg.List(); len(agents) != 0 {
		t.Fatalf("agents = %d, want 0", len(agents))
	}
}

func TestEnrolIssuesAgentIdentity(t *testing.T) {
	reg, _ := newRegistry(t, nil)
	res, tlsCert := enrolAgent(t, reg, "host-a")
	cert, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	id, ok := pki.AgentID(cert)
	if !ok || id != res.AgentID {
		t.Fatalf("AgentID = %q, %v, want %q", id, ok, res.AgentID)
	}
	if len(cert.DNSNames) != 0 || cert.Subject.CommonName == pki.APIClientName {
		t.Errorf("CSR content leaked into the certificate: CN=%q DNS=%v", cert.Subject.CommonName, cert.DNSNames)
	}
	if got, err := reg.Authenticate(cert); err != nil || got != id {
		t.Fatalf("Authenticate = %q, %v", got, err)
	}
	if !strings.Contains(string(res.CAPEM), "BEGIN CERTIFICATE") {
		t.Error("CA certificate missing")
	}
}

func TestInvalidCSRKeepsToken(t *testing.T) {
	reg, _ := newRegistry(t, nil)
	token, _, err := reg.CreateToken("host-a")
	if err != nil {
		t.Fatal(err)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, p384)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Enrol(token, der); !errors.Is(err, ErrInvalidCSR) {
		t.Fatalf("P-384 CSR: err = %v, want ErrInvalidCSR", err)
	}
	if _, err := reg.Enrol(token, []byte("garbage")); !errors.Is(err, ErrInvalidCSR) {
		t.Fatalf("garbage CSR: err = %v, want ErrInvalidCSR", err)
	}
	// A broken request does not burn the token.
	_, good := newCSR(t)
	if _, err := reg.Enrol(token, good); err != nil {
		t.Fatalf("valid CSR after invalid ones: %v", err)
	}
}

func TestRegistryFileModeAndReload(t *testing.T) {
	skipOnWindows(t)
	reg, dataDir := newRegistry(t, nil)
	res, _ := enrolAgent(t, reg, "host-a")
	path := filepath.Join(dataDir, FileName)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %04o, want 0600", info.Mode().Perm())
	}
	// No temporary files are left behind by the atomic write.
	entries, _ := os.ReadDir(dataDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("leftover temporary file %s", e.Name())
		}
	}

	again, err := Open(dataDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, ok := again.Get(res.AgentID)
	if !ok || a.Name != "host-a" {
		t.Fatalf("agent not restored: %+v, %v", a, ok)
	}

	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dataDir, nil); err == nil {
		t.Fatal("Open accepted a registry file readable by others")
	}
}

func TestOpenRejectsCorruptRegistry(t *testing.T) {
	_, dataDir := newRegistry(t, nil)
	path := filepath.Join(dataDir, FileName)
	for _, content := range []string{"not json", `{"agents":[{"id":"x","serial":"1"}],"tokens":[]}`, `{"extra":1}`} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dataDir, nil); err == nil {
			t.Errorf("Open accepted %q", content)
		}
	}
}

func TestOpenFailsWithOpenCAKey(t *testing.T) {
	skipOnWindows(t)
	dataDir := t.TempDir()
	dir, err := pki.Init(dataDir, pki.InitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, pki.CAKeyFile), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dataDir, nil); err == nil {
		t.Fatal("Open accepted a CA key readable by group")
	}
}

func TestRevokeDeniesCertificate(t *testing.T) {
	reg, _ := newRegistry(t, nil)
	res, tlsCert := enrolAgent(t, reg, "host-a")
	cert, _ := x509.ParseCertificate(tlsCert.Certificate[0])
	if err := reg.Revoke(res.AgentID); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Authenticate(cert); !errors.Is(err, ErrRevoked) {
		t.Fatalf("Authenticate after revoke: %v, want ErrRevoked", err)
	}
	if err := reg.Revoke(res.AgentID); err != nil {
		t.Fatalf("second revoke: %v", err)
	}
	if err := reg.Revoke("00000000000000000000000000000000"); !errors.Is(err, ErrUnknownAgent) {
		t.Fatalf("revoke unknown: %v", err)
	}
	// An agent that never enrolled cannot authenticate, even with a CA-signed
	// certificate of its own.
	signer, err := pki.LoadSigner(filepath.Dir(reg.denyPath))
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id, _ := pki.NewAgentID()
	_, stranger, err := signer.IssueAgent(&key.PublicKey, id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Authenticate(stranger); !errors.Is(err, ErrUnknownAgent) {
		t.Fatalf("unregistered agent: %v, want ErrUnknownAgent", err)
	}
}

func TestDefectiveDenyListFailsClosed(t *testing.T) {
	reg, _ := newRegistry(t, nil)
	_, tlsCert := enrolAgent(t, reg, "host-a")
	cert, _ := x509.ParseCertificate(tlsCert.Certificate[0])
	if err := os.WriteFile(reg.denyPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Authenticate(cert); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

func TestAPIClientCertificateIsNotAnAgent(t *testing.T) {
	reg, dataDir := newRegistry(t, nil)
	api, err := pki.ReadCertificate(filepath.Join(pki.PKIDir(dataDir), pki.ClientCertFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Authenticate(api); !errors.Is(err, ErrNotAgent) {
		t.Fatalf("err = %v, want ErrNotAgent", err)
	}
}
