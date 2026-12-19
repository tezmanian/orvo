package enrol

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/agent/internal/state"
)

const (
	goodToken = "SECRET-token-value-0123456789"
	testAgent = "00112233445566778899aabbccddeeff"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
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

func (c *testCA) fingerprint() string {
	sum := sha256.Sum256(c.cert.Raw)
	return hex.EncodeToString(sum[:])
}

func (c *testCA) issue(t *testing.T, pub *ecdsa.PublicKey, tmpl *x509.Certificate) []byte {
	t.Helper()
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, pub, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// agentTemplate is a well-formed agent certificate template.
func agentTemplate(id string) *x509.Certificate {
	return &x509.Certificate{
		Subject:     pkix.Name{CommonName: "orvo-agent-" + id},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{{Scheme: "urn", Opaque: "orvo:agent:" + id}},
	}
}

type fakeExecutor struct {
	t   *testing.T
	srv *httptest.Server
	ca  *testCA

	mu      sync.Mutex
	used    bool
	hits    int
	tamper  func(f *fakeExecutor, csrPub *ecdsa.PublicKey, r map[string]string)
	lastReq []byte
}

// newFakeExecutor starts a TLS 1.3 server on loopback whose certificate chain
// is [leaf, serverCA]; leaf is signed by leafCA.
func newFakeExecutor(t *testing.T, ca *testCA, leafCA *testCA, chainCA *testCA) *fakeExecutor {
	t.Helper()
	return newFakeExecutorTLS(t, ca, leafCA, chainCA, nil)
}

// newFakeExecutorTLS is newFakeExecutor with a hook to adjust the TLS config.
func newFakeExecutorTLS(t *testing.T, ca *testCA, leafCA *testCA, chainCA *testCA, adjust func(*tls.Config)) *fakeExecutor {
	t.Helper()
	f := &fakeExecutor{t: t, ca: ca}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafDER := leafCA.issue(t, &leafKey.PublicKey, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "executor"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /agent/v1/enrol", f.handleEnrol)
	f.srv = httptest.NewUnstartedServer(mux)
	f.srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, chainCA.cert.Raw},
			PrivateKey:  leafKey,
		}},
	}
	if adjust != nil {
		adjust(f.srv.TLS)
	}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeExecutor) enrolHits() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits
}

func (f *fakeExecutor) handleEnrol(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits++
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	f.lastReq = body
	var req struct {
		Token string `json:"token"`
		CSR   string `json:"csr"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Token != goodToken || f.used {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.used = true
	block, _ := pem.Decode([]byte(req.CSR))
	if block == nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	pub := csr.PublicKey.(*ecdsa.PublicKey)
	der := f.ca.issue(f.t, pub, agentTemplate(testAgent))
	resp := map[string]string{
		"agentId":     testAgent,
		"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"ca":          string(f.ca.pem),
		"expiresAt":   time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
	if f.tamper != nil {
		f.tamper(f, pub, resp)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func newStore(t *testing.T) *state.Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	s, err := state.Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func writeCAFile(t *testing.T, ca *testCA) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(p, ca.pem, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func opts(t *testing.T, f *fakeExecutor, store *state.Store) (Options, *bytes.Buffer) {
	t.Helper()
	logs := &bytes.Buffer{}
	return Options{
		ExecutorURL: f.srv.URL,
		Token:       goodToken,
		Store:       store,
		Logger:      slog.New(slog.NewTextHandler(logs, nil)),
	}, logs
}

func assertNothingSaved(t *testing.T, s *state.Store) {
	t.Helper()
	entries, err := os.ReadDir(s.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("state directory not empty: %d entries", len(entries))
	}
}

func TestEnrolWithCAFile(t *testing.T) {
	ca := newTestCA(t, "orvo-ca")
	f := newFakeExecutor(t, ca, ca, ca)
	store := newStore(t)
	o, logs := opts(t, f, store)
	o.CAFile = writeCAFile(t, ca)

	id, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if id != testAgent {
		t.Errorf("agent id %q", id)
	}
	m, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(m.CertPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !cert.PublicKey.(*ecdsa.PublicKey).Equal(&m.Key.PublicKey) {
		t.Error("certificate does not match the stored key")
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "urn:orvo:agent:"+testAgent {
		t.Errorf("URI SAN %v", cert.URIs)
	}
	if !bytes.Equal(m.CAPEM, ca.pem) || m.AgentID != testAgent {
		t.Error("CA or agent id not stored correctly")
	}
	for _, name := range []string{state.KeyFile, state.CertFile, state.CAFile, state.AgentIDFile} {
		fi, err := os.Stat(filepath.Join(store.Dir(), name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, fi, err)
		}
	}
	if strings.Contains(logs.String(), goodToken) {
		t.Error("token in log")
	}
	// The private key must never be part of the request.
	if bytes.Contains(f.lastReq, []byte("PRIVATE KEY")) {
		t.Error("private key sent to the executor")
	}
}

func TestEnrolWithFingerprint(t *testing.T) {
	ca := newTestCA(t, "orvo-ca")
	f := newFakeExecutor(t, ca, ca, ca)
	store := newStore(t)
	o, _ := opts(t, f, store)
	o.CAFingerprint = strings.ToUpper(ca.fingerprint())
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	m, err := store.Load()
	if err != nil || !bytes.Equal(m.CAPEM, ca.pem) {
		t.Fatalf("CA not pinned correctly: %v", err)
	}
}

func TestFingerprintWithColons(t *testing.T) {
	fp := "AA:" + strings.Repeat("bb:", 30) + "CC"
	b, err := parseFingerprint(fp)
	if err != nil || len(b) != 32 {
		t.Fatalf("got %v %v", b, err)
	}
	for _, bad := range []string{"", "abcd", strings.Repeat("zz", 32), strings.Repeat("aa", 31)} {
		if _, err := parseFingerprint(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestTokenIsSingleUse(t *testing.T) {
	ca := newTestCA(t, "orvo-ca")
	f := newFakeExecutor(t, ca, ca, ca)
	caFile := writeCAFile(t, ca)

	first := newStore(t)
	o, _ := opts(t, f, first)
	o.CAFile = caFile
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}

	second := newStore(t)
	o2, _ := opts(t, f, second)
	o2.CAFile = caFile
	if _, err := Run(context.Background(), o2); err != ErrTokenRejected {
		t.Fatalf("second use: %v", err)
	}
	assertNothingSaved(t, second)
}

func TestRefusesReEnrolment(t *testing.T) {
	ca := newTestCA(t, "orvo-ca")
	f := newFakeExecutor(t, ca, ca, ca)
	store := newStore(t)
	o, _ := opts(t, f, store)
	o.CAFile = writeCAFile(t, ca)
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	hits := f.enrolHits()
	if _, err := Run(context.Background(), o); err != state.ErrAlreadyEnrolled {
		t.Fatalf("got %v", err)
	}
	if f.enrolHits() != hits {
		t.Error("executor contacted although agent.crt exists")
	}
}

func TestWrongFingerprintAbortsBeforeToken(t *testing.T) {
	ca := newTestCA(t, "orvo-ca")
	other := newTestCA(t, "other")
	f := newFakeExecutor(t, ca, ca, ca)
	store := newStore(t)
	o, logs := opts(t, f, store)
	o.CAFingerprint = other.fingerprint()
	_, err := Run(context.Background(), o)
	if err == nil {
		t.Fatal("wrong fingerprint accepted")
	}
	if f.enrolHits() != 0 {
		t.Error("token was sent despite fingerprint mismatch")
	}
	assertNothingSaved(t, store)
	if strings.Contains(err.Error(), goodToken) || strings.Contains(logs.String(), goodToken) {
		t.Error("token leaked")
	}
}

func TestDifferentCASameHostnameAbortsBeforeToken(t *testing.T) {
	genuine := newTestCA(t, "orvo-ca")
	evil := newTestCA(t, "evil-ca")
	// The attacker presents a valid certificate for the same host name, signed
	// by its own CA, with its own CA in the chain.
	f := newFakeExecutor(t, evil, evil, evil)
	store := newStore(t)
	o, _ := opts(t, f, store)
	o.CAFingerprint = genuine.fingerprint()
	if _, err := Run(context.Background(), o); err == nil {
		t.Fatal("foreign CA accepted in fingerprint mode")
	}
	if f.enrolHits() != 0 {
		t.Error("token sent to a server of a foreign CA")
	}

	// Same with the CA file as trust anchor.
	o2, _ := opts(t, f, store)
	o2.CAFile = writeCAFile(t, genuine)
	if _, err := Run(context.Background(), o2); err == nil {
		t.Fatal("foreign CA accepted in CA file mode")
	}
	if f.enrolHits() != 0 {
		t.Error("token sent to a server of a foreign CA (CA file)")
	}
	assertNothingSaved(t, store)
}

func TestPinnedCAInChainButLeafFromOtherCA(t *testing.T) {
	genuine := newTestCA(t, "orvo-ca")
	evil := newTestCA(t, "evil-ca")
	// Chain contains the genuine CA (so the fingerprint matches) but the leaf
	// was signed by the attacker.
	f := newFakeExecutor(t, evil, evil, genuine)
	store := newStore(t)
	o, _ := opts(t, f, store)
	o.CAFingerprint = genuine.fingerprint()
	if _, err := Run(context.Background(), o); err == nil {
		t.Fatal("leaf of a foreign CA accepted")
	}
	if f.enrolHits() != 0 {
		t.Error("token sent")
	}
}

func TestFingerprintChecksHostname(t *testing.T) {
	ca := newTestCA(t, "orvo-ca")
	f := newFakeExecutor(t, ca, ca, ca)
	// The certificate has SANs localhost and 127.0.0.1 only; another name must
	// not verify even though the fingerprint matches.
	_, err := verifyAgainstPinnedCA(chainOf(t, f), mustDecode(t, ca.fingerprint()), "other.example", time.Now())
	if err == nil {
		t.Fatal("host name not checked")
	}
	if _, err := verifyAgainstPinnedCA(chainOf(t, f), mustDecode(t, ca.fingerprint()), "localhost", time.Now()); err != nil {
		t.Fatalf("valid chain rejected: %v", err)
	}
}

func chainOf(t *testing.T, f *fakeExecutor) [][]byte {
	t.Helper()
	return f.srv.TLS.Certificates[0].Certificate
}

func mustDecode(t *testing.T, hexFP string) []byte {
	t.Helper()
	b, err := hex.DecodeString(hexFP)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTamperedResponsesAreRejected(t *testing.T) {
	ca := newTestCA(t, "orvo-ca")
	evil := newTestCA(t, "evil-ca")
	cases := []struct {
		name   string
		tamper func(f *fakeExecutor, pub *ecdsa.PublicKey, r map[string]string)
	}{
		{"foreign key", func(f *fakeExecutor, _ *ecdsa.PublicKey, r map[string]string) {
			other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			der := f.ca.issue(f.t, &other.PublicKey, agentTemplate(testAgent))
			r["certificate"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		}},
		{"foreign CA", func(f *fakeExecutor, pub *ecdsa.PublicKey, r map[string]string) {
			der := evil.issue(f.t, pub, agentTemplate(testAgent))
			r["certificate"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		}},
		{"wrong agent id", func(_ *fakeExecutor, _ *ecdsa.PublicKey, r map[string]string) {
			r["agentId"] = "ffffffffffffffffffffffffffffffff"
		}},
		{"malformed agent id", func(_ *fakeExecutor, _ *ecdsa.PublicKey, r map[string]string) {
			r["agentId"] = "../../etc"
		}},
		{"server auth certificate", func(f *fakeExecutor, pub *ecdsa.PublicKey, r map[string]string) {
			tmpl := agentTemplate(testAgent)
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			der := f.ca.issue(f.t, pub, tmpl)
			r["certificate"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		}},
		{"no URI SAN", func(f *fakeExecutor, pub *ecdsa.PublicKey, r map[string]string) {
			tmpl := agentTemplate(testAgent)
			tmpl.URIs = nil
			der := f.ca.issue(f.t, pub, tmpl)
			r["certificate"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		}},
		{"garbage certificate", func(_ *fakeExecutor, _ *ecdsa.PublicKey, r map[string]string) {
			r["certificate"] = "not pem"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeExecutor(t, ca, ca, ca)
			f.tamper = tc.tamper
			store := newStore(t)
			o, _ := opts(t, f, store)
			o.CAFile = writeCAFile(t, ca)
			if _, err := Run(context.Background(), o); err == nil {
				t.Fatal("tampered response accepted")
			}
			assertNothingSaved(t, store)
		})
	}
}

func TestTLS12ServerRejected(t *testing.T) {
	ca := newTestCA(t, "orvo-ca")
	f := newFakeExecutorTLS(t, ca, ca, ca, func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS12
		c.MaxVersion = tls.VersionTLS12
	})
	store := newStore(t)
	o, _ := opts(t, f, store)
	o.CAFile = writeCAFile(t, ca)
	if _, err := Run(context.Background(), o); err == nil {
		t.Fatal("TLS 1.2 server accepted")
	}
	if f.enrolHits() != 0 {
		t.Error("token sent over TLS 1.2")
	}
}

func TestInputValidation(t *testing.T) {
	store := newStore(t)
	base := Options{ExecutorURL: "https://127.0.0.1:1", Token: goodToken, Store: store, CAFile: "x"}
	mut := []func(o *Options){
		func(o *Options) { o.Token = "" },
		func(o *Options) { o.ExecutorURL = "http://127.0.0.1:1" },
		func(o *Options) { o.CAFile = ""; o.CAFingerprint = "" },
		func(o *Options) { o.CAFingerprint = strings.Repeat("aa", 32) },
		func(o *Options) { o.CAFile = filepath.Join(t.TempDir(), "missing") },
	}
	for i, m := range mut {
		o := base
		m(&o)
		if _, err := Run(context.Background(), o); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}
