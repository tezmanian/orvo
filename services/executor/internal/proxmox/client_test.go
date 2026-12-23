package proxmox

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
)

func wantCode(t *testing.T, err error, code action.Code) *action.Error {
	t.Helper()
	if err == nil || action.CodeOf(err) != code {
		t.Fatalf("err = %v, want code %s", err, code)
	}
	var ae *action.Error
	if !errors.As(err, &ae) {
		t.Fatalf("not an action.Error: %v", err)
	}
	return ae
}

func noSecret(t *testing.T, what, text string) {
	t.Helper()
	for _, bad := range []string{testSecret, "3f2b8c1e-9d4a-4b7e-8a61-5c0d2e7f9a10", "PVEAPIToken"} {
		if strings.Contains(text, bad) {
			t.Errorf("%s leaks %q: %s", what, bad, text)
		}
	}
}

// --- TLS ---

func TestTLSWithCorrectCA(t *testing.T) {
	f := newFakeProxmox(t)
	if _, err := f.client(t).ClusterStatus(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestTLSUntrustedCAFails(t *testing.T) {
	f := newFakeProxmox(t)
	cl := f.caCluster(t)
	cl.CACert = foreignCA(t)
	c, err := NewClient(cl, newFakeSecrets(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.ClusterStatus(context.Background())
	wantCode(t, err, action.CodeUpstreamUnavailable)
	if n := len(f.seen()); n != 0 {
		t.Errorf("%d requests reached the server despite an untrusted certificate", n)
	}
}

func TestTLSMissingOrBadCAFile(t *testing.T) {
	f := newFakeProxmox(t)
	cl := f.caCluster(t)
	cl.CACert = cl.CACert + ".missing"
	if _, err := NewClient(cl, newFakeSecrets(testSecret)); err == nil {
		t.Error("missing CA file accepted")
	}
	bad := f.caCluster(t)
	bad.CACert = fileWith(t, "not a certificate")
	if _, err := NewClient(bad, newFakeSecrets(testSecret)); err == nil {
		t.Error("CA file without certificate accepted")
	}
}

func TestTLSNoVerificationOptionWithoutPinOrCA(t *testing.T) {
	f := newFakeProxmox(t)
	cl := f.caCluster(t)
	cl.CACert = ""
	if _, err := NewClient(cl, newFakeSecrets(testSecret)); err == nil {
		t.Error("client without CA and fingerprint accepted")
	}
	both := f.caCluster(t)
	both.FingerprintSHA256 = f.fingerprint()
	if _, err := NewClient(both, newFakeSecrets(testSecret)); err == nil {
		t.Error("client with CA and fingerprint accepted")
	}
}

func TestTLSPinnedFingerprint(t *testing.T) {
	f := newFakeProxmox(t)
	fp := f.fingerprint()
	colon := &strings.Builder{}
	for i := 0; i < len(fp); i += 2 {
		if i > 0 {
			colon.WriteByte(':')
		}
		colon.WriteString(strings.ToUpper(fp[i : i+2]))
	}
	// ParseConfig normalises the colon notation; use it like production.
	cfg := `{"clusters":[{"name":"lab","host":"` + f.host() + `","credentialId":"` + testCredID + `","fingerprintSha256":"` + colon.String() + `"}]}`
	parsed, err := ParseConfig([]byte(cfg), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, cl := range []Cluster{f.pinCluster(fp), parsed[0]} {
		c, err := NewClient(cl, newFakeSecrets(testSecret))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.ClusterStatus(context.Background()); err != nil {
			t.Fatalf("pinned correct fingerprint failed: %v", err)
		}
	}
}

func TestTLSWrongFingerprintFails(t *testing.T) {
	f := newFakeProxmox(t)
	wrong := strings.Repeat("ab", 32)
	c, err := NewClient(f.pinCluster(wrong), newFakeSecrets(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.ClusterStatus(context.Background())
	wantCode(t, err, action.CodeUpstreamUnavailable)
	if n := len(f.seen()); n != 0 {
		t.Errorf("%d requests reached the server with a wrong fingerprint", n)
	}
	if h := f.authHeaders(); len(h) != 0 {
		t.Errorf("token was sent to an unpinned server: %v", h)
	}
}

func TestVerifyPin(t *testing.T) {
	f := newFakeProxmox(t)
	cert := f.srv.Certificate()
	good := mustHex(t, f.fingerprint())
	wrong := mustHex(t, strings.Repeat("00", 32))

	if err := verifyPin(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}, good); err != nil {
		t.Errorf("correct pin: %v", err)
	}
	if err := verifyPin(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}, wrong); err == nil {
		t.Error("wrong pin accepted")
	}
	// Fail closed without a certificate.
	if err := verifyPin(tls.ConnectionState{}, good); err == nil {
		t.Error("missing certificate accepted")
	}
	// Only the leaf counts: a pin of a later certificate must not match.
	if err := verifyPin(tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: []byte("other")}, cert}}, good); err == nil {
		t.Error("pin of a non-leaf certificate accepted")
	}
}

func TestInsecureSkipVerifyOnlyWithPin(t *testing.T) {
	f := newFakeProxmox(t)
	ca, err := tlsConfig(f.caCluster(t))
	if err != nil {
		t.Fatal(err)
	}
	if ca.InsecureSkipVerify || ca.RootCAs == nil || ca.VerifyConnection != nil {
		t.Error("CA mode must use standard verification")
	}
	pin, err := tlsConfig(f.pinCluster(f.fingerprint()))
	if err != nil {
		t.Fatal(err)
	}
	if !pin.InsecureSkipVerify || pin.VerifyConnection == nil {
		t.Error("pin mode must set InsecureSkipVerify together with VerifyConnection")
	}
	if ca.MinVersion < tls.VersionTLS12 || pin.MinVersion < tls.VersionTLS12 {
		t.Error("TLS minimum version below 1.2")
	}
}

// --- Auth, errors, limits ---

func TestAuthorizationHeader(t *testing.T) {
	f := newFakeProxmox(t)
	if _, err := f.client(t).ListNodes(context.Background()); err != nil {
		t.Fatal(err)
	}
	h := f.authHeaders()
	if len(h) != 1 || h[0] != "PVEAPIToken="+testSecret {
		t.Fatalf("Authorization = %v", h)
	}
}

func TestSecretIsReadFromVaultPerRequest(t *testing.T) {
	f := newFakeProxmox(t)
	secrets := newFakeSecrets("orvo@pve!old=00000000-0000-0000-0000-000000000000")
	c, err := NewClient(f.caCluster(t), secrets)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.ListNodes(context.Background())
	wantCode(t, err, action.CodeUpstreamError) // fake rejects the old token
	secrets.secrets[testCredID] = []byte(testSecret + "\n")
	if _, err := c.ListNodes(context.Background()); err != nil {
		t.Fatalf("rotated secret not used: %v", err)
	}
}

func TestNewClientCredentialChecks(t *testing.T) {
	f := newFakeProxmox(t)
	cl := f.caCluster(t)

	missing := newFakeSecrets(testSecret)
	missing.metas = nil
	if _, err := NewClient(cl, missing); err == nil {
		t.Error("missing vault entry accepted")
	}
	wrongType := newFakeSecrets(testSecret)
	wrongType.metas[0].Type = "docker.endpoint"
	if _, err := NewClient(cl, wrongType); err == nil {
		t.Error("wrong credential type accepted")
	}
	bad := newFakeSecrets("not-a-token-secret-value")
	_, err := NewClient(cl, bad)
	if err == nil {
		t.Fatal("malformed secret accepted")
	}
	noSecret(t, "start-up error", err.Error())
	if strings.Contains(err.Error(), "not-a-token-secret-value") {
		t.Error("start-up error echoes the secret")
	}
}

func TestStatusMapping(t *testing.T) {
	cases := []struct {
		status int
		code   action.Code
	}{
		{http.StatusUnauthorized, action.CodeUpstreamError},
		{http.StatusForbidden, action.CodeUpstreamError},
		{http.StatusNotFound, action.CodeNotFound},
		{http.StatusInternalServerError, action.CodeUpstreamError},
		{http.StatusFound, action.CodeUpstreamError}, // redirects are not followed
	}
	for _, tc := range cases {
		f := newFakeProxmox(t)
		f.setHandler(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://example.invalid/steal")
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(`{"data":null,"message":"secret-detail"}`))
		})
		_, err := f.client(t).ListNodes(context.Background())
		ae := wantCode(t, err, tc.code)
		if strings.Contains(ae.Message, "secret-detail") {
			t.Errorf("status %d: message echoes upstream text: %q", tc.status, ae.Message)
		}
		noSecret(t, "reason", ae.Reason)
		if len(f.seen()) != 1 {
			t.Errorf("status %d: %d requests (redirect followed?)", tc.status, len(f.seen()))
		}
	}
}

func TestTimeout(t *testing.T) {
	f := newFakeProxmox(t)
	// The handler must not answer before the client deadline, even when the
	// server sees its request context end early under load. It waits for the
	// test to finish; this cleanup runs before the server's Close.
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	f.setHandler(func(_ http.ResponseWriter, _ *http.Request) {
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
	})
	c := f.client(t)
	c.timeout = 100 * time.Millisecond
	_, err := c.ListNodes(context.Background())
	wantCode(t, err, action.CodeUpstreamTimeout)
}

func TestUnreachable(t *testing.T) {
	f := newFakeProxmox(t)
	c := f.client(t)
	f.srv.Close()
	_, err := c.ListNodes(context.Background())
	ae := wantCode(t, err, action.CodeUpstreamUnavailable)
	noSecret(t, "reason", ae.Reason)
}

func TestMalformedResponses(t *testing.T) {
	big := `{"data":[` + strings.Repeat(`{"node":"pve1","status":"online"},`, 100) + `{"node":"pve1","status":"online"}]}`
	bodies := map[string]string{
		"not json":      `<html>nope</html>`,
		"too large":     big,
		"no data":       `{"message":"x"}`,
		"null data":     `{"data":null}`,
		"wrong shape":   `{"data":{"node":"pve1"}}`,
		"missing node":  `{"data":[{"status":"online"}]}`,
		"bad status":    `{"data":[{"node":"pve1","status":"exploded"}]}`,
		"negative":      `{"data":[{"node":"pve1","status":"online","mem":-1}]}`,
		"bad node name": `{"data":[{"node":"../x","status":"online"}]}`,
	}
	for name, body := range bodies {
		f := newFakeProxmox(t)
		f.setHandler(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
		c := f.client(t)
		if name == "too large" {
			c.maxBody = 256
		}
		_, err := c.ListNodes(context.Background())
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		wantCode(t, err, action.CodeUpstreamError)
	}
}

func TestInvalidGuestValues(t *testing.T) {
	bodies := map[string]string{
		"bad type":      `{"data":[{"type":"storage","vmid":100,"node":"pve1","status":"running"}]}`,
		"vmid zero":     `{"data":[{"type":"qemu","vmid":0,"node":"pve1","status":"running"}]}`,
		"vmid missing":  `{"data":[{"type":"qemu","node":"pve1","status":"running"}]}`,
		"bad status":    `{"data":[{"type":"qemu","vmid":100,"node":"pve1","status":"weird"}]}`,
		"bad template":  `{"data":[{"type":"qemu","vmid":100,"node":"pve1","status":"running","template":7}]}`,
		"negative mem":  `{"data":[{"type":"lxc","vmid":100,"node":"pve1","status":"running","mem":-5}]}`,
		"bad node name": `{"data":[{"type":"lxc","vmid":100,"node":"a/b","status":"running"}]}`,
	}
	for name, body := range bodies {
		f := newFakeProxmox(t)
		f.setHandler(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
		_, err := f.client(t).ListGuests(context.Background())
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		wantCode(t, err, action.CodeUpstreamError)
	}
}

func TestInvalidClusterStatusAndGuestStatus(t *testing.T) {
	f := newFakeProxmox(t)
	f.setHandler(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cluster/status") {
			_, _ = w.Write([]byte(`{"data":[{"type":"cluster","name":"x"}]}`))
			return
		}
		// vmid differs from the requested one
		_, _ = w.Write([]byte(`{"data":{"vmid":101,"status":"running"}}`))
	})
	c := f.client(t)
	_, err := c.ClusterStatus(context.Background())
	wantCode(t, err, action.CodeUpstreamError)
	_, err = c.GuestStatus(context.Background(), "pve1", TypeQEMU, 100)
	wantCode(t, err, action.CodeUpstreamError)
}

func TestGuestStatusRejectsBadReference(t *testing.T) {
	f := newFakeProxmox(t)
	c := f.client(t)
	for _, tc := range []struct {
		node, typ string
		vmid      int64
	}{
		{"../etc", TypeQEMU, 100}, {"pve1", "storage", 100}, {"pve1", TypeQEMU, 0}, {"pve1/x", TypeLXC, 100},
	} {
		_, err := c.GuestStatus(context.Background(), tc.node, tc.typ, tc.vmid)
		wantCode(t, err, action.CodeInvalidParams)
	}
	if n := len(f.seen()); n != 0 {
		t.Errorf("%d requests for invalid references", n)
	}
}

// --- Logging ---

func TestNoSecretInLogsOrErrors(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	f := newFakeProxmox(t)
	reg := action.NewRegistry()
	good := f.client(t)
	rejected, err := NewClient(f.caCluster(t), newFakeSecrets("orvo@pve!bad=ffffffff-ffff-ffff-ffff-ffffffffffff"))
	if err != nil {
		t.Fatal(err)
	}
	rejected.timeout = 2 * time.Second
	unpinned, err := NewClient(f.pinCluster(strings.Repeat("cd", 32)), newFakeSecrets(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	unpinned.timeout = 2 * time.Second
	if err := registerClients(reg, map[string]*Client{"good": good, "rejected": rejected, "unpinned": unpinned}); err != nil {
		t.Fatal(err)
	}
	d := action.NewDispatcher(reg, confirm.New(), audit.New(logger))

	var texts []string
	for _, target := range []string{"good", "rejected", "unpinned", "unknown"} {
		for _, name := range reg.Names() {
			params := ""
			if name == ActionGuestStatus {
				params = `{"node":"pve1","vmid":100,"type":"qemu"}`
			}
			env := action.Envelope{User: "u1", Role: "viewer", Action: name, Target: target}
			if params != "" {
				env.Params = []byte(params)
			}
			res, err := d.Execute(context.Background(), env)
			if err != nil {
				texts = append(texts, err.Error())
				var ae *action.Error
				if errors.As(err, &ae) {
					texts = append(texts, ae.Message, ae.Reason)
				}
			} else {
				texts = append(texts, toJSON(t, res))
			}
		}
	}
	if buf.Len() == 0 {
		t.Fatal("expected audit log output")
	}
	noSecret(t, "log", buf.String())
	noSecret(t, "errors/results", strings.Join(texts, "\n"))
	if strings.Contains(buf.String(), "bad=ffffffff") {
		t.Error("log leaks the rejected token")
	}
}

// TestTransportErrorHasNoURL makes sure mapTransportError drops the request
// URL of a *url.Error.
func TestTransportErrorHasNoURL(t *testing.T) {
	f := newFakeProxmox(t)
	c := f.client(t)
	f.srv.Close()
	_, err := c.ListGuests(context.Background())
	ae := wantCode(t, err, action.CodeUpstreamUnavailable)
	if strings.Contains(ae.Reason, "https://") || strings.Contains(ae.Reason, "api2/json") {
		t.Errorf("reason contains the request URL: %s", ae.Reason)
	}
}
