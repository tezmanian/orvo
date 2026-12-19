package unifi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

func wantCode(t *testing.T, err error, code action.Code) *action.Error {
	t.Helper()
	var ae *action.Error
	if !errors.As(err, &ae) || ae.Code != code {
		t.Fatalf("err = %v, want code %s", err, code)
	}
	return ae
}

// noLeak fails if any secret or URL-ish material appears in an error.
func noLeak(t *testing.T, err error, extra ...string) {
	t.Helper()
	if err == nil {
		return
	}
	var ae *action.Error
	text := err.Error()
	if errors.As(err, &ae) {
		text += "|" + ae.Message + "|" + ae.Reason
	}
	for _, s := range append([]string{testAPIKey, testPassword, "sess-", "csrf-", "https://", "127.0.0.1"}, extra...) {
		if strings.Contains(text, s) {
			t.Errorf("error leaks %q: %s", s, text)
		}
	}
}

func TestAPIKeyAuthAndPaths(t *testing.T) {
	for _, variant := range []string{VariantUniFiOS, VariantClassic} {
		t.Run(variant, func(t *testing.T) {
			f := newFakeController(t, variant)
			c := f.client(t, apiKeySecrets())
			ctx := context.Background()
			sites, err := c.ListSites(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(sites.Sites) != 2 || sites.Sites[0] != (Site{ID: "5f1a2b3c4d5e6f7a8b9c0d1e", Name: "default", Description: "Home"}) {
				t.Fatalf("sites = %+v", sites)
			}
			if _, err := c.ListDevices(ctx, ""); err != nil {
				t.Fatal(err)
			}
			if _, err := c.ListClients(ctx, "default"); err != nil {
				t.Fatal(err)
			}
			p := f.prefix
			want := []string{
				"GET " + p + "/api/self/sites",
				"GET " + p + "/api/s/default/stat/device",
				"GET " + p + "/api/s/default/stat/sta",
			}
			got := f.recorded()
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("requests = %v, want %v", got, want)
			}
			if f.loginCount() != 0 {
				t.Error("API key mode must not log in")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.apiKeys) != 3 || f.apiKeys[0] != testAPIKey {
				t.Errorf("api keys sent = %v", f.apiKeys)
			}
		})
	}
}

func TestLoginAuthCookieCSRFAndRelogin(t *testing.T) {
	for _, variant := range []string{VariantUniFiOS, VariantClassic} {
		t.Run(variant, func(t *testing.T) {
			f := newFakeController(t, variant)
			c := f.client(t, loginSecrets())
			ctx := context.Background()
			for i := 0; i < 2; i++ {
				if _, err := c.ListSites(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if f.loginCount() != 1 {
				t.Fatalf("logins = %d, want 1 (session reused)", f.loginCount())
			}
			// Expired session: exactly one new login, then success.
			f.expireSession()
			if _, err := c.ListDevices(ctx, ""); err != nil {
				t.Fatal(err)
			}
			if f.loginCount() != 2 {
				t.Fatalf("logins = %d, want 2", f.loginCount())
			}
			var posts int
			for _, r := range f.recorded() {
				if strings.HasPrefix(r, "POST ") {
					posts++
					if r != "POST "+f.loginP {
						t.Errorf("unexpected POST %q", r)
					}
				}
			}
			if posts != 2 {
				t.Errorf("POSTs = %d, want 2", posts)
			}
		})
	}
}

func TestLoginRelogin401IsBounded(t *testing.T) {
	f := newFakeController(t, VariantUniFiOS)
	f.setOverride(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			f.handle(w, r)
			return
		}
		http.Error(w, "no", http.StatusUnauthorized)
	})
	c := f.client(t, loginSecrets())
	_, err := c.ListSites(context.Background())
	ae := wantCode(t, err, action.CodeUpstreamError)
	noLeak(t, ae)
	if f.loginCount() != 2 {
		t.Errorf("logins = %d, want 2 (initial + one retry)", f.loginCount())
	}
}

func TestBadCredentialsRejected(t *testing.T) {
	f := newFakeController(t, VariantUniFiOS)
	t.Run("api key", func(t *testing.T) {
		s := newSecrets().set(testCredID, "unifi.login", `{"apiKey":"wrong-key-value"}`)
		_, err := f.client(t, s).ListSites(context.Background())
		noLeak(t, err, "wrong-key-value")
		wantCode(t, err, action.CodeUpstreamError)
		if n := len(f.recorded()); n != 1 {
			t.Errorf("requests = %d, API key must not be retried", n)
		}
	})
	t.Run("password", func(t *testing.T) {
		s := newSecrets().set(testCredID, "unifi.login", `{"username":"orvo-ro","password":"wrong-pw-value"}`)
		_, err := f.client(t, s).ListSites(context.Background())
		noLeak(t, err, "wrong-pw-value")
		wantCode(t, err, action.CodeUpstreamError)
	})
}

func TestCredentialProblems(t *testing.T) {
	f := newFakeController(t, VariantUniFiOS)
	cases := []struct {
		name string
		s    *fakeSecrets
	}{
		{"missing", newSecrets()},
		{"wrong type", newSecrets().set(testCredID, "docker.endpoint", `{"apiKey":"abc"}`)},
		{"both", newSecrets().set(testCredID, "unifi.login", `{"apiKey":"abc","username":"u","password":"p"}`)},
		{"empty", newSecrets().set(testCredID, "unifi.login", `{}`)},
		{"half", newSecrets().set(testCredID, "unifi.login", `{"username":"u"}`)},
		{"unknown", newSecrets().set(testCredID, "unifi.login", `{"apiKey":"abc","extra":"x"}`)},
		{"not json", newSecrets().set(testCredID, "unifi.login", `hunter2-not-json`)},
		{"control", newSecrets().set(testCredID, "unifi.login", "{\"apiKey\":\"a\\nb\"}")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.client(t, tc.s).ListSites(context.Background())
			noLeak(t, err, "hunter2")
			wantCode(t, err, action.CodeUpstreamError)
		})
	}
	if n := len(f.recorded()); n != 0 {
		t.Errorf("controller was contacted %d times despite bad credentials", n)
	}
}

func TestCAPinning(t *testing.T) {
	f := newFakeController(t, VariantUniFiOS)
	ep := f.endpoint()
	ep.FingerprintSHA256 = ""
	ep.CACert = f.writeCA(t)
	c, err := NewClient(ep, apiKeySecrets())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListSites(context.Background()); err != nil {
		t.Fatalf("trusted CA rejected: %v", err)
	}

	// httptest servers all share one built-in certificate, so a second fake
	// server would not be untrusted. Trust an unrelated CA instead.
	ep2 := f.endpoint()
	ep2.FingerprintSHA256 = ""
	ep2.CACert = writeCert(t, unrelatedCA(t))
	c2, err := NewClient(ep2, apiKeySecrets())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c2.ListSites(context.Background())
	ae := wantCode(t, err, action.CodeUpstreamUnavailable)
	noLeak(t, ae)
	if ae.Reason != "tls certificate verification failed" {
		t.Errorf("reason = %q", ae.Reason)
	}
	if n := len(f.recorded()); n != 1 {
		t.Errorf("requests = %d; an untrusted server must receive none (only the earlier success)", n)
	}
}

// unrelatedCA returns a fresh self-signed CA certificate that did not sign
// anything the fake controller presents.
func unrelatedCA(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "unrelated test CA"},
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
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestFingerprintPinning(t *testing.T) {
	f := newFakeController(t, VariantUniFiOS)
	if _, err := f.client(t, apiKeySecrets()).ListSites(context.Background()); err != nil {
		t.Fatalf("correct pin rejected: %v", err)
	}
	ep := f.endpoint()
	ep.FingerprintSHA256 = strings.Repeat("00", 32)
	c, err := NewClient(ep, apiKeySecrets())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.ListSites(context.Background())
	ae := wantCode(t, err, action.CodeUpstreamUnavailable)
	noLeak(t, ae)
	if ae.Reason != "tls certificate pin mismatch" {
		t.Errorf("reason = %q", ae.Reason)
	}
	if n := len(f.recorded()); n != 1 {
		t.Errorf("requests = %d; wrong pin must not send any request (only the earlier success)", n)
	}
}

func TestPinVerifier(t *testing.T) {
	f := newFakeController(t, VariantUniFiOS)
	leaf := f.srv.Certificate()
	pin := mustDecode(t, f.pin())
	v := pinVerifier(pin)
	if err := v(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}); err != nil {
		t.Errorf("correct pin: %v", err)
	}
	wrong := append([]byte(nil), pin...)
	wrong[0] ^= 0xff
	if err := pinVerifier(wrong)(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}); !errors.Is(err, errPinMismatch) {
		t.Errorf("wrong pin: %v", err)
	}
	if err := v(tls.ConnectionState{}); !errors.Is(err, errNoCert) {
		t.Errorf("missing certificate must fail closed, got %v", err)
	}
	for _, bad := range [][]byte{nil, pin[:16]} {
		if err := pinVerifier(bad)(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}); err == nil {
			t.Errorf("malformed pin of %d bytes accepted", len(bad))
		}
	}
}

func mustDecode(t *testing.T, h string) []byte {
	t.Helper()
	ep := Endpoint{FingerprintSHA256: h}
	b, err := ep.fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTLSConfigShape(t *testing.T) {
	f := newFakeController(t, VariantUniFiOS)
	ca := f.endpoint()
	ca.FingerprintSHA256, ca.CACert = "", f.writeCA(t)
	cfg, err := tlsConfig(ca)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.InsecureSkipVerify || cfg.VerifyConnection != nil || cfg.RootCAs == nil || cfg.MinVersion < tls.VersionTLS12 {
		t.Errorf("CA mode config unsafe: %+v", cfg)
	}
	pin, err := tlsConfig(f.endpoint())
	if err != nil {
		t.Fatal(err)
	}
	// Pin mode skips the chain check only together with the pin callback.
	if !pin.InsecureSkipVerify || pin.VerifyConnection == nil || pin.MinVersion < tls.VersionTLS12 {
		t.Errorf("pin mode config wrong: %+v", pin)
	}
	both := f.endpoint()
	both.CACert = ca.CACert
	if _, err := tlsConfig(both); err == nil {
		t.Error("CA and pin together accepted")
	}
	if _, err := tlsConfig(Endpoint{}); err == nil {
		t.Error("no trust anchor accepted")
	}
	badCA := ca
	badCA.CACert = writeFile(t, "not a pem")
	if _, err := tlsConfig(badCA); err == nil {
		t.Error("garbage CA file accepted")
	}
}

func TestNoRedirectsAndNoProxy(t *testing.T) {
	f := newFakeController(t, VariantUniFiOS)
	f.setOverride(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	c := f.client(t, apiKeySecrets())
	_, err := c.ListSites(context.Background())
	noLeak(t, wantCode(t, err, action.CodeUpstreamError))
	if n := len(f.recorded()); n != 1 {
		t.Errorf("requests = %d, redirect was followed", n)
	}
	tr := c.http.Transport.(*http.Transport)
	if tr.Proxy != nil {
		t.Error("transport uses a proxy")
	}
}

func TestBadResponses(t *testing.T) {
	cases := []struct {
		name  string
		serve func(w http.ResponseWriter, r *http.Request)
		code  action.Code
	}{
		{"broken json", respond("application/json", "broken.json"), action.CodeUpstreamError},
		{"rc error", respond("application/json", "rc_error.json"), action.CodeUpstreamError},
		{"no data", respond("application/json", "no_data.json"), action.CodeUpstreamError},
		{"foreign structure", respond("application/json", "foreign.json"), action.CodeUpstreamError},
		{"wrong content type", respond("text/html", "sites.json"), action.CodeUpstreamError},
		{"no content type", respond("", "sites.json"), action.CodeUpstreamError},
		{"401", status(401), action.CodeUpstreamError},
		{"403", status(403), action.CodeUpstreamError},
		{"404", status(404), action.CodeNotFound},
		{"500", status(500), action.CodeUpstreamError},
		{"502", status(502), action.CodeUpstreamError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeController(t, VariantUniFiOS)
			f.setOverride(tc.serve)
			_, err := f.client(t, apiKeySecrets()).ListSites(context.Background())
			noLeak(t, wantCode(t, err, tc.code))
		})
	}
}

func respond(ctype, file string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if ctype != "" {
			w.Header().Set("Content-Type", ctype)
		} else {
			w.Header()["Content-Type"] = nil
		}
		_, _ = w.Write(mustRead(file))
	}
}

func status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", code) }
}

func TestOversizedResponse(t *testing.T) {
	f := newFakeController(t, VariantUniFiOS)
	c := f.client(t, apiKeySecrets())
	c.maxBody = 64 // the sites fixture is larger
	_, err := c.ListSites(context.Background())
	ae := wantCode(t, err, action.CodeUpstreamError)
	if ae.Reason != "response too large" {
		t.Errorf("reason = %q", ae.Reason)
	}
}

func TestListsAreCapped(t *testing.T) {
	var in []upstreamClient
	for i := 0; i < maxItems+5; i++ {
		in = append(in, upstreamClient{MAC: "aa"})
	}
	out := mapClients("default", in)
	if len(out.Clients) != maxItems || !out.Truncated {
		t.Errorf("clients = %d truncated = %v", len(out.Clients), out.Truncated)
	}
	if got := clean(strings.Repeat("x", 500) + "\x00"); len([]rune(got)) != maxStringRunes {
		t.Errorf("clean length = %d", len(got))
	}
}

func TestTimeout(t *testing.T) {
	f := newFakeController(t, VariantUniFiOS)
	f.setOverride(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	})
	c := f.client(t, apiKeySecrets())
	c.timeout = 100 * time.Millisecond
	_, err := c.ListSites(context.Background())
	noLeak(t, wantCode(t, err, action.CodeUpstreamTimeout))
}

func TestUnreachableControllerDoesNotLeakURL(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	ep := Endpoint{Name: "x", URL: srv.URL, Credential: testCredID, Variant: VariantClassic, FingerprintSHA256: strings.Repeat("ab", 32)}
	srv.Close()
	c, err := NewClient(ep, apiKeySecrets())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.ListSites(context.Background())
	noLeak(t, wantCode(t, err, action.CodeUpstreamUnavailable))
}

func TestInvalidSite(t *testing.T) {
	f := newFakeController(t, VariantUniFiOS)
	c := f.client(t, apiKeySecrets())
	for _, site := range []string{"../x", "a/b", "a?b=1", "a b", "-x", "..", ".", strings.Repeat("a", 65), "a#b", "a%2fb"} {
		if _, err := c.ListDevices(context.Background(), site); action.CodeOf(err) != action.CodeInvalidParams {
			t.Errorf("site %q accepted: %v", site, err)
		}
	}
	if n := len(f.recorded()); n != 0 {
		t.Errorf("invalid sites reached the controller (%d)", n)
	}
}
