package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tezmanian/orvo/services/executor/internal/identity"
)

type fakeRevoker struct {
	revoked bool
	err     error
}

func (f fakeRevoker) IsRevoked(*x509.Certificate) (bool, error) { return f.revoked, f.err }

func testCert() *x509.Certificate {
	c := &x509.Certificate{SerialNumber: big.NewInt(0xabc), DNSNames: []string{"orvo-api"}}
	c.Subject.CommonName = "orvo-api"
	return c
}

func authedRequest(method, path string) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{testCert()}}
	return req
}

func TestHealth(t *testing.T) {
	rec := httptest.NewRecorder()
	New(fakeRevoker{}, nil, nil).ServeHTTP(rec, authedRequest(http.MethodGet, "/health"))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var body healthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if body.Status != "ok" || body.Service != "executor" {
		t.Fatalf("unexpected body: %+v", body)
	}
}

func TestUnknownRouteAndMethod(t *testing.T) {
	cases := []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/does-not-exist", http.StatusNotFound},
		{http.MethodPost, "/health", http.StatusMethodNotAllowed},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		New(fakeRevoker{}, nil, nil).ServeHTTP(rec, authedRequest(tc.method, tc.path))
		if rec.Code != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}
}

func TestMiddlewareRejectsMissingClientCertificate(t *testing.T) {
	rec := httptest.NewRecorder()
	New(fakeRevoker{}, nil, nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestMiddlewareChecksDenyListPerRequest(t *testing.T) {
	rec := httptest.NewRecorder()
	New(fakeRevoker{revoked: true}, nil, nil).ServeHTTP(rec, authedRequest(http.MethodGet, "/health"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("revoked: status = %d, want 403", rec.Code)
	}
	rec = httptest.NewRecorder()
	New(fakeRevoker{err: context.DeadlineExceeded}, nil, nil).ServeHTTP(rec, authedRequest(http.MethodGet, "/health"))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("deny list error: status = %d, want 503 (fail closed)", rec.Code)
	}
}

func TestMiddlewareExposesIdentity(t *testing.T) {
	var got identity.Identity
	var ok bool
	h := identityMiddleware(fakeRevoker{}, nil, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got, ok = identity.FromContext(r.Context())
	}))
	h.ServeHTTP(httptest.NewRecorder(), authedRequest(http.MethodGet, "/"))
	if !ok || got.CommonName != "orvo-api" || len(got.DNSNames) != 1 || got.DNSNames[0] != "orvo-api" || got.Serial != "abc" {
		t.Fatalf("identity = %+v ok=%v", got, ok)
	}
}
