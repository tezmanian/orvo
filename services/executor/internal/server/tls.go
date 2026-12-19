package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"

	"github.com/tezmanian/orvo/services/executor/internal/identity"
	"github.com/tezmanian/orvo/services/executor/internal/pki"
)

// Revoker tells whether a client certificate has been revoked. An error must
// be treated as "deny" (fail closed).
type Revoker interface {
	IsRevoked(cert *x509.Certificate) (bool, error)
}

// LoadTLSConfig builds the server's mTLS configuration from the PKI directory.
// It refuses to start if the PKI is missing or its permissions are too open.
func LoadTLSConfig(pkiDir string) (*tls.Config, Revoker, error) {
	if err := pki.CheckPermissions(pkiDir); err != nil {
		return nil, nil, err
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(pkiDir, pki.ServerCertFile), filepath.Join(pkiDir, pki.ServerKeyFile))
	if err != nil {
		return nil, nil, fmt.Errorf("load server certificate (run 'executor init' first): %w", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(pkiDir, pki.CACertFile))
	if err != nil {
		return nil, nil, fmt.Errorf("read CA certificate: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, nil, errors.New("CA certificate: no valid PEM certificate found")
	}
	deny := pki.NewDenyList(filepath.Join(pkiDir, pki.RevokedFile))
	// Fail at start-up if the deny list is unreadable.
	if err := deny.Check(); err != nil {
		return nil, nil, err
	}
	return NewTLSConfig(cert, pool, deny), deny, nil
}

// NewTLSConfig returns a TLS 1.3 only configuration that requires a client
// certificate signed by clientCAs and checks the deny list on every handshake.
func NewTLSConfig(serverCert tls.Certificate, clientCAs *x509.CertPool, revoker Revoker) *tls.Config {
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
	}
	// Resumed sessions skip VerifyPeerCertificate; disable them so the deny
	// list is consulted on every connection.
	cfg.SessionTicketsDisabled = true
	cfg.VerifyPeerCertificate = func(_ [][]byte, chains [][]*x509.Certificate) error {
		if len(chains) == 0 || len(chains[0]) == 0 {
			return errors.New("no verified client certificate")
		}
		// Agent certificates share the CA but never work on the API listener.
		if pki.IsAgentCert(chains[0][0]) {
			return errors.New("agent certificate not valid for the API")
		}
		revoked, err := revoker.IsRevoked(chains[0][0])
		if err != nil {
			return fmt.Errorf("deny list unavailable: %w", err)
		}
		if revoked {
			return errors.New("client certificate revoked")
		}
		return nil
	}
	return cfg
}

// identityMiddleware stores the verified client identity in the request
// context and re-checks the deny list per request, so a revoked certificate
// also stops working on kept-alive connections.
func identityMiddleware(revoker Revoker, logger *slog.Logger, next http.Handler) http.Handler {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "client certificate required"})
			return
		}
		cert := r.TLS.PeerCertificates[0]
		revoked, err := revoker.IsRevoked(cert)
		if err != nil {
			logger.Error("deny list unavailable", "err", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
			return
		}
		id := identity.FromCertificate(cert)
		if id.Type != identity.TypeAPI {
			logger.Warn("non-API client certificate rejected", "client_cn", id.CommonName, "client_serial", id.Serial)
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "certificate not valid for this endpoint"})
			return
		}
		if revoked {
			logger.Warn("revoked client certificate rejected", "client_cn", id.CommonName, "client_serial", id.Serial)
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "certificate revoked"})
			return
		}
		logger.Info("request", "client_cn", id.CommonName, "client_san", id.DNSNames,
			"client_serial", id.Serial, "method", r.Method, "path", r.URL.Path)
		next.ServeHTTP(w, r.WithContext(identity.NewContext(r.Context(), id)))
	})
}
