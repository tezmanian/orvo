// Package server contains the HTTP surface of the Orvo executor.
//
// The executor is the only component that holds infrastructure credentials
// (Docker socket, Proxmox tokens, kubeconfigs, ...). It exposes a small, fixed
// set of actions to the API and re-checks authorisation itself. See
// docs/decisions/0002-executor-holds-credentials.md.
//
// Rules for this package:
//   - Standard library only, unless a decision record allows a dependency.
//   - No generic "run this command" endpoint. Every action is explicit.
//   - Never log secret values.
package server

import (
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// Version is set at build time via -ldflags "-X .../server.Version=...".
var Version = "dev"

type healthResponse struct {
	Status  string `json:"status"`
	Service string `json:"service"`
	Version string `json:"version"`
}

// New returns the executor's HTTP handler. Every request must carry a verified
// client certificate that is not revoked; the client identity is available to
// handlers through identity.FromContext. dispatcher may be nil (no action
// endpoints).
func New(revoker Revoker, dispatcher *action.Dispatcher, logger *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", handleHealth)
	if dispatcher != nil {
		mux.HandleFunc("POST /confirmations", handleConfirmation(dispatcher))
		mux.HandleFunc("POST /actions", handleAction(dispatcher))
		mux.HandleFunc("POST /actions/stream", handleStream(dispatcher, streamWriteTimeout))
	}
	return identityMiddleware(revoker, logger, mux)
}

// NewHTTPServer wraps the handler with conservative timeouts. Start it with
// ListenAndServeTLS("", ""); tlsConfig carries the certificates. There is no
// plain-HTTP mode.
func NewHTTPServer(addr string, handler http.Handler, tlsConfig *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, healthResponse{Status: "ok", Service: "executor", Version: Version})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
