package agentreg

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/pki"
)

// Limits of the agent listener.
const (
	// MaxEnrolBodyBytes limits the enrolment request body.
	MaxEnrolBodyBytes = 16 << 10
	// DefaultPollWait is how long a job poll waits before answering 204.
	DefaultPollWait = 25 * time.Second
)

const (
	defaultEnrolPerIPPerMinute  = 10
	defaultEnrolGlobalPerMinute = 60
	maxTrackedIPs               = 4096
	maxAgentErrorChars          = 200
	enrolWindow                 = time.Minute
	agentAPIPrefix              = "/agent/v1"
	agentReadHeaderTimeout      = 5 * time.Second
	agentReadTimeout            = 30 * time.Second
	agentWriteTimeout           = 60 * time.Second
	agentIdleTimeout            = 60 * time.Second
	agentMaxHeaderBytes         = 16 << 10
)

var jobIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ListenerOptions configures the agent HTTP handler. Zero values select the
// defaults.
type ListenerOptions struct {
	// PollWait is the long-poll duration of GET /agent/v1/jobs.
	PollWait time.Duration
	// EnrolPerIPPerMinute and EnrolGlobalPerMinute limit enrolment attempts.
	EnrolPerIPPerMinute  int
	EnrolGlobalPerMinute int
	// Now is the clock of the rate limiter (tests).
	Now func() time.Time
	// Audit receives one entry per enrolment attempt; Logger gets operational
	// messages. Both may be nil.
	Audit  *audit.Logger
	Logger *slog.Logger
}

// Listener serves the agent API. Endpoints:
//
//	POST /agent/v1/enrol              server TLS + one-time token (no client certificate)
//	GET  /agent/v1/jobs               mTLS, long poll for the next job
//	POST /agent/v1/jobs/{id}/result   mTLS, result upload
type Listener struct {
	reg      *Registry
	hub      *Hub
	audit    *audit.Logger
	log      *slog.Logger
	pollWait time.Duration
	limiter  *rateLimiter
}

// NewListener returns the agent API handler's owner.
func NewListener(reg *Registry, hub *Hub, opts ListenerOptions) *Listener {
	if opts.PollWait <= 0 {
		opts.PollWait = DefaultPollWait
	}
	if opts.EnrolPerIPPerMinute <= 0 {
		opts.EnrolPerIPPerMinute = defaultEnrolPerIPPerMinute
	}
	if opts.EnrolGlobalPerMinute <= 0 {
		opts.EnrolGlobalPerMinute = defaultEnrolGlobalPerMinute
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Audit == nil {
		opts.Audit = audit.New(nil)
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	return &Listener{
		reg:      reg,
		hub:      hub,
		audit:    opts.Audit,
		log:      opts.Logger,
		pollWait: opts.PollWait,
		limiter:  newRateLimiter(opts.Now, opts.EnrolPerIPPerMinute, opts.EnrolGlobalPerMinute),
	}
}

// Handler returns the HTTP handler of the agent API.
func (l *Listener) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+agentAPIPrefix+"/enrol", l.handleEnrol)
	mux.HandleFunc("GET "+agentAPIPrefix+"/jobs", l.agentAuth(l.handlePoll))
	mux.HandleFunc("POST "+agentAPIPrefix+"/jobs/{id}/result", l.agentAuth(l.handleResult))
	return mux
}

// LoadTLSConfig builds the agent listener's TLS configuration from the PKI
// directory (server certificate and CA certificate; never the CA key).
func LoadTLSConfig(pkiDir string, reg *Registry) (*tls.Config, error) {
	if err := pki.CheckPermissions(pkiDir); err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(pkiDir, pki.ServerCertFile), filepath.Join(pkiDir, pki.ServerKeyFile))
	if err != nil {
		return nil, fmt.Errorf("load server certificate (run 'executor init' first): %w", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(pkiDir, pki.CACertFile))
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("CA certificate: no valid PEM certificate found")
	}
	return NewTLSConfig(cert, pool, reg.Authenticate), nil
}

// NewTLSConfig returns a TLS 1.3 only configuration. A client certificate is
// optional (enrolment has none), but a presented one must be signed by the CA
// and pass auth on every handshake: only agent certificates of known, not
// revoked agents are accepted. Endpoints that need an agent check the
// certificate again per request.
func NewTLSConfig(serverCert tls.Certificate, clientCAs *x509.CertPool, auth func(*x509.Certificate) (string, error)) *tls.Config {
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    clientCAs,
	}
	// Resumed sessions skip VerifyPeerCertificate (ADR 0008).
	cfg.SessionTicketsDisabled = true
	cfg.VerifyPeerCertificate = func(_ [][]byte, chains [][]*x509.Certificate) error {
		if len(chains) == 0 {
			return nil // no client certificate: only the enrolment endpoint works
		}
		if len(chains[0]) == 0 {
			return errors.New("no verified client certificate")
		}
		if _, err := auth(chains[0][0]); err != nil {
			return errors.New("agent certificate rejected")
		}
		return nil
	}
	return cfg
}

// NewHTTPServer wraps handler with conservative timeouts. The write timeout
// exceeds the long-poll duration. Start it with ListenAndServeTLS("", "").
func NewHTTPServer(addr string, handler http.Handler, tlsConfig *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: agentReadHeaderTimeout,
		ReadTimeout:       agentReadTimeout,
		WriteTimeout:      agentWriteTimeout,
		IdleTimeout:       agentIdleTimeout,
		MaxHeaderBytes:    agentMaxHeaderBytes,
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(r io.Reader, v any) error {
	// Read the whole (size-limited) body first so an oversized body is
	// reported as such even when it does not start with valid JSON.
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected data after JSON object")
	}
	return nil
}

// bodyError answers a body that could not be read or decoded.
func bodyError(w http.ResponseWriter, err error) {
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	writeError(w, http.StatusBadRequest, "invalid request")
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type enrolRequest struct {
	Token string `json:"token"`
	CSR   string `json:"csr"` // PEM "CERTIFICATE REQUEST"
}

type enrolResponse struct {
	AgentID     string    `json:"agentId"`
	Certificate string    `json:"certificate"` // PEM
	CA          string    `json:"ca"`          // PEM
	ExpiresAt   time.Time `json:"expiresAt"`
}

func (l *Listener) auditEnrol(ctx context.Context, agentID, outcome, reason string) {
	if agentID == "" {
		agentID = "-"
	}
	l.audit.Log(ctx, audit.Entry{
		Event:   audit.EventEnrolment,
		User:    "-",
		Role:    "-",
		Action:  "agents.agent.enrol",
		Target:  agentID,
		Outcome: outcome,
		Reason:  reason,
	})
}

func (l *Listener) handleEnrol(w http.ResponseWriter, r *http.Request) {
	if !l.limiter.allow(clientIP(r)) {
		l.auditEnrol(r.Context(), "", audit.OutcomeDenied, "rate limited")
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxEnrolBodyBytes)
	var req enrolRequest
	if err := decodeJSON(r.Body, &req); err != nil {
		l.auditEnrol(r.Context(), "", audit.OutcomeDenied, "invalid body")
		bodyError(w, err)
		return
	}
	block, _ := pem.Decode([]byte(req.CSR))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		l.auditEnrol(r.Context(), "", audit.OutcomeDenied, "invalid csr")
		writeError(w, http.StatusBadRequest, ErrInvalidCSR.Error())
		return
	}
	res, err := l.reg.Enrol(req.Token, block.Bytes)
	switch {
	case errors.Is(err, ErrInvalidToken):
		l.auditEnrol(r.Context(), "", audit.OutcomeDenied, "token rejected")
		writeError(w, http.StatusUnauthorized, ErrInvalidToken.Error())
	case errors.Is(err, ErrInvalidCSR):
		l.auditEnrol(r.Context(), "", audit.OutcomeDenied, "invalid csr")
		writeError(w, http.StatusBadRequest, ErrInvalidCSR.Error())
	case err != nil:
		l.log.Error("enrolment failed", "err", err)
		l.auditEnrol(r.Context(), "", audit.OutcomeError, "internal error")
		writeError(w, http.StatusInternalServerError, "internal error")
	default:
		l.auditEnrol(r.Context(), res.AgentID, audit.OutcomeOK, "")
		writeJSON(w, http.StatusOK, enrolResponse{
			AgentID:     res.AgentID,
			Certificate: string(res.CertPEM),
			CA:          string(res.CAPEM),
			ExpiresAt:   res.ExpiresAt,
		})
	}
}

// agentAuth checks the deny list and the registry on every request, so a
// revoked agent is also rejected on a kept-alive connection.
func (l *Listener) agentAuth(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			writeError(w, http.StatusUnauthorized, "client certificate required")
			return
		}
		id, err := l.reg.Authenticate(r.TLS.PeerCertificates[0])
		if err != nil {
			if errors.Is(err, ErrUnavailable) {
				l.log.Error("agent registry unavailable", "err", err)
				writeError(w, http.StatusServiceUnavailable, "unavailable")
				return
			}
			l.log.Warn("agent request rejected", "reason", err.Error())
			writeError(w, http.StatusForbidden, "certificate rejected")
			return
		}
		next(w, r, id)
	}
}

func (l *Listener) handlePoll(w http.ResponseWriter, r *http.Request, agentID string) {
	ctx, cancel := context.WithTimeout(r.Context(), l.pollWait)
	defer cancel()
	job, err := l.hub.Next(ctx, agentID)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, job)
	case errors.Is(err, ErrAgentRevoked):
		writeError(w, http.StatusForbidden, "certificate rejected")
	default: // poll timeout or the agent went away
		w.WriteHeader(http.StatusNoContent)
	}
}

type resultRequest struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data,omitempty"`
	Error string          `json:"error,omitempty"`
}

func (l *Listener) handleResult(w http.ResponseWriter, r *http.Request, agentID string) {
	jobID := r.PathValue("id")
	if !jobIDRE.MatchString(jobID) {
		writeError(w, http.StatusBadRequest, "invalid job id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxResultBytes)
	var req resultRequest
	if err := decodeJSON(r.Body, &req); err != nil {
		bodyError(w, err)
		return
	}
	if len(req.Error) > maxAgentErrorChars || (req.OK && len(req.Data) == 0) {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	switch err := l.hub.Complete(agentID, jobID, req.OK, req.Data); {
	case errors.Is(err, ErrUnknownJob):
		writeError(w, http.StatusNotFound, "unknown job")
	case errors.Is(err, ErrInvalidResult):
		writeError(w, http.StatusUnprocessableEntity, "result does not match the action schema")
	case err != nil:
		writeError(w, http.StatusInternalServerError, "internal error")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

type window struct {
	start time.Time
	n     int
}

// rateLimiter is a fixed-window limiter per source IP plus a global cap. It
// is fail closed when it tracks too many sources.
type rateLimiter struct {
	mu     sync.Mutex
	now    func() time.Time
	perIP  int
	global int
	ips    map[string]*window
	g      window
}

func newRateLimiter(now func() time.Time, perIP, global int) *rateLimiter {
	return &rateLimiter{now: now, perIP: perIP, global: global, ips: map[string]*window{}}
}

func (rl *rateLimiter) allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.now()
	if now.Sub(rl.g.start) >= enrolWindow {
		rl.g = window{start: now}
	}
	if rl.g.n >= rl.global {
		return false
	}
	w := rl.ips[ip]
	if w == nil || now.Sub(w.start) >= enrolWindow {
		if w == nil && len(rl.ips) >= maxTrackedIPs {
			for k, v := range rl.ips {
				if now.Sub(v.start) >= enrolWindow {
					delete(rl.ips, k)
				}
			}
			if len(rl.ips) >= maxTrackedIPs {
				return false
			}
		}
		w = &window{start: now}
		rl.ips[ip] = w
	}
	if w.n >= rl.perIP {
		return false
	}
	w.n++
	rl.g.n++
	return true
}
