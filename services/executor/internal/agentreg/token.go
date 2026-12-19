package agentreg

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/pki"
)

// Enrolment token parameters (ADR 0013).
const (
	// TokenTTL is the validity of an enrolment token.
	TokenTTL = 15 * time.Minute
	// MaxOpenTokens limits the number of unused, unexpired tokens.
	MaxOpenTokens = 10

	tokenBytes    = 32
	maxTokenChars = 128
)

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func pruneTokens(tokens []tokenRecord, now time.Time) []tokenRecord {
	kept := make([]tokenRecord, 0, len(tokens))
	for _, t := range tokens {
		if now.Before(t.ExpiresAt) {
			kept = append(kept, t)
		}
	}
	return kept
}

// CreateToken issues a one-time enrolment token for an agent called name. The
// plaintext token is returned once; only its SHA-256 hash is stored. It is
// never logged.
func (r *Registry) CreateToken(name string) (string, time.Time, error) {
	if !NameRE.MatchString(name) {
		return "", time.Time{}, ErrInvalidName
	}
	raw := make([]byte, tokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, fmt.Errorf("generate token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)

	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	next := r.data.clone()
	next.Tokens = pruneTokens(next.Tokens, now)
	if len(next.Tokens) >= MaxOpenTokens {
		return "", time.Time{}, ErrTooManyTokens
	}
	exp := now.Add(TokenTTL)
	next.Tokens = append(next.Tokens, tokenRecord{Hash: hashToken(token), Name: name, ExpiresAt: exp})
	if err := r.commit(next); err != nil {
		return "", time.Time{}, err
	}
	return token, exp.UTC(), nil
}

// findToken returns the index of the valid token record matching token, or -1.
// It compares against every record in constant time per comparison and never
// reveals why a token was rejected.
func (r *Registry) findToken(token string, now time.Time) int {
	if len(token) == 0 || len(token) > maxTokenChars {
		return -1
	}
	h := []byte(hashToken(token))
	idx := -1
	for i, t := range r.data.Tokens {
		if subtle.ConstantTimeCompare(h, []byte(t.Hash)) == 1 && now.Before(t.ExpiresAt) {
			idx = i
		}
	}
	return idx
}

// Enrolment is the result of a successful enrolment.
type Enrolment struct {
	AgentID   string
	Name      string
	CertPEM   []byte
	CAPEM     []byte
	ExpiresAt time.Time
}

// Enrol exchanges a one-time token and a certificate request (DER) for an
// agent certificate. The executor takes only the public key from the request
// (ECDSA P-256) and sets subject, URI SAN and key usage itself.
//
// The token is consumed and the removal persisted before any certificate is
// issued. If that write fails, nothing is issued (fail closed). A crash
// between consumption and registration burns the token without creating an
// agent; the admin creates a new one.
func (r *Registry) Enrol(token string, csrDER []byte) (*Enrolment, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()

	idx := r.findToken(token, now)
	if idx < 0 {
		return nil, ErrInvalidToken
	}
	rec := r.data.Tokens[idx]
	if len(r.data.Agents) >= maxAgents {
		return nil, ErrTooManyAgents
	}
	pub, err := pki.ParseAgentCSR(csrDER)
	if err != nil {
		return nil, ErrInvalidCSR
	}
	id, err := pki.NewAgentID()
	if err != nil {
		return nil, err
	}

	next := r.data.clone()
	next.Tokens = removeToken(pruneTokens(next.Tokens, now), rec.Hash)
	if err := r.commit(next); err != nil {
		return nil, fmt.Errorf("consume enrolment token: %w", err)
	}

	certPEM, cert, err := r.signer.IssueAgent(pub, id, now)
	if err != nil {
		return nil, err
	}
	next = r.data.clone()
	next.Agents = append(next.Agents, Agent{ID: id, Name: rec.Name, Serial: pki.SerialString(cert), EnrolledAt: now.UTC()})
	if err := r.commit(next); err != nil {
		return nil, fmt.Errorf("register agent: %w", err)
	}
	return &Enrolment{AgentID: id, Name: rec.Name, CertPEM: certPEM, CAPEM: r.signer.CACertPEM(), ExpiresAt: cert.NotAfter.UTC()}, nil
}

func removeToken(tokens []tokenRecord, hash string) []tokenRecord {
	out := make([]tokenRecord, 0, len(tokens))
	for _, t := range tokens {
		if t.Hash != hash {
			out = append(out, t)
		}
	}
	return out
}
