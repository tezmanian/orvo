// Package identity carries the authenticated client identity (taken from the
// verified mTLS client certificate) through the request context, so handlers
// can use it for authorisation and logging.
package identity

import (
	"context"
	"crypto/x509"

	"github.com/tezmanian/orvo/services/executor/internal/pki"
)

// Types of client identity. The API listener only accepts TypeAPI, the agent
// listener only TypeAgent (ADR 0013).
const (
	TypeAPI   = "api"
	TypeAgent = "agent"
)

// Identity describes the client that presented a verified certificate. Serial
// is the certificate serial number in hex. AgentID is only set for
// TypeAgent.
type Identity struct {
	Type       string
	CommonName string
	DNSNames   []string
	Serial     string
	AgentID    string
}

type ctxKey struct{}

// FromCertificate builds an Identity from a verified client certificate. A
// certificate that claims an agent identity is always TypeAgent, even if it is
// malformed (AgentID stays empty then).
func FromCertificate(c *x509.Certificate) Identity {
	id := Identity{
		Type:       TypeAPI,
		CommonName: c.Subject.CommonName,
		DNSNames:   append([]string(nil), c.DNSNames...),
		Serial:     c.SerialNumber.Text(16),
	}
	if pki.IsAgentCert(c) {
		id.Type = TypeAgent
		id.AgentID, _ = pki.AgentID(c)
	}
	return id
}

// NewContext returns a context carrying id.
func NewContext(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// FromContext returns the identity stored by the server middleware.
func FromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(ctxKey{}).(Identity)
	return id, ok
}
