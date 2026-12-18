// Package identity carries the authenticated client identity (taken from the
// verified mTLS client certificate) through the request context, so handlers
// can use it for authorisation and logging.
package identity

import (
	"context"
	"crypto/x509"
)

// Identity describes the client that presented a verified certificate. Serial
// is the certificate serial number in hex.
type Identity struct {
	CommonName string
	DNSNames   []string
	Serial     string
}

type ctxKey struct{}

// FromCertificate builds an Identity from a verified client certificate.
func FromCertificate(c *x509.Certificate) Identity {
	return Identity{
		CommonName: c.Subject.CommonName,
		DNSNames:   append([]string(nil), c.DNSNames...),
		Serial:     c.SerialNumber.Text(16),
	}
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
