package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Agent certificates (ADR 0013). They are signed by the executor CA like the
// API client certificate, but carry their own identity: CN "orvo-agent-<id>",
// organisation "Orvo-Agent" and the URI SAN "urn:orvo:agent:<id>". They never
// carry the DNS SAN "orvo-api". Both listeners check the identity, so an agent
// certificate is never accepted as an API client certificate and vice versa.
const (
	// AgentRevokedFile is the deny list of agent certificates (pki directory).
	AgentRevokedFile = "agent-revoked.json"

	// AgentOrganization is the organisation of every agent certificate.
	AgentOrganization = "Orvo-Agent"

	agentCNPrefix  = "orvo-agent-"
	agentURIPrefix = "urn:orvo:agent:"

	// AgentValidity is the lifetime of an agent certificate.
	AgentValidity = leafValidity
)

var agentIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ValidAgentID reports whether id has the shape of an agent ID.
func ValidAgentID(id string) bool { return agentIDRE.MatchString(id) }

// NewAgentID returns a random agent ID (16 bytes, hex).
func NewAgentID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate agent id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// IsAgentCert reports whether c claims an agent identity (by CN prefix,
// organisation or URI SAN). It is deliberately broad: anything that looks like
// an agent certificate must never be accepted as an API client.
func IsAgentCert(c *x509.Certificate) bool {
	if strings.HasPrefix(c.Subject.CommonName, agentCNPrefix) {
		return true
	}
	for _, o := range c.Subject.Organization {
		if o == AgentOrganization {
			return true
		}
	}
	for _, u := range c.URIs {
		if strings.HasPrefix(u.String(), agentURIPrefix) {
			return true
		}
	}
	return false
}

// AgentID returns the agent ID of a well-formed agent certificate: CN, URI SAN
// and organisation agree, the ID is valid, the only extended key usage is
// clientAuth and there is no DNS SAN.
func AgentID(c *x509.Certificate) (string, bool) {
	if len(c.URIs) != 1 || len(c.DNSNames) != 0 {
		return "", false
	}
	uri := c.URIs[0].String()
	if !strings.HasPrefix(uri, agentURIPrefix) {
		return "", false
	}
	id := strings.TrimPrefix(uri, agentURIPrefix)
	if !ValidAgentID(id) || c.Subject.CommonName != agentCNPrefix+id {
		return "", false
	}
	if len(c.Subject.Organization) != 1 || c.Subject.Organization[0] != AgentOrganization {
		return "", false
	}
	if len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		return "", false
	}
	return id, true
}

// ParseAgentCSR parses a DER certificate request, verifies its signature and
// returns the public key. Only ECDSA P-256 keys are accepted. Everything else
// in the request (subject, SANs, extensions) is ignored by the executor.
func ParseAgentCSR(der []byte) (*ecdsa.PublicKey, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, errors.New("invalid certificate request")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, errors.New("invalid certificate request signature")
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("certificate request key must be ECDSA P-256")
	}
	return pub, nil
}

// Signer issues agent certificates. It is the only component that holds the
// CA key; the key is never exposed and never logged.
type Signer struct {
	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey
}

// LoadSigner loads the CA for signing. It fails closed if the PKI directory or
// any private key (including the CA key) is accessible by group or others.
func LoadSigner(pkiDir string) (*Signer, error) {
	if err := CheckPermissions(pkiDir); err != nil {
		return nil, err
	}
	cert, key, err := loadCA(filepath.Clean(pkiDir))
	if err != nil {
		return nil, err
	}
	return &Signer{ca: cert, caKey: key}, nil
}

// CACertPEM returns the PEM encoded CA certificate (public).
func (s *Signer) CACertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.ca.Raw})
}

// IssueAgent signs a client certificate for pub. The identity is set by the
// executor alone.
func (s *Signer) IssueAgent(pub *ecdsa.PublicKey, agentID string, now time.Time) ([]byte, *x509.Certificate, error) {
	if !ValidAgentID(agentID) {
		return nil, nil, errors.New("invalid agent id")
	}
	serial, err := newSerial()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: agentCNPrefix + agentID, Organization: []string{AgentOrganization}},
		NotBefore:    now.Add(-clockSkewAllow),
		NotAfter:     now.Add(AgentValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{{Scheme: "urn", Opaque: "orvo:agent:" + agentID}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.ca, pub, s.caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create agent certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parse agent certificate: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert, nil
}
