// Package enrol exchanges a one-time enrolment token for an agent certificate.
//
// The trust anchor is either a CA certificate file (the default) or the
// SHA-256 fingerprint of the executor CA. The private key is generated here,
// only a CSR leaves the host, and nothing is persisted until the answer of the
// executor has been validated completely.
package enrol

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/tezmanian/orvo/services/agent/internal/state"
)

const (
	enrolPath       = "/agent/v1/enrol"
	agentURIPrefix  = "urn:orvo:agent:"
	maxResponseSize = 64 << 10
	maxCAFileSize   = 64 << 10
	maxTokenLen     = 512
	requestTimeout  = 30 * time.Second
)

var (
	agentIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

	// ErrTokenRejected is returned when the executor answers 401. The text is
	// deliberately generic: the token may be wrong, expired or already used.
	ErrTokenRejected = errors.New("enrolment rejected: token invalid, expired or already used")
)

// Options configures one enrolment.
type Options struct {
	// ExecutorURL is the https URL of the agent listener.
	ExecutorURL string
	// CAFile is a PEM file with the executor CA certificate (default anchor).
	CAFile string
	// CAFingerprint is the SHA-256 fingerprint of the executor CA (hex, optional
	// colons). Exactly one of CAFile and CAFingerprint must be set.
	CAFingerprint string
	// Token is the one-time enrolment token. It is never logged.
	Token string
	// Store receives the result.
	Store *state.Store
	// Logger may be nil.
	Logger *slog.Logger
	// Now is the clock for certificate validity checks (default time.Now).
	Now func() time.Time
}

// Run enrols the agent and returns its agent ID.
func Run(ctx context.Context, o Options) (string, error) {
	if o.Store == nil {
		return "", errors.New("enrol: no state store")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	log := o.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if o.Token == "" || len(o.Token) > maxTokenLen {
		return "", errors.New("enrol: token missing or too long")
	}
	if (o.CAFile == "") == (o.CAFingerprint == "") {
		return "", errors.New("enrol: set exactly one of the CA file and the CA fingerprint")
	}
	u, err := url.Parse(o.ExecutorURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return "", errors.New("enrol: executor must be an https URL")
	}
	if o.Store.HasCertificate() {
		return "", state.ErrAlreadyEnrolled
	}

	// 1. Trust anchor. Without a verified anchor nothing is sent.
	var anchor []*x509.Certificate
	if o.CAFile != "" {
		anchor, err = readCAFile(o.CAFile)
	} else {
		var want []byte
		want, err = parseFingerprint(o.CAFingerprint)
		if err == nil {
			var ca *x509.Certificate
			ca, err = fetchPinnedCA(ctx, u, want, o.Now)
			if ca != nil {
				anchor = []*x509.Certificate{ca}
			}
		}
	}
	if err != nil {
		return "", err
	}
	pool := x509.NewCertPool()
	var anchorPEM []byte
	for _, c := range anchor {
		pool.AddCert(c)
		anchorPEM = append(anchorPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}

	// 2. Key and CSR. The key stays in memory until the answer is validated.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", fmt.Errorf("enrol: generate key: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "orvo-agent"},
	}, key)
	if err != nil {
		return "", fmt.Errorf("enrol: create CSR: %w", err)
	}
	body, err := json.Marshal(map[string]string{
		"token": o.Token,
		"csr":   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
	})
	if err != nil {
		return "", errors.New("enrol: encode request")
	}

	// 3. Request over TLS 1.3 against the anchor only. A token that reaches the
	// server is burnt even if the exchange fails afterwards; never retry.
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: u.Hostname(),
	}
	transport := &http.Transport{}
	transport.TLSClientConfig = tlsCfg
	transport.DisableKeepAlives = true
	client := &http.Client{}
	client.Transport = transport
	client.Timeout = requestTimeout
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	endpoint := strings.TrimRight(u.String(), "/") + enrolPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", errors.New("enrol: build request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("enrol: request failed: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return "", ErrTokenRejected
	case resp.StatusCode != http.StatusOK:
		return "", fmt.Errorf("enrol: unexpected status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil || len(raw) > maxResponseSize {
		return "", errors.New("enrol: invalid response")
	}

	// 4. Validate the answer completely, then persist.
	id, certPEM, err := validateResponse(raw, key, pool, o.Now())
	if err != nil {
		return "", err
	}
	if err := o.Store.Save(state.Material{Key: key, CertPEM: certPEM, CAPEM: anchorPEM, AgentID: id}); err != nil {
		return "", err
	}
	log.Info("enrolment complete", "agentId", id)
	return id, nil
}

type response struct {
	AgentID     string `json:"agentId"`
	Certificate string `json:"certificate"`
	CA          string `json:"ca"`
	ExpiresAt   string `json:"expiresAt"`
}

func validateResponse(raw []byte, key *ecdsa.PrivateKey, roots *x509.CertPool, now time.Time) (string, []byte, error) {
	bad := errors.New("enrol: response rejected (invalid certificate)")
	var r response
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return "", nil, errors.New("enrol: invalid response")
	}
	if !agentIDRE.MatchString(r.AgentID) {
		return "", nil, bad
	}
	block, rest := pem.Decode([]byte(r.Certificate))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return "", nil, bad
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", nil, bad
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return "", nil, bad
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		return "", nil, bad
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != agentURIPrefix+r.AgentID {
		return "", nil, bad
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return "", nil, bad
	}
	return r.AgentID, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), nil
}

// readCAFile reads PEM certificates that must all be CA certificates.
func readCAFile(path string) ([]*x509.Certificate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("enrol: open CA file: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCAFileSize+1))
	if err != nil || len(data) > maxCAFileSize {
		return nil, errors.New("enrol: cannot read CA file")
	}
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, errors.New("enrol: CA file must only contain certificates")
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !c.IsCA || !c.BasicConstraintsValid {
			return nil, errors.New("enrol: CA file contains an invalid or non-CA certificate")
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("enrol: CA file contains no certificate")
	}
	return certs, nil
}

// parseFingerprint accepts 64 hex digits, optionally separated by colons.
func parseFingerprint(s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(s), ":", ""))
	if err != nil || len(b) != sha256.Size {
		return nil, errors.New("enrol: CA fingerprint must be a SHA-256 fingerprint (64 hex digits)")
	}
	return b, nil
}

// fetchPinnedCA connects to the executor only to learn its CA. The handshake
// runs with InsecureSkipVerify, but VerifyPeerCertificate then requires that
// the presented chain contains a CA certificate with exactly the pinned
// fingerprint (constant-time comparison) and that the server certificate
// verifies against that CA alone, including the host name. If any of this
// fails, the handshake aborts and no token is ever sent.
func fetchPinnedCA(ctx context.Context, u *url.URL, want []byte, now func() time.Time) (*x509.Certificate, error) {
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	var pinned *x509.Certificate
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		ServerName: host,
	}
	// Verification is done in VerifyPeerCertificate; see above.
	cfg.InsecureSkipVerify = true
	cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		ca, err := verifyAgainstPinnedCA(rawCerts, want, host, now())
		if err != nil {
			return err
		}
		pinned = ca
		return nil
	}
	dialCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	d := tls.Dialer{Config: cfg}
	conn, err := d.DialContext(dialCtx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, fmt.Errorf("enrol: cannot establish trust via CA fingerprint: %w", err)
	}
	_ = conn.Close()
	if pinned == nil {
		return nil, errors.New("enrol: CA fingerprint did not match")
	}
	return pinned, nil
}

func verifyAgainstPinnedCA(rawCerts [][]byte, want []byte, host string, now time.Time) (*x509.Certificate, error) {
	if len(rawCerts) == 0 || len(rawCerts) > 8 {
		return nil, errors.New("enrol: unexpected certificate chain")
	}
	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for _, raw := range rawCerts {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, errors.New("enrol: unparsable certificate in chain")
		}
		certs = append(certs, c)
	}
	leaf := certs[0]
	var ca *x509.Certificate
	for _, c := range certs {
		sum := sha256.Sum256(c.Raw)
		if subtle.ConstantTimeCompare(sum[:], want) == 1 {
			ca = c
		}
	}
	if ca == nil {
		return nil, errors.New("enrol: CA fingerprint did not match any certificate of the server")
	}
	if !ca.IsCA || !ca.BasicConstraintsValid || ca.Equal(leaf) {
		return nil, errors.New("enrol: certificate with the pinned fingerprint is not a usable CA")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		if !c.Equal(ca) {
			inter.AddCert(c)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return nil, fmt.Errorf("enrol: server certificate does not verify against the pinned CA: %w", err)
	}
	return ca, nil
}
