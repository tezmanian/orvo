package unifi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/credstore"
)

const (
	// maxResponseBytes caps the size of any controller response.
	maxResponseBytes int64 = 4 << 20

	// maxCredentialField caps each field of a unifi.login secret.
	maxCredentialField = 1024

	defaultSite = "default"
)

// siteRE restricts the site parameter so it cannot carry path separators or
// query syntax.
var siteRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// Secrets is the narrow view of the credential store the client needs.
// *credstore.Store implements it.
type Secrets interface {
	List() []credstore.Meta
	Decrypt(id string) ([]byte, error)
}

var (
	errPinMismatch = errors.New("certificate fingerprint does not match the pin")
	errNoCert      = errors.New("no server certificate presented")
)

// Client is a UniFi Network client for one controller. It has no generic
// request method: reads go through get (GET only, fixed paths built from the
// variant prefix); the only other request is the login POST of the
// username/password fallback, sent to one fixed path with a fixed body shape.
type Client struct {
	name    string
	base    string
	prefix  string // "/proxy/network" for UniFi OS, "" for classic
	loginP  string
	credID  string
	secrets Secrets

	http    *http.Client
	jar     http.CookieJar
	timeout time.Duration
	maxBody int64

	mu       sync.Mutex // guards the session fields below
	loggedIn bool
	gen      int
	csrf     string
}

// NewClient builds a client for a validated endpoint. It does not contact the
// controller or read the credential, so an unreachable controller is not an
// error here.
func NewClient(ep Endpoint, secrets Secrets) (*Client, error) {
	base, err := ep.baseURL()
	if err != nil {
		return nil, err
	}
	tlsCfg, err := tlsConfig(ep)
	if err != nil {
		return nil, err
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("cookie jar: %w", err)
	}
	c := &Client{name: ep.Name, base: base, credID: ep.Credential, secrets: secrets, jar: jar, timeout: ep.timeout(), maxBody: maxResponseBytes}
	switch ep.Variant {
	case VariantUniFiOS:
		c.prefix, c.loginP = "/proxy/network", "/api/auth/login"
	case VariantClassic:
		c.prefix, c.loginP = "", "/api/login"
	default:
		return nil, errors.New("unknown variant")
	}
	tr := &http.Transport{TLSClientConfig: tlsCfg, TLSHandshakeTimeout: c.timeout, MaxIdleConns: 2}
	tr.Proxy = nil // never use a proxy from the environment
	c.http = &http.Client{Transport: tr, Jar: jar}
	// Redirects are never followed: a 3xx is reported as an error.
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

// tlsConfig builds the TLS configuration of an endpoint.
//
// CA mode: the standard chain and host name verification against the
// configured CA file.
//
// Pin mode: controllers are usually self-signed, so the standard chain check
// would always reject them. InsecureSkipVerify is therefore set to true, but
// only together with VerifyConnection, which replaces the chain check with a
// constant-time comparison of the SHA-256 of the leaf certificate (DER)
// against the configured pin. The pin takes the place of the chain: whoever
// holds the key of the pinned certificate is trusted. The check fails closed
// (no certificate, wrong pin, malformed pin).
func tlsConfig(ep Endpoint) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	switch {
	case ep.CACert != "" && ep.FingerprintSHA256 != "":
		return nil, errors.New("caCert and fingerprintSha256 are mutually exclusive")
	case ep.CACert != "":
		pemBytes, err := os.ReadFile(ep.CACert)
		if err != nil {
			return nil, fmt.Errorf("read caCert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("caCert contains no valid PEM certificate")
		}
		cfg.RootCAs = pool
	case ep.FingerprintSHA256 != "":
		pin, err := ep.fingerprint()
		if err != nil {
			return nil, err
		}
		cfg.InsecureSkipVerify = true //nolint:gosec // replaced by VerifyConnection below, which fails closed
		cfg.VerifyConnection = pinVerifier(pin)
	default:
		return nil, errors.New("a TLS trust anchor is required")
	}
	return cfg, nil
}

// pinVerifier returns a VerifyConnection callback that accepts only a leaf
// certificate whose SHA-256 equals pin.
func pinVerifier(pin []byte) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(pin) != sha256.Size {
			return errPinMismatch
		}
		if len(cs.PeerCertificates) == 0 {
			return errNoCert
		}
		sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
		if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
			return errPinMismatch
		}
		return nil
	}
}

// credential is the parsed secret of a unifi.login entry: either an API key
// or a username/password pair.
type credential struct {
	APIKey   string `json:"apiKey"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// parseCredential validates the secret format. Error texts never contain
// secret material.
func parseCredential(raw []byte) (credential, error) {
	bad := errors.New("invalid credential format")
	var c credential
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return credential{}, bad
	}
	if _, err := dec.Token(); err != io.EOF {
		return credential{}, bad
	}
	for _, f := range []string{c.APIKey, c.Username, c.Password} {
		if len(f) > maxCredentialField {
			return credential{}, bad
		}
	}
	switch {
	case c.APIKey != "" && c.Username == "" && c.Password == "":
		if !printable(c.APIKey) {
			return credential{}, bad
		}
	case c.APIKey == "" && c.Username != "" && c.Password != "":
	default:
		return credential{}, bad
	}
	return c, nil
}

func credentialError(reason string) *action.Error {
	return &action.Error{Code: action.CodeUpstreamError, Message: "unifi credential unavailable", Reason: reason}
}

// loadCredential reads the secret from the store on every use, so a rotated
// credential takes effect without a restart.
func (c *Client) loadCredential() (credential, *action.Error) {
	var typ string
	found := false
	for _, m := range c.secrets.List() {
		if m.ID == c.credID {
			typ, found = m.Type, true
			break
		}
	}
	if !found {
		return credential{}, credentialError("credential entry not found")
	}
	if typ != credstore.TypeUnifiLogin {
		return credential{}, credentialError("credential entry has the wrong type")
	}
	raw, err := c.secrets.Decrypt(c.credID)
	if err != nil {
		return credential{}, credentialError("credential could not be read")
	}
	cred, err := parseCredential(raw)
	for i := range raw {
		raw[i] = 0
	}
	if err != nil {
		return credential{}, credentialError("credential has an invalid format")
	}
	return cred, nil
}

// ListSites returns the controller's sites.
func (c *Client) ListSites(ctx context.Context) (SiteList, error) {
	body, err := c.get(ctx, c.prefix+"/api/self/sites")
	if err != nil {
		return SiteList{}, err
	}
	in, derr := decodeData[upstreamSite](body)
	if derr != nil {
		return SiteList{}, badResponse(derr)
	}
	return mapSites(in), nil
}

// ListDevices returns the devices of a site ("" means "default").
func (c *Client) ListDevices(ctx context.Context, site string) (DeviceList, error) {
	site, err := checkSite(site)
	if err != nil {
		return DeviceList{}, err
	}
	body, err := c.get(ctx, c.prefix+"/api/s/"+url.PathEscape(site)+"/stat/device")
	if err != nil {
		return DeviceList{}, err
	}
	in, derr := decodeData[upstreamDevice](body)
	if derr != nil {
		return DeviceList{}, badResponse(derr)
	}
	return mapDevices(site, in), nil
}

// ListClients returns the active clients of a site ("" means "default").
func (c *Client) ListClients(ctx context.Context, site string) (ClientList, error) {
	site, err := checkSite(site)
	if err != nil {
		return ClientList{}, err
	}
	body, err := c.get(ctx, c.prefix+"/api/s/"+url.PathEscape(site)+"/stat/sta")
	if err != nil {
		return ClientList{}, err
	}
	in, derr := decodeData[upstreamClient](body)
	if derr != nil {
		return ClientList{}, badResponse(derr)
	}
	return mapClients(site, in), nil
}

func checkSite(site string) (string, error) {
	if site == "" {
		return defaultSite, nil
	}
	if !siteRE.MatchString(site) {
		return "", &action.Error{Code: action.CodeInvalidParams, Message: "invalid site", Reason: "site does not match the allowed pattern"}
	}
	return site, nil
}

func badResponse(err error) *action.Error {
	return &action.Error{Code: action.CodeUpstreamError, Message: "unifi controller returned an invalid response", Reason: err.Error()}
}

func upstreamErr(reason string) *action.Error {
	return &action.Error{Code: action.CodeUpstreamError, Message: "unifi controller returned an error", Reason: reason}
}

// get is the only read function of the package. It sends a GET request to a
// fixed path, authenticates, applies timeout and size limit, checks the
// content type and maps every failure to an action error without secrets.
func (c *Client) get(ctx context.Context, path string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	for attempt := 0; ; attempt++ {
		cred, aerr := c.loadCredential()
		if aerr != nil {
			return nil, aerr
		}
		gen := 0
		if cred.APIKey == "" {
			var err error
			if gen, err = c.ensureLogin(ctx, cred); err != nil {
				return nil, err
			}
		}
		status, ctype, body, err := c.doGet(ctx, path, cred)
		if err != nil {
			return nil, err
		}
		if status == http.StatusUnauthorized && cred.APIKey == "" && attempt == 0 {
			// The session expired: log in again exactly once.
			c.invalidate(gen)
			continue
		}
		switch {
		case status == http.StatusUnauthorized || status == http.StatusForbidden:
			return nil, upstreamErr(fmt.Sprintf("authentication rejected (status %d)", status))
		case status == http.StatusNotFound:
			return nil, &action.Error{Code: action.CodeNotFound, Message: "not found", Reason: "controller returned 404"}
		case status != http.StatusOK:
			return nil, upstreamErr(fmt.Sprintf("controller returned status %d", status))
		}
		if mt, _, perr := mime.ParseMediaType(ctype); perr != nil || mt != "application/json" {
			return nil, upstreamErr("unexpected content type")
		}
		return body, nil
	}
}

func (c *Client) doGet(ctx context.Context, path string, cred credential) (int, string, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return 0, "", nil, &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "build request failed"}
	}
	req.Header.Set("Accept", "application/json")
	if cred.APIKey != "" {
		req.Header.Set("X-API-KEY", cred.APIKey)
	} else if t := c.csrfToken(); t != "" {
		req.Header.Set("X-CSRF-Token", t)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, "", nil, mapTransportError(ctx, err)
	}
	defer resp.Body.Close()
	c.rememberCSRF(resp.Header)
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, "", nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
	if err != nil {
		return 0, "", nil, mapTransportError(ctx, err)
	}
	if int64(len(body)) > c.maxBody {
		return 0, "", nil, upstreamErr("response too large")
	}
	return resp.StatusCode, resp.Header.Get("Content-Type"), body, nil
}

// ensureLogin makes sure a session exists and returns its generation.
func (c *Client) ensureLogin(ctx context.Context, cred credential) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loggedIn {
		return c.gen, nil
	}
	if err := c.login(ctx, cred); err != nil {
		return 0, err
	}
	c.loggedIn = true
	c.gen++
	return c.gen, nil
}

// invalidate drops the session of generation gen (no-op if a newer session
// already exists).
func (c *Client) invalidate(gen int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen == gen {
		c.loggedIn = false
		c.csrf = ""
	}
}

// login is the only non-GET request of the package: a POST to the fixed login
// path of the variant with a fixed body shape. The caller holds c.mu.
func (c *Client) login(ctx context.Context, cred credential) error {
	payload, err := json.Marshal(struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}{cred.Username, cred.Password})
	if err != nil {
		return &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "encode login failed"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+c.loginP, bytes.NewReader(payload))
	if err != nil {
		return &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "build request failed"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return mapTransportError(ctx, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return upstreamErr(fmt.Sprintf("login rejected (status %d)", resp.StatusCode))
	}
	t := resp.Header.Get("X-CSRF-Token")
	if t == "" {
		if u, perr := url.Parse(c.base); perr == nil {
			for _, ck := range c.jar.Cookies(u) {
				if ck.Name == "csrf_token" {
					t = ck.Value
				}
			}
		}
	}
	c.csrf = t
	return nil
}

func (c *Client) csrfToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.csrf
}

// rememberCSRF picks up a rotated token announced by the controller.
func (c *Client) rememberCSRF(h http.Header) {
	if t := h.Get("X-Updated-CSRF-Token"); t != "" {
		c.mu.Lock()
		c.csrf = t
		c.mu.Unlock()
	}
}

// mapTransportError maps a transport failure to a fixed category. The error
// text of net/http (url.Error) contains the URL and is never forwarded.
func mapTransportError(ctx context.Context, err error) *action.Error {
	var (
		ne      net.Error
		unknown x509.UnknownAuthorityError
		host    x509.HostnameError
		invalid x509.CertificateInvalidError
		cv      *tls.CertificateVerificationError
	)
	switch {
	case errors.Is(err, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded || (errors.As(err, &ne) && ne.Timeout()):
		return &action.Error{Code: action.CodeUpstreamTimeout, Message: "unifi controller timed out", Reason: "request timed out"}
	case errors.Is(err, errPinMismatch), errors.Is(err, errNoCert):
		return unavailable("tls certificate pin mismatch")
	case errors.As(err, &unknown), errors.As(err, &host), errors.As(err, &invalid), errors.As(err, &cv):
		return unavailable("tls certificate verification failed")
	case errors.Is(err, http.ErrUseLastResponse):
		return unavailable("redirect refused")
	}
	return unavailable("connection failed")
}

func unavailable(reason string) *action.Error {
	return &action.Error{Code: action.CodeUpstreamUnavailable, Message: "unifi controller unreachable", Reason: reason}
}
