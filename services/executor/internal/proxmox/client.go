package proxmox

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/credstore"
)

const (
	// apiPrefix is prepended to every path.
	apiPrefix = "/api2/json"

	// maxResponseBytes caps the size of any Proxmox response.
	maxResponseBytes int64 = 8 << 20
)

// tokenRE is the format of a stored token secret: user@realm!tokenname=uuid.
var tokenRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,64}![A-Za-z0-9._-]{1,64}=[0-9A-Fa-f-]{16,64}$`)

// SecretSource is the part of the credential store the client needs.
type SecretSource interface {
	List() []credstore.Meta
	Decrypt(id string) ([]byte, error)
}

// Client is a Proxmox VE API client for one cluster. It has no generic
// request method: reads go through get (GET only, fixed paths), the power
// actions through post (POST only, fixed status paths, verb allowlist).
type Client struct {
	base         string
	http         *http.Client
	secrets      SecretSource
	credentialID string
	timeout      time.Duration
	maxBody      int64

	// pollInterval and pollDeadline control the UPID task polling of the
	// power actions (see power.go).
	pollInterval time.Duration
	pollDeadline time.Duration
}

// NewClient builds a client for a validated cluster. It verifies that the
// vault entry exists, has type proxmox.token and holds a well-formed secret.
// The secret itself is not kept: it is read from the vault for every request.
func NewClient(cl Cluster, secrets SecretSource) (*Client, error) {
	if secrets == nil {
		return nil, errors.New("no credential source")
	}
	found := false
	for _, m := range secrets.List() {
		if m.ID == cl.CredentialID {
			if m.Type != credstore.TypeProxmoxToken {
				return nil, fmt.Errorf("credential %q is not of type %s", cl.CredentialID, credstore.TypeProxmoxToken)
			}
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("credential %q not found in the vault", cl.CredentialID)
	}
	secret, err := secrets.Decrypt(cl.CredentialID)
	if err != nil {
		return nil, fmt.Errorf("credential %q: %w", cl.CredentialID, err)
	}
	_, err = tokenHeader(secret)
	clear(secret)
	if err != nil {
		return nil, fmt.Errorf("credential %q: %w", cl.CredentialID, err)
	}

	cfg, err := tlsConfig(cl)
	if err != nil {
		return nil, err
	}
	rt := &http.Transport{
		Proxy:           nil, // never use a proxy from the environment
		TLSClientConfig: cfg,
		MaxIdleConns:    2,
		IdleConnTimeout: 30 * time.Second,
	}
	return &Client{
		base: "https://" + cl.Host + apiPrefix,
		http: &http.Client{
			Transport: rt,
			// Never follow redirects: the token must not travel anywhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		secrets:      secrets,
		credentialID: cl.CredentialID,
		timeout:      cl.timeout(),
		maxBody:      maxResponseBytes,
		pollInterval: defaultPollInterval,
		pollDeadline: defaultPollDeadline,
	}, nil
}

// tokenHeader validates a secret and returns the Authorization header value.
// The error never contains the secret.
func tokenHeader(secret []byte) (string, error) {
	s := strings.TrimSpace(string(secret))
	if !tokenRE.MatchString(s) {
		return "", errors.New("secret is not of the form user@realm!tokenname=uuid")
	}
	return "PVEAPIToken=" + s, nil
}

// tlsConfig builds the TLS configuration: verification against the configured
// CA, or pinning of the SHA-256 fingerprint of the server certificate.
func tlsConfig(cl Cluster) (*tls.Config, error) {
	switch {
	case cl.CACert != "" && cl.FingerprintSHA256 == "":
		pem, err := os.ReadFile(cl.CACert)
		if err != nil {
			return nil, fmt.Errorf("read CA certificate: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA certificate file contains no PEM certificate")
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, nil
	case cl.FingerprintSHA256 != "" && cl.CACert == "":
		pin, err := hex.DecodeString(strings.ReplaceAll(cl.FingerprintSHA256, ":", ""))
		if err != nil || len(pin) != sha256.Size {
			return nil, errors.New("fingerprint must be a SHA-256 value")
		}
		return &tls.Config{
			MinVersion: tls.VersionTLS12,
			// SECURITY: this is the only place where InsecureSkipVerify is set.
			// Proxmox usually runs with a self-signed certificate, so the
			// standard chain verification is deliberately replaced by pinning
			// the leaf certificate. Setting it is only safe together with
			// VerifyConnection, which runs on every handshake (also on session
			// resumption) and fails closed.
			InsecureSkipVerify: true, //nolint:gosec // replaced by verifyPin below
			VerifyConnection: func(cs tls.ConnectionState) error {
				return verifyPin(cs, pin)
			},
		}, nil
	}
	return nil, errors.New("exactly one of CA certificate and fingerprint is required")
}

// verifyPin compares the SHA-256 of the leaf certificate with the pin in
// constant time. No certificate or a mismatch is an error.
func verifyPin(cs tls.ConnectionState, pin []byte) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("server presented no certificate")
	}
	sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
	if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
		return errors.New("server certificate does not match the pinned fingerprint")
	}
	return nil
}

func unavailable(reason string) *action.Error {
	return &action.Error{Code: action.CodeUpstreamUnavailable, Message: "proxmox cluster unreachable", Reason: reason}
}

func upstreamError(reason string) *action.Error {
	return &action.Error{Code: action.CodeUpstreamError, Message: "proxmox cluster returned an error", Reason: reason}
}

// ClusterStatus returns GET /cluster/status.
func (c *Client) ClusterStatus(ctx context.Context) (ClusterStatus, error) {
	var in []apiClusterItem
	if err := c.get(ctx, "/cluster/status", nil, &in); err != nil {
		return ClusterStatus{}, err
	}
	out, err := mapClusterStatus(in)
	if err != nil {
		return ClusterStatus{}, upstreamError("invalid /cluster/status: " + err.Error())
	}
	return out, nil
}

// ListNodes returns GET /nodes.
func (c *Client) ListNodes(ctx context.Context) (NodeList, error) {
	var in []apiNode
	if err := c.get(ctx, "/nodes", nil, &in); err != nil {
		return NodeList{}, err
	}
	out, err := mapNodes(in)
	if err != nil {
		return NodeList{}, upstreamError("invalid /nodes: " + err.Error())
	}
	return out, nil
}

// ListGuests returns GET /cluster/resources?type=vm: qemu and lxc together.
func (c *Client) ListGuests(ctx context.Context) (GuestList, error) {
	var in []apiResource
	if err := c.get(ctx, "/cluster/resources", url.Values{"type": {"vm"}}, &in); err != nil {
		return GuestList{}, err
	}
	out, err := mapGuests(in)
	if err != nil {
		return GuestList{}, upstreamError("invalid /cluster/resources: " + err.Error())
	}
	return out, nil
}

// GuestStatus returns GET /nodes/{node}/{qemu|lxc}/{vmid}/status/current.
// Node and type are validated by the action schema and checked again here;
// the path is built from validated values only.
func (c *Client) GuestStatus(ctx context.Context, node, typ string, vmid int64) (GuestStatus, error) {
	if !nodeNameRE.MatchString(node) || (typ != TypeQEMU && typ != TypeLXC) || vmid < minVMID || vmid > maxVMID {
		return GuestStatus{}, &action.Error{Code: action.CodeInvalidParams, Message: "invalid guest reference"}
	}
	path := "/nodes/" + url.PathEscape(node) + "/" + typ + "/" + strconv.FormatInt(vmid, 10) + "/status/current"
	var in apiGuestStatus
	if err := c.get(ctx, path, nil, &in); err != nil {
		return GuestStatus{}, err
	}
	out, err := mapGuestStatus(in, node, typ, vmid)
	if err != nil {
		return GuestStatus{}, upstreamError("invalid guest status: " + err.Error())
	}
	return out, nil
}

// get sends a GET request. It is one of two entry points of the package (the
// other is post); both only build fixed paths.
func (c *Client) get(ctx context.Context, path string, query url.Values, out any) error {
	return c.send(ctx, http.MethodGet, path, query, out)
}

// post starts a guest power operation:
// POST /nodes/{node}/{qemu|lxc}/{vmid}/status/{start|shutdown|reboot|stop}.
// It builds the path itself from validated parts and takes no body, no extra
// parameters and no free path. It is the only function that sends POST and it
// is never retried. It returns the UPID of the task Proxmox started.
func (c *Client) post(ctx context.Context, node, typ string, vmid int64, verb string) (string, error) {
	if !nodeNameRE.MatchString(node) || (typ != TypeQEMU && typ != TypeLXC) || vmid < minVMID || vmid > maxVMID || !powerVerbs[verb] {
		return "", &action.Error{Code: action.CodeInvalidParams, Message: "invalid guest reference"}
	}
	path := "/nodes/" + url.PathEscape(node) + "/" + typ + "/" + strconv.FormatInt(vmid, 10) + "/status/" + verb
	var upid string
	if err := c.send(ctx, http.MethodPost, path, nil, &upid); err != nil {
		var ae *action.Error
		if errors.As(err, &ae) && ae.Code == action.CodeUpstreamError && strings.Contains(ae.Reason, "rejected the API token") {
			return "", upstreamError(ae.Reason + "; power actions need the VM.PowerMgmt privilege")
		}
		return "", err
	}
	if !upidRE.MatchString(upid) {
		return "", upstreamError("proxmox returned an invalid task id")
	}
	return upid, nil
}

// send sends one request with the API token, applies timeout and size limit,
// unwraps {"data": ...} into out and maps failures to action errors. The
// token and the Authorization header never appear in errors or reasons.
func (c *Client) send(ctx context.Context, method, path string, query url.Values, out any) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	secret, err := c.secrets.Decrypt(c.credentialID)
	if err != nil {
		return &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "credential unavailable: " + err.Error()}
	}
	header, err := tokenHeader(secret)
	clear(secret)
	if err != nil {
		return &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "credential unusable: " + err.Error()}
	}

	u := c.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "build request failed"}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", header)

	resp, err := c.http.Do(req)
	if err != nil {
		return mapTransportError(ctx, err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return upstreamError(fmt.Sprintf("proxmox rejected the API token (status %d) for %s; check token and privileges", resp.StatusCode, path))
	case resp.StatusCode == http.StatusNotFound:
		return &action.Error{Code: action.CodeNotFound, Message: "not found", Reason: "proxmox returned 404 for " + path}
	case resp.StatusCode != http.StatusOK:
		return upstreamError(fmt.Sprintf("proxmox returned status %d for %s", resp.StatusCode, path))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
	if err != nil {
		return mapTransportError(ctx, err)
	}
	if int64(len(body)) > c.maxBody {
		return upstreamError("response too large for " + path)
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return upstreamError("invalid JSON from " + path)
	}
	if len(env.Data) == 0 || string(env.Data) == "null" {
		return upstreamError("response from " + path + " has no data")
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return upstreamError("unexpected data shape from " + path)
	}
	return nil
}

// mapTransportError maps a transport failure to an action error. Only the
// inner error of a *url.Error is used, so the request URL is never copied.
func mapTransportError(ctx context.Context, err error) *action.Error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded || (errors.As(err, &ne) && ne.Timeout()) {
		return &action.Error{Code: action.CodeUpstreamTimeout, Message: "proxmox cluster timed out", Reason: "request timed out"}
	}
	return unavailable("transport error: " + err.Error())
}
