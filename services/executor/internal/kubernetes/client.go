package kubernetes

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// Limits (ADR 0015).
const (
	defaultTimeout    = 10 * time.Second
	maxTimeoutSeconds = 120
	maxResponseBytes  = 4 << 20
	maxListItems      = 500
)

// nsPattern is a DNS-1123 label, the form of Kubernetes namespace names.
const nsPattern = `[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?`

// namePattern is a DNS-1123 subdomain (object names such as pods and
// workloads): dot-separated labels, no empty label, so no "..".
const namePattern = nsPattern + `(?:\.` + nsPattern + `)*`

// Content types of the two fixed PATCH requests.
const (
	contentTypeStrategicMerge = "application/strategic-merge-patch+json"
	contentTypeMerge          = "application/merge-patch+json"
)

// route is one allowed (method, path) pair. The path is matched in full.
type route struct {
	method string
	path   *regexp.Regexp
}

func mustRoute(method, path string) route {
	return route{method: method, path: regexp.MustCompile(`^` + path + `$`)}
}

// allowedRoutes is the complete list of requests the client may send (ADR 0015
// and ADR 0016). Every pair is matched in full; there is no prefix matching.
// PATCH is allowed only on the workload objects (restart) and on the scale
// subresource of deployments and statefulsets (scale).
var allowedRoutes = []route{
	mustRoute(http.MethodGet, `/api/v1/namespaces`),
	mustRoute(http.MethodGet, `/apis/apps/v1/namespaces/`+nsPattern+`/(?:deployments|statefulsets|daemonsets)`),
	mustRoute(http.MethodGet, `/api/v1/namespaces/`+nsPattern+`/pods`),
	mustRoute(http.MethodGet, `/api/v1/namespaces/`+nsPattern+`/pods/`+namePattern+`/log`),
	mustRoute(http.MethodPatch, `/apis/apps/v1/namespaces/`+nsPattern+`/(?:deployments|statefulsets|daemonsets)/`+namePattern),
	mustRoute(http.MethodPatch, `/apis/apps/v1/namespaces/`+nsPattern+`/(?:deployments|statefulsets)/`+namePattern+`/scale`),
}

// checkRequest enforces the allowlist of (method, path) pairs.
func checkRequest(method, path string) error {
	if len(path) > 1024 {
		return errors.New("path too long")
	}
	pathOK := false
	for _, r := range allowedRoutes {
		if !r.path.MatchString(path) {
			continue
		}
		pathOK = true
		if r.method == method {
			return nil
		}
	}
	if pathOK {
		return errors.New("method not allowed")
	}
	return errors.New("path not allowed")
}

// Client is a Kubernetes API client for one cluster. It can only send the
// requests of allowedRoutes.
type Client struct {
	base    string
	token   string
	http    *http.Client
	timeout time.Duration

	// now is the clock for the restart annotation (injectable for tests).
	now func() time.Time

	// Log stream limits (ADR 0011). Constants in production.
	maxStreamDuration time.Duration
	maxStreamBytes    int64
}

// Option customises a Client.
type Option func(*Client)

// WithClock sets the clock used for the restart annotation.
func WithClock(now func() time.Time) Option {
	return func(c *Client) {
		if now != nil {
			c.now = now
		}
	}
}

// WithStreamLimits overrides the log stream limits. Tests only: the action
// handlers never let a caller choose them.
func WithStreamLimits(d time.Duration, maxBytes int64) Option {
	return func(c *Client) {
		if d > 0 {
			c.maxStreamDuration = d
		}
		if maxBytes > 0 {
			c.maxStreamBytes = maxBytes
		}
	}
}

// WithTimeout sets the per-request timeout.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// NewClient builds a client from a validated kubeconfig. The client never
// uses the proxy from the environment and never follows redirects.
func NewClient(cfg *Config, opts ...Option) (*Client, error) {
	if cfg == nil || cfg.Server == nil {
		return nil, errors.New("kubernetes client needs a config")
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    cfg.RootCAs,
		ServerName: cfg.ServerName,
	}
	if cfg.ClientCert != nil {
		tlsCfg.Certificates = []tls.Certificate{*cfg.ClientCert}
	}
	c := &Client{
		base: cfg.Server.String(), token: cfg.Token, timeout: defaultTimeout,
		now: time.Now, maxStreamDuration: maxLogStreamDuration, maxStreamBytes: maxLogStreamBytes,
	}
	for _, o := range opts {
		o(c)
	}
	c.http = &http.Client{
		// No Proxy func: the proxy from the environment is never used.
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: c.timeout}).DialContext,
			TLSClientConfig:       tlsCfg,
			TLSHandshakeTimeout:   c.timeout,
			ResponseHeaderTimeout: c.timeout,
			MaxIdleConns:          2,
			IdleConnTimeout:       30 * time.Second,
			ForceAttemptHTTP2:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c, nil
}

// Close releases idle connections.
func (c *Client) Close() { c.http.CloseIdleConnections() }

// get sends a GET request. All requests pass the allowlist check first.
func (c *Client) get(ctx context.Context, path string, limit int, out any) error {
	return c.request(ctx, http.MethodGet, path, limit, out)
}

// request exists so tests can prove that other methods are refused.
func (c *Client) request(ctx context.Context, method, path string, limit int, out any) error {
	q := ""
	if limit > 0 {
		q = url.Values{"limit": {strconv.Itoa(limit)}}.Encode()
	}
	return c.do(ctx, method, path, q, "", nil, out)
}

// patch sends one of the two fixed PATCH requests. The caller builds the body
// from validated parameters; only the two fixed content types are accepted. A
// PATCH is never retried.
func (c *Client) patch(ctx context.Context, path, contentType string, body []byte, out any) error {
	if contentType != contentTypeStrategicMerge && contentType != contentTypeMerge {
		return &action.Error{Code: action.CodeInvalidRequest, Message: "request not allowed", Reason: "content type not allowed"}
	}
	return c.do(ctx, http.MethodPatch, path, "", contentType, body, out)
}

func (c *Client) do(ctx context.Context, method, path, rawQuery, contentType string, body []byte, out any) error {
	if err := checkRequest(method, path); err != nil {
		return &action.Error{Code: action.CodeInvalidRequest, Message: "request not allowed", Reason: err.Error()}
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	u := c.base + path
	if rawQuery != "" {
		u += "?" + rawQuery
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "build request failed"}
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return mapTransportError(ctx, err)
	}
	defer resp.Body.Close()

	// Reasons carry the status code only, never the response body.
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusUnauthorized:
		return &action.Error{Code: action.CodeUpstreamError, Message: "kubernetes rejected the cluster credentials", Reason: "status 401"}
	case resp.StatusCode == http.StatusForbidden:
		return &action.Error{Code: action.CodeUpstreamError, Message: "kubernetes denied access to the resource", Reason: "status 403"}
	case resp.StatusCode == http.StatusNotFound:
		return &action.Error{Code: action.CodeNotFound, Message: "resource not found in the cluster", Reason: "status 404"}
	default:
		return &action.Error{Code: action.CodeUpstreamError, Message: "kubernetes returned an error", Reason: fmt.Sprintf("status %d", resp.StatusCode)}
	}

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return mapTransportError(ctx, err)
	}
	if len(respBody) > maxResponseBytes {
		return &action.Error{Code: action.CodeUpstreamError, Message: "kubernetes returned an error", Reason: "response too large"}
	}
	if err := json.Unmarshal(respBody, out); err != nil {
		return &action.Error{Code: action.CodeUpstreamError, Message: "kubernetes returned an error", Reason: "invalid JSON in response"}
	}
	return nil
}

func mapTransportError(ctx context.Context, err error) *action.Error {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded || (errors.As(err, &ne) && ne.Timeout()) {
		return &action.Error{Code: action.CodeUpstreamTimeout, Message: "kubernetes API timed out", Reason: "timeout"}
	}
	reason := "request failed"
	var ue *url.Error
	if errors.As(err, &ue) {
		reason = "request failed: " + ue.Err.Error()
	}
	return &action.Error{Code: action.CodeUpstreamUnavailable, Message: "kubernetes API unreachable", Reason: reason}
}
