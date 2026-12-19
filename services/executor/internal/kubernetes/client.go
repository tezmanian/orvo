package kubernetes

import (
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

// allowedPaths is the complete list of API paths the client may request. Every
// path is matched in full; there is no prefix matching.
var allowedPaths = []*regexp.Regexp{
	regexp.MustCompile(`^/api/v1/namespaces$`),
	regexp.MustCompile(`^/apis/apps/v1/namespaces/` + nsPattern + `/(?:deployments|statefulsets|daemonsets)$`),
	regexp.MustCompile(`^/api/v1/namespaces/` + nsPattern + `/pods$`),
}

// checkRequest enforces the method and path allowlist.
func checkRequest(method, path string) error {
	if method != http.MethodGet {
		return errors.New("method not allowed")
	}
	for _, re := range allowedPaths {
		if re.MatchString(path) {
			return nil
		}
	}
	return errors.New("path not allowed")
}

// Client is a read-only Kubernetes API client for one cluster.
type Client struct {
	base    string
	token   string
	http    *http.Client
	timeout time.Duration
}

// Option customises a Client.
type Option func(*Client)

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
	c := &Client{base: cfg.Server.String(), token: cfg.Token, timeout: defaultTimeout}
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

// get is the only function that sends requests. It is GET only and checks the
// path allowlist before anything leaves the process.
func (c *Client) get(ctx context.Context, path string, limit int, out any) error {
	return c.request(ctx, http.MethodGet, path, limit, out)
}

// request exists so tests can prove that other methods are refused.
func (c *Client) request(ctx context.Context, method, path string, limit int, out any) error {
	if err := checkRequest(method, path); err != nil {
		return &action.Error{Code: action.CodeInvalidRequest, Message: "request not allowed", Reason: err.Error()}
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	u := c.base + path
	if limit > 0 {
		u += "?" + url.Values{"limit": {strconv.Itoa(limit)}}.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "build request failed"}
	}
	req.Header.Set("Accept", "application/json")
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

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return mapTransportError(ctx, err)
	}
	if len(body) > maxResponseBytes {
		return &action.Error{Code: action.CodeUpstreamError, Message: "kubernetes returned an error", Reason: "response too large"}
	}
	if err := json.Unmarshal(body, out); err != nil {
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
