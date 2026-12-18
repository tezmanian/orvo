package docker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

const (
	// apiVersion is the Engine API version prefix used for every path. It is
	// supported by all current Docker releases.
	apiVersion = "v1.41"

	// maxResponseBytes caps the size of any Engine response.
	maxResponseBytes int64 = 8 << 20
)

// Client is a read-only Docker Engine API client for one endpoint. It has no
// way to send anything but GET requests to fixed paths: the only request
// method is get, and the paths are built by the three methods below.
type Client struct {
	base    string
	http    *http.Client
	timeout time.Duration
	maxBody int64
}

// NewClient builds a client for a validated endpoint.
func NewClient(ep Endpoint) (*Client, error) {
	var (
		base string
		rt   http.RoundTripper
	)
	switch {
	case ep.Socket != "":
		socket := ep.Socket
		// The host name is irrelevant for a Unix socket; the dialer ignores it.
		base = "http://docker.invalid"
		rt = &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
			MaxIdleConns:    2,
			IdleConnTimeout: 30 * time.Second,
		}
	case ep.Host != "":
		cfg, err := tlsConfig(ep)
		if err != nil {
			return nil, err
		}
		base = "https://" + ep.Host
		rt = &http.Transport{
			Proxy:           nil,
			TLSClientConfig: cfg,
			MaxIdleConns:    2,
			IdleConnTimeout: 30 * time.Second,
		}
	default:
		return nil, errors.New("endpoint has no transport")
	}
	return &Client{
		base:    base,
		http:    &http.Client{Transport: rt},
		timeout: ep.timeout(),
		maxBody: maxResponseBytes,
	}, nil
}

// tlsConfig builds a mutual TLS configuration with full certificate
// verification against the configured CA.
func tlsConfig(ep Endpoint) (*tls.Config, error) {
	caPEM, err := os.ReadFile(ep.CACert)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("CA certificate file contains no PEM certificate")
	}
	pair, err := tls.LoadX509KeyPair(ep.ClientCert, ep.ClientKey)
	if err != nil {
		return nil, fmt.Errorf("load client certificate: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      pool,
		Certificates: []tls.Certificate{pair},
	}, nil
}

// HostInfo returns GET /info.
func (c *Client) HostInfo(ctx context.Context) (HostInfo, error) {
	var in engineInfo
	hdr, err := c.get(ctx, "/info", nil, &in)
	if err != nil {
		return HostInfo{}, err
	}
	return mapHostInfo(in, hdr.Get("Api-Version")), nil
}

// ListContainers returns GET /containers/json.
func (c *Client) ListContainers(ctx context.Context, all bool) (ContainerList, error) {
	q := url.Values{}
	if all {
		q.Set("all", "1")
	}
	var in []engineListItem
	if _, err := c.get(ctx, "/containers/json", q, &in); err != nil {
		return ContainerList{}, err
	}
	return mapContainerList(in), nil
}

// InspectContainer returns GET /containers/{id}/json. The identifier is
// validated by the action schema and additionally path-escaped here.
func (c *Client) InspectContainer(ctx context.Context, id string) (ContainerDetail, error) {
	var in engineInspect
	if _, err := c.get(ctx, "/containers/"+url.PathEscape(id)+"/json", nil, &in); err != nil {
		return ContainerDetail{}, err
	}
	return mapContainerDetail(in), nil
}

func unavailable(reason string) *action.Error {
	return &action.Error{Code: action.CodeUpstreamUnavailable, Message: "docker endpoint unreachable", Reason: reason}
}

// get is the only request function of the package. It sends a GET request,
// applies the timeout and size limit and maps failures to action errors.
// Details (socket path, syscall errors) go to Reason only.
func (c *Client) get(ctx context.Context, path string, query url.Values, out any) (http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	u := c.base + "/" + apiVersion + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "build request: " + err.Error()}
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, mapTransportError(ctx, err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, &action.Error{Code: action.CodeNotFound, Message: "not found", Reason: "docker returned 404 for " + path}
	case resp.StatusCode != http.StatusOK:
		return nil, &action.Error{Code: action.CodeUpstreamError, Message: "docker endpoint returned an error", Reason: fmt.Sprintf("docker returned status %d for %s", resp.StatusCode, path)}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
	if err != nil {
		return nil, mapTransportError(ctx, err)
	}
	if int64(len(body)) > c.maxBody {
		return nil, &action.Error{Code: action.CodeUpstreamError, Message: "docker endpoint returned an error", Reason: "response too large for " + path}
	}
	if err := json.Unmarshal(body, out); err != nil {
		return nil, &action.Error{Code: action.CodeUpstreamError, Message: "docker endpoint returned an error", Reason: "invalid JSON from " + path + ": " + err.Error()}
	}
	return resp.Header, nil
}

func mapTransportError(ctx context.Context, err error) *action.Error {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded || (errors.As(err, &ne) && ne.Timeout()) {
		return &action.Error{Code: action.CodeUpstreamTimeout, Message: "docker endpoint timed out", Reason: err.Error()}
	}
	return unavailable(err.Error())
}
