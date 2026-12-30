package dococd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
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

// maxResponseBytes caps the size of any doco-cd response.
const maxResponseBytes int64 = 4 << 20

// apiKeyRE is the format of a stored API key: printable ASCII, no whitespace.
var apiKeyRE = regexp.MustCompile(`^[\x21-\x7e]{1,256}$`)

// route is one allowed (method, path template) pair. Placeholders in braces
// are replaced by validated, escaped values.
type route struct {
	method string
	path   string
}

// The complete set of requests this package can send. The test
// TestAllowlistIsPinned fixes it; adding a route needs a conscious change
// there. GET reads; exactly six POST routes write. There is no DELETE route.
var (
	routeHealth      = route{http.MethodGet, "/v1/health"}
	routeRuns        = route{http.MethodGet, "/v1/api/runs"}
	routeRun         = route{http.MethodGet, "/v1/api/run/{id}"}
	routeProjects    = route{http.MethodGet, "/v1/api/projects"}
	routeProject     = route{http.MethodGet, "/v1/api/project/{name}"}
	routeJobs        = route{http.MethodGet, "/v1/api/jobs"}
	routeSyncWindows = route{http.MethodGet, "/v1/api/sync-windows"}

	routeProjectStart    = route{http.MethodPost, "/v1/api/project/{name}/start"}
	routeProjectStop     = route{http.MethodPost, "/v1/api/project/{name}/stop"}
	routeProjectRestart  = route{http.MethodPost, "/v1/api/project/{name}/restart"}
	routeProjectRecreate = route{http.MethodPost, "/v1/api/project/{name}/recreate"}
	routePollRun         = route{http.MethodPost, "/v1/api/poll/run"}
	routeJobRun          = route{http.MethodPost, "/v1/api/job/{job}/run"}

	allowedRoutes = []route{
		routeHealth, routeRuns, routeRun, routeProjects, routeProject, routeJobs, routeSyncWindows,
		routeProjectStart, routeProjectStop, routeProjectRestart, routeProjectRecreate, routePollRun, routeJobRun,
	}
)

// placeholderRE maps a path placeholder to the pattern its value must match.
var placeholderRE = map[string]*regexp.Regexp{
	"id":   runIDRE,
	"name": projectNameRE,
	"job":  jobNameRE,
}

// SecretSource is the part of the credential store the client needs.
type SecretSource interface {
	List() []credstore.Meta
	Decrypt(id string) ([]byte, error)
}

// Client is a doco-cd API client for one endpoint. It has no generic request
// method: everything goes through get and post (fixed route allowlist).
type Client struct {
	ep      Endpoint
	base    string
	http    *http.Client
	secrets SecretSource
	timeout time.Duration
	maxBody int64

	// pollInterval and pollDeadline drive the run polling of job.run with
	// wait=false (see waitForRun).
	pollInterval time.Duration
	pollDeadline time.Duration
	writeReserve time.Duration
}

// NewClient builds a client for a validated endpoint. It verifies that the
// vault entry exists, has type dococd.apikey and holds a well-formed key. The
// key itself is not kept: it is read from the vault for every request.
func NewClient(ep Endpoint, secrets SecretSource) (*Client, error) {
	if secrets == nil {
		return nil, errors.New("no credential source")
	}
	found := false
	for _, m := range secrets.List() {
		if m.ID == ep.CredentialID {
			if m.Type != credstore.TypeDocoCDAPIKey {
				return nil, fmt.Errorf("credential %q is not of type %s", ep.CredentialID, credstore.TypeDocoCDAPIKey)
			}
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("credential %q not found in the vault", ep.CredentialID)
	}
	secret, err := secrets.Decrypt(ep.CredentialID)
	if err != nil {
		return nil, fmt.Errorf("credential %q: %w", ep.CredentialID, err)
	}
	_, err = apiKey(secret)
	clear(secret)
	if err != nil {
		return nil, fmt.Errorf("credential %q: %w", ep.CredentialID, err)
	}

	if _, err := validateURL(ep.URL); err != nil {
		return nil, err
	}
	rt := &http.Transport{
		Proxy:           nil, // never use a proxy from the environment
		MaxIdleConns:    2,
		IdleConnTimeout: 30 * time.Second,
	}
	if ep.isHTTPS() {
		cfg, err := tlsConfig(ep)
		if err != nil {
			return nil, err
		}
		rt.TLSClientConfig = cfg
	}
	return &Client{
		ep:   ep,
		base: strings.TrimSuffix(ep.URL, "/"),
		http: &http.Client{
			Transport: rt,
			// Never follow redirects: the key must not travel anywhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		secrets: secrets,
		timeout: ep.timeout(),
		maxBody: maxResponseBytes,

		pollInterval: runPollInterval,
		pollDeadline: runPollDeadline,
		writeReserve: writeTimeoutReserve,
	}, nil
}

// apiKey validates a secret and returns the header value. The error never
// contains the secret.
func apiKey(secret []byte) (string, error) {
	s := strings.TrimSpace(string(secret))
	if !apiKeyRE.MatchString(s) {
		return "", errors.New("secret is not a printable API key without whitespace")
	}
	return s, nil
}

// tlsConfig builds the TLS configuration: verification against the configured
// CA, or pinning of the SHA-256 fingerprint of the server certificate.
func tlsConfig(ep Endpoint) (*tls.Config, error) {
	switch {
	case ep.CACert != "" && ep.FingerprintSHA256 == "":
		pem, err := os.ReadFile(ep.CACert)
		if err != nil {
			return nil, fmt.Errorf("read CA certificate: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA certificate file contains no PEM certificate")
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, nil
	case ep.FingerprintSHA256 != "" && ep.CACert == "":
		pin, err := hex.DecodeString(strings.ReplaceAll(ep.FingerprintSHA256, ":", ""))
		if err != nil || len(pin) != sha256.Size {
			return nil, errors.New("fingerprint must be a SHA-256 value")
		}
		return &tls.Config{
			MinVersion: tls.VersionTLS12,
			// SECURITY: this is the only place where InsecureSkipVerify is set.
			// doco-cd often runs with a self-signed certificate, so the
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
	return &action.Error{Code: action.CodeUpstreamUnavailable, Message: "doco-cd unreachable", Reason: reason}
}

func upstreamError(message, reason string) *action.Error {
	return &action.Error{Code: action.CodeUpstreamError, Message: message, Reason: reason}
}

func invalidParams(message string) *action.Error {
	return &action.Error{Code: action.CodeInvalidParams, Message: message}
}

// RunQuery holds the filters of ListRuns. Zero values mean "not set"; Limit 0
// means the default.
type RunQuery struct {
	Limit   int
	Status  string
	Trigger string
}

func inList(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// checkContext validates an optional Docker context against the allowlist.
func (c *Client) checkContext(name string) error {
	if name == "" {
		return nil
	}
	if !contextNameRE.MatchString(name) || !c.ep.contextAllowed(name) {
		return invalidParams("docker context is not allowed")
	}
	return nil
}

// errProjectsRestricted is returned by the project actions on an endpoint with
// a repository list: doco-cd projects carry no repository, so the list cannot
// be enforced and the actions fail closed.
var errProjectsRestricted = &action.Error{
	Code:    action.CodeForbidden,
	Message: "project actions are not available for this endpoint",
	Reason:  "endpoint has a repository list and doco-cd projects have no repository",
}

// Health returns GET /v1/health.
func (c *Client) Health(ctx context.Context) (Health, error) {
	body, err := c.get(ctx, routeHealth, nil, nil)
	if err != nil {
		return Health{}, err
	}
	var content string
	if err := decodeContent(body, &content); err != nil {
		return Health{}, upstreamError("doco-cd returned an error", "unexpected data shape from health")
	}
	out, err := mapHealth(content)
	if err != nil {
		return Health{}, upstreamError("doco-cd returned an error", "invalid health: "+err.Error())
	}
	return out, nil
}

// ListRuns returns GET /v1/api/runs with validated filters.
func (c *Client) ListRuns(ctx context.Context, q RunQuery) (RunList, error) {
	if q.Limit == 0 {
		q.Limit = defaultRunLimit
	}
	if q.Limit < 1 || q.Limit > maxRunLimit {
		return RunList{}, invalidParams("limit out of range")
	}
	if q.Status != "" && !inList(runStatuses, q.Status) {
		return RunList{}, invalidParams("invalid status filter")
	}
	if q.Trigger != "" && !inList(runTriggers, q.Trigger) {
		return RunList{}, invalidParams("invalid trigger filter")
	}
	query := url.Values{"limit": {strconv.Itoa(q.Limit)}}
	for k, v := range map[string]string{"status": q.Status, "trigger": q.Trigger} {
		if v != "" {
			query.Set(k, v)
		}
	}
	body, err := c.get(ctx, routeRuns, nil, query)
	if err != nil {
		return RunList{}, err
	}
	var in []apiRun
	if err := decodeContent(body, &in); err != nil {
		return RunList{}, upstreamError("doco-cd returned an error", "invalid runs: "+err.Error())
	}
	out, err := mapRuns(in, c.ep.Repositories, q.Limit)
	if err != nil {
		return RunList{}, upstreamError("doco-cd returned an error", "invalid runs: "+err.Error())
	}
	return out, nil
}

// GetRun returns GET /v1/api/run/{id}.
func (c *Client) GetRun(ctx context.Context, id string) (Run, error) {
	body, err := c.get(ctx, routeRun, map[string]string{"id": id}, nil)
	if err != nil {
		return Run{}, err
	}
	var in apiRun
	if err := decodeContent(body, &in); err != nil {
		return Run{}, upstreamError("doco-cd returned an error", "unexpected data shape from run")
	}
	out, err := mapRun(in)
	if err != nil {
		return Run{}, upstreamError("doco-cd returned an error", "invalid run: "+err.Error())
	}
	if out.ID != id {
		return Run{}, upstreamError("doco-cd returned an error", "run id does not match the request")
	}
	if !repoAllowed(c.ep.Repositories, out.Repository) {
		return Run{}, &action.Error{Code: action.CodeNotFound, Message: "not found", Reason: "run repository not in the endpoint repository list"}
	}
	return out, nil
}

// ListProjects returns GET /v1/api/projects, optionally for one Docker context.
func (c *Client) ListProjects(ctx context.Context, dockerContext string) (ProjectList, error) {
	if len(c.ep.Repositories) > 0 {
		return ProjectList{}, errProjectsRestricted
	}
	if err := c.checkContext(dockerContext); err != nil {
		return ProjectList{}, err
	}
	var query url.Values
	if dockerContext != "" {
		query = url.Values{"context": {dockerContext}}
	}
	body, err := c.get(ctx, routeProjects, nil, query)
	if err != nil {
		return ProjectList{}, err
	}
	var in []apiProject
	if err := decodeContent(body, &in); err != nil {
		return ProjectList{}, upstreamError("doco-cd returned an error", "invalid projects: "+err.Error())
	}
	out, err := mapProjects(in)
	if err != nil {
		return ProjectList{}, upstreamError("doco-cd returned an error", "invalid projects: "+err.Error())
	}
	return out, nil
}

// GetProject returns the containers of one project:
// GET /v1/api/project/{name}.
func (c *Client) GetProject(ctx context.Context, name, dockerContext string) (ProjectDetail, error) {
	if len(c.ep.Repositories) > 0 {
		return ProjectDetail{}, errProjectsRestricted
	}
	if err := c.checkContext(dockerContext); err != nil {
		return ProjectDetail{}, err
	}
	var query url.Values
	if dockerContext != "" {
		query = url.Values{"context": {dockerContext}}
	}
	body, err := c.get(ctx, routeProject, map[string]string{"name": name}, query)
	if err != nil {
		return ProjectDetail{}, err
	}
	var in []apiContainer
	if err := decodeContent(body, &in); err != nil {
		return ProjectDetail{}, upstreamError("doco-cd returned an error", "unexpected data shape from project")
	}
	out, err := mapProjectDetail(name, in)
	if err != nil {
		return ProjectDetail{}, upstreamError("doco-cd returned an error", "invalid project: "+err.Error())
	}
	return out, nil
}

// ListJobs returns GET /v1/api/jobs.
func (c *Client) ListJobs(ctx context.Context) (JobList, error) {
	body, err := c.get(ctx, routeJobs, nil, nil)
	if err != nil {
		return JobList{}, err
	}
	var in []apiJob
	if err := decodeContent(body, &in); err != nil {
		return JobList{}, upstreamError("doco-cd returned an error", "invalid jobs: "+err.Error())
	}
	out, err := mapJobs(in, c.ep.Repositories)
	if err != nil {
		return JobList{}, upstreamError("doco-cd returned an error", "invalid jobs: "+err.Error())
	}
	return out, nil
}

// ListSyncWindows returns GET /v1/api/sync-windows.
func (c *Client) ListSyncWindows(ctx context.Context) (SyncWindowList, error) {
	body, err := c.get(ctx, routeSyncWindows, nil, nil)
	if err != nil {
		return SyncWindowList{}, err
	}
	var in apiSyncReport
	if err := decodeContent(body, &in); err != nil {
		return SyncWindowList{}, upstreamError("doco-cd returned an error", "invalid sync windows: "+err.Error())
	}
	out, err := mapSyncWindows(in)
	if err != nil {
		return SyncWindowList{}, upstreamError("doco-cd returned an error", "invalid sync windows: "+err.Error())
	}
	return out, nil
}

// buildPath fills the placeholders of an allowlisted route. Every value is
// validated against its pattern first and escaped afterwards.
func buildPath(r route, vals map[string]string) (string, error) {
	if !routeAllowed(r) {
		return "", errors.New("route is not allowed")
	}
	path := r.path
	for name, re := range placeholderRE {
		ph := "{" + name + "}"
		if !strings.Contains(path, ph) {
			continue
		}
		v, ok := vals[name]
		if !ok || !re.MatchString(v) {
			return "", errors.New("invalid path value")
		}
		path = strings.ReplaceAll(path, ph, url.PathEscape(v))
	}
	if strings.ContainsAny(path, "{}") {
		return "", errors.New("unfilled path placeholder")
	}
	return path, nil
}

func routeAllowed(r route) bool {
	for _, a := range allowedRoutes {
		if a == r {
			return true
		}
	}
	return false
}

// get sends a GET to an allowlisted route and returns the response body.
func (c *Client) get(ctx context.Context, r route, pathVals map[string]string, query url.Values) ([]byte, error) {
	if r.method != http.MethodGet {
		return nil, invalidParams("invalid request parameters")
	}
	_, body, err := c.send(ctx, r, pathVals, query, nil, c.timeout)
	return body, err
}

// post sends a POST to an allowlisted route and returns the status (200 or
// 202) and the response body. It is the only POST sender. body is nil or a
// JSON document built by this package (only poll sends one); timeout is the
// HTTP timeout of this call.
func (c *Client) post(ctx context.Context, r route, pathVals map[string]string, query url.Values, body []byte, timeout time.Duration) (int, []byte, error) {
	if r.method != http.MethodPost || len(body) > maxRequestBytes {
		return 0, nil, invalidParams("invalid request parameters")
	}
	return c.send(ctx, r, pathVals, query, body, timeout)
}

// send is the shared request code of get and post: allowlisted route, API
// key, timeout and size limit; failures are mapped to action errors. The key
// never appears in errors or reasons, and upstream bodies are never passed on
// in errors. It is private and has no generic caller.
func (c *Client) send(ctx context.Context, r route, pathVals map[string]string, query url.Values, reqBody []byte, timeout time.Duration) (int, []byte, error) {
	path, err := buildPath(r, pathVals)
	if err != nil {
		return 0, nil, invalidParams("invalid request parameters")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	secret, err := c.secrets.Decrypt(c.ep.CredentialID)
	if err != nil {
		return 0, nil, &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "credential unavailable"}
	}
	key, err := apiKey(secret)
	clear(secret)
	if err != nil {
		return 0, nil, &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "credential unusable"}
	}

	u := c.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var reader io.Reader
	if reqBody != nil {
		reader = bytes.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, u, reader)
	if err != nil {
		return 0, nil, &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "build request failed"}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("x-api-key", key)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, mapTransportError(ctx, err)
	}
	defer resp.Body.Close()

	if aerr := mapStatus(resp.StatusCode, r.path); aerr != nil &&
		!(r.method == http.MethodPost && resp.StatusCode == http.StatusAccepted) {
		return 0, nil, aerr
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
	if err != nil {
		return 0, nil, mapTransportError(ctx, err)
	}
	if int64(len(body)) > c.maxBody {
		return 0, nil, upstreamError("doco-cd returned an error", "response too large for "+r.path)
	}
	return resp.StatusCode, body, nil
}

// mapStatus maps an HTTP status to a fixed action error (nil for 200). The
// upstream body is never part of the error. The route template, not the
// concrete path, is mentioned in reasons.
func mapStatus(status int, tmpl string) *action.Error {
	switch status {
	case http.StatusOK:
		return nil
	case http.StatusUnauthorized:
		return upstreamError("doco-cd rejected the API key", "status 401 for "+tmpl+": API key rejected")
	case http.StatusForbidden:
		return upstreamError("doco-cd denied access; the API key role is too low", "status 403 for "+tmpl+": role too low")
	case http.StatusNotFound:
		return &action.Error{Code: action.CodeNotFound, Message: "not found", Reason: "status 404 for " + tmpl}
	case http.StatusConflict:
		return upstreamError("doco-cd reported a conflict", "status 409 for "+tmpl)
	case http.StatusServiceUnavailable:
		return unavailable("status 503 for " + tmpl)
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		return &action.Error{Code: action.CodeUpstreamTimeout, Message: "doco-cd timed out", Reason: "status " + strconv.Itoa(status) + " for " + tmpl}
	}
	return upstreamError("doco-cd returned an error", "unexpected status "+strconv.Itoa(status)+" for "+tmpl)
}

// mapTransportError maps a transport failure to an action error with a fixed
// reason. The text of the underlying error (which may embed the request URL)
// is not copied.
func mapTransportError(ctx context.Context, err error) *action.Error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded || (errors.As(err, &ne) && ne.Timeout()) {
		return &action.Error{Code: action.CodeUpstreamTimeout, Message: "doco-cd timed out", Reason: "request timed out"}
	}
	var certErr *tls.CertificateVerificationError
	var recErr tls.RecordHeaderError
	switch {
	case errors.As(err, &certErr), errors.As(err, &recErr), strings.Contains(err.Error(), "tls:"),
		strings.Contains(err.Error(), "pinned fingerprint"), strings.Contains(err.Error(), "presented no certificate"):
		return unavailable("tls handshake failed")
	}
	return unavailable("connection failed")
}
