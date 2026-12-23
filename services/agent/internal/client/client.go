// Package client runs the agent's pull loop: it long-polls the executor's
// agent listener over mutual TLS 1.3, executes fixed actions and posts the
// results.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/tezmanian/orvo/services/agent/internal/actions"
	"github.com/tezmanian/orvo/services/agent/internal/state"
)

// Protocol limits and timings.
const (
	jobsPath       = "/agent/v1/jobs"
	maxJobBytes    = 64 << 10
	maxResultBytes = 64 << 10
	// DefaultPollTimeout is slightly above the executor's 25 s long poll.
	DefaultPollTimeout = 30 * time.Second
	postTimeout        = 30 * time.Second
	backoffMin         = time.Second
	backoffMax         = 60 * time.Second
)

var jobIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ErrRevoked is returned when the executor rejects the agent certificate
// (HTTP 403). Retrying cannot help; the agent must be enrolled again.
var ErrRevoked = errors.New("executor rejected the agent certificate (revoked or unknown): enrol again with a new token")

// Executor runs one action.
type Executor interface {
	Execute(ctx context.Context, action string, params json.RawMessage) actions.Result
}

// Config configures Run.
type Config struct {
	// ExecutorURL is the https URL of the agent listener.
	ExecutorURL string
	// Material is the enrolled identity (key, certificate, CA).
	Material *state.Material
	// Actions runs jobs.
	Actions Executor
	// Logger may be nil.
	Logger *slog.Logger
	// PollTimeout bounds one long poll (default DefaultPollTimeout).
	PollTimeout time.Duration
	// Sleep waits for d or until ctx ends (default: real timer). Tests inject it.
	Sleep func(ctx context.Context, d time.Duration) error
	// Jitter returns a value in [0,1) (default: math/rand/v2). Tests inject it.
	Jitter func() float64
}

type job struct {
	ID     string          `json:"id"`
	Action string          `json:"action"`
	Params json.RawMessage `json:"params"`
}

// Run polls until ctx ends (returns nil) or the executor rejects the
// certificate (returns ErrRevoked). Other errors are retried with exponential
// backoff and jitter.
func Run(ctx context.Context, c Config) error {
	if c.Material == nil || c.Actions == nil {
		return errors.New("client: incomplete configuration")
	}
	u, err := url.Parse(c.ExecutorURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return errors.New("client: executor must be an https URL")
	}
	hc, err := newHTTPClient(c.Material, u.Hostname())
	if err != nil {
		return err
	}
	log := c.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if c.PollTimeout <= 0 {
		c.PollTimeout = DefaultPollTimeout
	}
	if c.Sleep == nil {
		c.Sleep = sleep
	}
	if c.Jitter == nil {
		c.Jitter = rand.Float64
	}
	base := strings.TrimRight(u.String(), "/")
	bo := &backoff{jitter: c.Jitter}

	for ctx.Err() == nil {
		j, err := poll(ctx, hc, base, c.PollTimeout)
		if err == nil {
			bo.reset()
			if j == nil {
				continue // 204: poll again at once
			}
			log.Info("job received", "job", j.ID, "action", j.Action)
			res := c.Actions.Execute(ctx, j.Action, j.Params)
			err = postResult(ctx, hc, base, j.ID, res)
			// The result may hold a one-time secret (peer.add): it is posted at
			// most once, never retried, and wiped afterwards.
			clear(res.Data)
			if err == nil {
				log.Info("job finished", "job", j.ID, "ok", res.OK)
				continue
			}
		}
		if errors.Is(err, ErrRevoked) {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
		d := bo.next()
		log.Warn("request failed, backing off", "err", err, "retryIn", d)
		if c.Sleep(ctx, d) != nil {
			return nil
		}
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// backoff doubles from backoffMin to backoffMax. The wait is d/2 + jitter*d/2,
// so it never drops below half of the current step.
type backoff struct {
	n      int
	jitter func() float64
}

func (b *backoff) reset() { b.n = 0 }

func (b *backoff) next() time.Duration {
	d := backoffMin
	for i := 0; i < b.n && d < backoffMax; i++ {
		d *= 2
	}
	if d > backoffMax {
		d = backoffMax
	}
	if b.n < 16 {
		b.n++
	}
	j := b.jitter()
	if j < 0 || j > 1 {
		j = 0.5
	}
	return d/2 + time.Duration(float64(d/2)*j)
}

// newHTTPClient builds the mTLS client: TLS 1.3 only, the executor CA as the
// only root, the agent certificate as client certificate, no proxy.
func newHTTPClient(m *state.Material, serverName string) (*http.Client, error) {
	block, _ := pem.Decode(m.CertPEM)
	if block == nil || block.Type != "CERTIFICATE" || m.Key == nil {
		return nil, errors.New("client: invalid agent certificate or key")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(m.CAPEM) {
		return nil, errors.New("client: invalid CA certificate")
	}
	tr := &http.Transport{}
	tr.Proxy = nil
	tr.TLSClientConfig = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		RootCAs:      roots,
		ServerName:   serverName,
		Certificates: []tls.Certificate{{Certificate: [][]byte{block.Bytes}, PrivateKey: m.Key}},
	}
	hc := &http.Client{Transport: tr}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return hc, nil
}

func statusError(code int) error {
	if code == http.StatusForbidden {
		return ErrRevoked
	}
	return fmt.Errorf("unexpected status %d", code)
}

// poll returns the next job, or nil, nil if there is none (204).
func poll(ctx context.Context, hc *http.Client, base string, timeout time.Duration) (*job, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+jobsPath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		return nil, nil
	case http.StatusOK:
	default:
		return nil, statusError(resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxJobBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxJobBytes {
		return nil, errors.New("job too large")
	}
	return decodeJob(raw)
}

func decodeJob(raw []byte) (*job, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var j job
	if err := dec.Decode(&j); err != nil {
		return nil, errors.New("invalid job")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("invalid job")
	}
	if !jobIDRE.MatchString(j.ID) {
		return nil, errors.New("invalid job id")
	}
	return &j, nil
}

func postResult(ctx context.Context, hc *http.Client, base, id string, res actions.Result) error {
	body, err := json.Marshal(res)
	if err != nil || len(body) > maxResultBytes {
		body, _ = json.Marshal(actions.Result{Error: "result too large"})
	}
	defer clear(body)
	ctx, cancel := context.WithTimeout(ctx, postTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+jobsPath+"/"+id+"/result", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode/100 != 2 {
		return statusError(resp.StatusCode)
	}
	return nil
}
