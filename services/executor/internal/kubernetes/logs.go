package kubernetes

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// Log streaming limits (ADR 0011, ADR 0016). They are executor-side
// constants: the caller can choose neither a longer duration nor more bytes.
const (
	// maxLogStreamDuration is the hard maximum lifetime of one log stream.
	maxLogStreamDuration = 5 * time.Minute

	// maxLogStreamBytes caps the line bytes sent in one stream.
	maxLogStreamBytes int64 = 16 << 20

	// maxLineBytes caps one emitted line; longer lines are split.
	maxLineBytes = 64 << 10

	defaultLogTail = 100
	maxLogTail     = 5000

	// maxLogSince is the largest "since" value in seconds (7 days).
	maxLogSince = 7 * 24 * 3600
)

// logStream is the stream name of every frame: the Kubernetes log endpoint
// does not tell stdout and stderr apart.
const logStream = "stdout"

// LogOptions are the validated parameters of a log stream.
type LogOptions struct {
	Container string // empty = Kubernetes default (single-container pods)
	Follow    bool
	Tail      int64
	Since     int64 // seconds, 0 = unset
}

var errMaxBytes = errors.New("stream byte limit reached")

// lineSplitter assembles lines from arbitrary chunks. Lines longer than
// maxLineBytes are split.
type lineSplitter struct {
	pending []byte
}

// feed adds data and calls emit for every complete line.
func (s *lineSplitter) feed(data []byte, emit func(line []byte) error) error {
	buf := append(s.pending, data...)
	for {
		i := bytes.IndexByte(buf, '\n')
		switch {
		case i >= 0:
			if err := emit(bytes.TrimSuffix(buf[:i], []byte{'\r'})); err != nil {
				return err
			}
			buf = buf[i+1:]
		case len(buf) >= maxLineBytes:
			if err := emit(buf[:maxLineBytes]); err != nil {
				return err
			}
			buf = buf[maxLineBytes:]
		default:
			// Copy so the pending bytes do not pin the read buffer.
			s.pending = append([]byte(nil), buf...)
			return nil
		}
	}
}

// flush emits the unterminated rest.
func (s *lineSplitter) flush(emit func(line []byte) error) error {
	rest := s.pending
	s.pending = nil
	if len(rest) > 0 {
		return emit(rest)
	}
	return nil
}

// splitTimestamp separates the RFC 3339 timestamp that Kubernetes puts in
// front of the line when timestamps=true.
func splitTimestamp(line []byte) (string, []byte) {
	i := bytes.IndexByte(line, ' ')
	if i < 20 || i > 40 || line[0] < '0' || line[0] > '9' {
		return "", line
	}
	if _, err := time.Parse(time.RFC3339Nano, string(line[:i])); err != nil {
		return "", line
	}
	return string(line[:i]), line[i+1:]
}

// StreamLogs streams the logs of a pod container to w
// (GET /api/v1/namespaces/{ns}/pods/{pod}/log). It blocks until the stream
// ends and returns the end reason. The stream ends at the latest after
// c.maxStreamDuration, after c.maxStreamBytes of line data, when ctx is
// cancelled (client disconnect) or when w fails. In all of these cases the
// upstream response is closed. Log lines are only passed to w, never logged,
// and never part of an error.
func (c *Client) StreamLogs(ctx context.Context, namespace, pod string, opts LogOptions, w action.StreamWriter) (string, error) {
	if !namespaceRE.MatchString(namespace) || !nameRE.MatchString(pod) || len(pod) > maxNameLen ||
		(opts.Container != "" && !namespaceRE.MatchString(opts.Container)) {
		return "", &action.Error{Code: action.CodeInvalidParams, Message: "invalid namespace, pod or container"}
	}
	path := "/api/v1/namespaces/" + namespace + "/pods/" + pod + "/log"
	if err := checkRequest(http.MethodGet, path); err != nil {
		return "", &action.Error{Code: action.CodeInvalidRequest, Message: "request not allowed", Reason: err.Error()}
	}

	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, c.maxStreamDuration)
	defer cancel()

	q := url.Values{}
	q.Set("timestamps", "true")
	q.Set("tailLines", strconv.FormatInt(opts.Tail, 10))
	if opts.Container != "" {
		q.Set("container", opts.Container)
	}
	if opts.Follow {
		q.Set("follow", "true")
	}
	if opts.Since > 0 {
		q.Set("sinceSeconds", strconv.FormatInt(opts.Since, 10))
	}
	// No client timeout here: the stream is bounded by maxStreamDuration.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path+"?"+q.Encode(), nil)
	if err != nil {
		return "", &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "build request failed"}
	}
	req.Header.Set("Accept", "text/plain")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return endOrError(parent, ctx, mapTransportError(ctx, err))
	}
	defer resp.Body.Close()
	// Errors before the first byte; reasons carry the status code only.
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return "", &action.Error{Code: action.CodeNotFound, Message: "pod not found in the cluster", Reason: "status 404"}
	case http.StatusBadRequest:
		return "", &action.Error{Code: action.CodeInvalidParams, Message: "kubernetes rejected the log request (unknown container, or a container must be named for pods with several containers)", Reason: "status 400"}
	case http.StatusUnauthorized:
		return "", &action.Error{Code: action.CodeUpstreamError, Message: "kubernetes rejected the cluster credentials", Reason: "status 401"}
	case http.StatusForbidden:
		return "", &action.Error{Code: action.CodeUpstreamError, Message: "kubernetes denied access to the resource", Reason: "status 403"}
	default:
		return "", &action.Error{Code: action.CodeUpstreamError, Message: "kubernetes returned an error", Reason: fmt.Sprintf("status %d", resp.StatusCode)}
	}

	var total int64
	var writeErr error
	emit := func(line []byte) error {
		ts, rest := splitTimestamp(line)
		if total+int64(len(rest)) > c.maxStreamBytes {
			return errMaxBytes
		}
		if err := w.WriteFrame(action.Frame{Stream: logStream, Time: ts, Line: string(rest)}); err != nil {
			writeErr = err
			return err
		}
		total += int64(len(rest))
		return nil
	}

	split := &lineSplitter{}
	buf := make([]byte, 32<<10)
	var readErr error
	for readErr == nil {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			readErr = split.feed(buf[:n], emit)
		}
		if readErr == nil && err != nil {
			if !errors.Is(err, io.EOF) {
				readErr = err
			}
			break
		}
	}
	if readErr == nil {
		readErr = split.flush(emit)
	}

	switch {
	case readErr == nil && (parent.Err() != nil || ctx.Err() != nil):
		// The transport may report a cancelled body as a plain EOF, so a
		// clean end only counts as completed while both contexts are live.
		return endOrError(parent, ctx, context.Canceled)
	case readErr == nil:
		return action.EndCompleted, nil
	case errors.Is(readErr, errMaxBytes):
		return action.EndMaxBytes, nil
	case writeErr != nil && errors.Is(readErr, writeErr):
		return action.EndWriteFailed, nil
	}
	return endOrError(parent, ctx, readErr)
}

// endOrError maps an error to an end reason when the context ended (client
// gone or maximum duration) and otherwise to an upstream error.
func endOrError(parent, ctx context.Context, err error) (string, error) {
	switch {
	case parent.Err() != nil:
		return action.EndClientGone, nil
	case ctx.Err() != nil:
		return action.EndMaxDuration, nil
	}
	var ae *action.Error
	if errors.As(err, &ae) {
		return "", ae
	}
	return "", &action.Error{Code: action.CodeUpstreamError, Message: "kubernetes log stream interrupted", Reason: "log stream read failed"}
}
