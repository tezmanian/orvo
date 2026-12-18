package docker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// Log streaming limits. They are executor-side constants: the caller can
// choose neither a longer duration nor more bytes.
const (
	// maxLogStreamDuration is the hard maximum lifetime of one log stream.
	maxLogStreamDuration = 5 * time.Minute

	// maxLogStreamBytes caps the line bytes sent in one stream.
	maxLogStreamBytes int64 = 16 << 20

	// maxFrameBytes caps one multiplexed frame. A larger length is treated as
	// corruption instead of buffering it.
	maxFrameBytes = 1 << 20

	// maxLineBytes caps one emitted line; longer lines are split.
	maxLineBytes = 64 << 10

	defaultLogTail = 100
	maxLogTail     = 5000

	// maxLogSince is 2100-01-01 as Unix seconds.
	maxLogSince = 4102444800
)

// LogOptions are the validated parameters of a log stream.
type LogOptions struct {
	Follow bool
	Tail   int64
	Since  int64 // Unix seconds, 0 = unset
}

var (
	errBadFrame      = errors.New("invalid docker log frame header")
	errFrameTooLarge = errors.New("docker log frame too large")
	errMaxBytes      = errors.New("stream byte limit reached")
)

// Stream names of a demultiplexed log.
const (
	streamStdout = "stdout"
	streamStderr = "stderr"
)

// demuxer reads Docker's multiplexed stream format: every frame has an 8-byte
// header (type, three zero bytes, 4-byte big-endian length) and a payload.
type demuxer struct {
	r io.Reader
}

// next returns the next frame. io.EOF is returned only at a frame boundary;
// a stream that ends inside a header or payload gives io.ErrUnexpectedEOF.
func (d *demuxer) next() (string, []byte, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(d.r, hdr[:]); err != nil {
		return "", nil, err
	}
	var stream string
	switch hdr[0] {
	case 0, 1: // 0 is stdin, which Docker reports as stdout
		stream = streamStdout
	case 2:
		stream = streamStderr
	default:
		return "", nil, errBadFrame
	}
	if hdr[1] != 0 || hdr[2] != 0 || hdr[3] != 0 {
		return "", nil, errBadFrame
	}
	size := binary.BigEndian.Uint32(hdr[4:])
	if size > maxFrameBytes {
		return "", nil, errFrameTooLarge
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(d.r, payload); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return "", nil, err
	}
	return stream, payload, nil
}

// lineSplitter assembles lines per stream, because frames may end in the
// middle of a line and one frame may hold several lines.
type lineSplitter struct {
	pending map[string][]byte
}

func newLineSplitter() *lineSplitter {
	return &lineSplitter{pending: map[string][]byte{}}
}

// feed adds data of one stream and calls emit for every complete line.
func (s *lineSplitter) feed(stream string, data []byte, emit func(stream string, line []byte) error) error {
	buf := append(s.pending[stream], data...)
	for {
		i := bytes.IndexByte(buf, '\n')
		switch {
		case i >= 0:
			line := bytes.TrimSuffix(buf[:i], []byte{'\r'})
			if err := emit(stream, line); err != nil {
				return err
			}
			buf = buf[i+1:]
		case len(buf) >= maxLineBytes:
			if err := emit(stream, buf[:maxLineBytes]); err != nil {
				return err
			}
			buf = buf[maxLineBytes:]
		default:
			// Copy so the pending bytes do not pin the caller's buffer.
			s.pending[stream] = append([]byte(nil), buf...)
			return nil
		}
	}
}

// flush emits the unterminated rest of each stream.
func (s *lineSplitter) flush(emit func(stream string, line []byte) error) error {
	for _, stream := range []string{streamStdout, streamStderr} {
		if rest := s.pending[stream]; len(rest) > 0 {
			s.pending[stream] = nil
			if err := emit(stream, rest); err != nil {
				return err
			}
		}
	}
	return nil
}

// splitTimestamp separates the RFC 3339 timestamp that Docker prepends when
// timestamps=1 is set. Lines without a plausible timestamp are returned whole.
func splitTimestamp(line []byte) (ts string, rest []byte) {
	i := bytes.IndexByte(line, ' ')
	if i < 20 || i > 40 || line[0] < '0' || line[0] > '9' {
		return "", line
	}
	if _, err := time.Parse(time.RFC3339Nano, string(line[:i])); err != nil {
		return "", line
	}
	return string(line[:i]), line[i+1:]
}

// isTTY reads Config.Tty. Containers with a TTY send a raw stream without
// frame headers.
func (c *Client) isTTY(ctx context.Context, id string) (bool, error) {
	var in engineInspect
	if _, err := c.get(ctx, "/containers/"+url.PathEscape(id)+"/json", nil, &in); err != nil {
		return false, err
	}
	return in.Config.Tty, nil
}

// StreamLogs streams the logs of a container to w (GET /containers/{id}/logs).
// It blocks until the stream ends and returns the end reason. The stream ends
// at the latest after c.maxStreamDuration, after c.maxStreamBytes of line
// data, when ctx is cancelled (client disconnect) or when w fails. In all of
// these cases the upstream response is closed, which also closes the
// connection to Docker. Log lines are only passed to w, never logged.
func (c *Client) StreamLogs(ctx context.Context, id string, opts LogOptions, w action.StreamWriter) (string, error) {
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, c.maxStreamDuration)
	defer cancel()

	tty, err := c.isTTY(ctx, id)
	if err != nil {
		return endOrError(parent, ctx, err)
	}

	q := url.Values{}
	q.Set("stdout", "1")
	q.Set("stderr", "1")
	q.Set("timestamps", "1")
	q.Set("tail", strconv.FormatInt(opts.Tail, 10))
	if opts.Follow {
		q.Set("follow", "1")
	}
	if opts.Since > 0 {
		q.Set("since", strconv.FormatInt(opts.Since, 10))
	}
	path := "/containers/" + url.PathEscape(id) + "/logs"
	// No client timeout here: the stream is bounded by maxStreamDuration.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/"+apiVersion+path+"?"+q.Encode(), nil)
	if err != nil {
		return "", &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "build request: " + err.Error()}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return endOrError(parent, ctx, mapTransportError(ctx, err))
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return "", &action.Error{Code: action.CodeNotFound, Message: "not found", Reason: "docker returned 404 for " + path}
	case resp.StatusCode != http.StatusOK:
		return "", &action.Error{Code: action.CodeUpstreamError, Message: "docker endpoint returned an error", Reason: fmt.Sprintf("docker returned status %d for %s", resp.StatusCode, path)}
	}

	var total int64
	var writeErr error
	emit := func(stream string, line []byte) error {
		ts, rest := splitTimestamp(line)
		if total+int64(len(rest)) > c.maxStreamBytes {
			return errMaxBytes
		}
		if err := w.WriteFrame(action.Frame{Stream: stream, Time: ts, Line: string(rest)}); err != nil {
			writeErr = err
			return err
		}
		total += int64(len(rest))
		return nil
	}

	split := newLineSplitter()
	var readErr error
	if tty {
		readErr = readRaw(resp.Body, split, emit)
	} else {
		readErr = readMultiplexed(resp.Body, split, emit)
	}
	if readErr == nil {
		readErr = split.flush(emit)
	}

	switch {
	case readErr == nil:
		return action.EndCompleted, nil
	case errors.Is(readErr, errMaxBytes):
		return action.EndMaxBytes, nil
	case writeErr != nil && errors.Is(readErr, writeErr):
		return action.EndWriteFailed, nil
	case parent.Err() != nil || ctx.Err() != nil:
		return endOrError(parent, ctx, readErr)
	case errors.Is(readErr, errBadFrame), errors.Is(readErr, errFrameTooLarge), errors.Is(readErr, io.ErrUnexpectedEOF):
		return "", &action.Error{Code: action.CodeUpstreamError, Message: "docker endpoint returned an error", Reason: "malformed log stream: " + readErr.Error()}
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
	return "", mapTransportError(ctx, err)
}

func readMultiplexed(r io.Reader, split *lineSplitter, emit func(string, []byte) error) error {
	d := &demuxer{r: r}
	for {
		stream, payload, err := d.next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(payload) == 0 {
			continue
		}
		if err := split.feed(stream, payload, emit); err != nil {
			return err
		}
	}
}

func readRaw(r io.Reader, split *lineSplitter, emit func(string, []byte) error) error {
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if ferr := split.feed(streamStdout, buf[:n], emit); ferr != nil {
				return ferr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
