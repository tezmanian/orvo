package action

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/audit"
)

// Frame is one output line of a streaming action.
type Frame struct {
	Stream string // for example "stdout" or "stderr"
	Time   string // optional timestamp as sent by the source
	Line   string
}

// StreamWriter receives the frames of a streaming action. WriteFrame blocks
// until the consumer accepted the frame (backpressure) and returns an error
// once the consumer is gone or too slow; the handler must then stop.
type StreamWriter interface {
	WriteFrame(Frame) error
}

// StreamHandler performs a streaming action. It returns the reason the
// stream ended (one of the End* constants) or an error. Limits (duration,
// bytes) are enforced by the handler's integration, never by the caller.
type StreamHandler func(ctx context.Context, call Call, w StreamWriter) (string, error)

// End reasons of a stream.
const (
	EndCompleted   = "completed"
	EndMaxDuration = "max_duration"
	EndMaxBytes    = "max_bytes"
	EndClientGone  = "client_disconnect"
	EndWriteFailed = "write_failed"
)

// Stream is an authorised streaming action that has not run yet.
type Stream struct {
	d     *Dispatcher
	spec  Spec
	call  Call
	entry audit.Entry
	start time.Time
}

// OpenStream decodes an envelope from r and runs the same checks as Execute
// (envelope, lookup, role, params, confirmation token). Only if all pass is a
// Stream returned and the "stream_start" entry written. Failures are logged
// like denied actions.
func (d *Dispatcher) OpenStream(ctx context.Context, r io.Reader) (*Stream, error) {
	start := d.now()
	env, err := DecodeEnvelope(r)
	if err != nil {
		d.record(ctx, audit.Entry{Event: audit.EventAction}, start, err)
		return nil, err
	}
	entry := audit.Entry{Event: audit.EventAction, User: env.User, Role: env.Role, Action: env.Action, Target: env.Target}
	spec, call, err := d.authorise(env, &entry, true)
	if err != nil {
		d.record(ctx, entry, start, err)
		return nil, err
	}
	begin := entry
	begin.Event = audit.EventStreamStart
	begin.Outcome = audit.OutcomeOK
	d.log.Log(ctx, begin)
	return &Stream{d: d, spec: spec, call: call, entry: entry, start: start}, nil
}

// Run executes the stream handler and writes the "stream_end" entry with
// outcome, duration, byte count and end reason. Streamed content and
// parameter values are never logged. It returns the end reason or an error.
func (s *Stream) Run(ctx context.Context, w StreamWriter) (string, error) {
	cw := &countingWriter{w: w}
	reason, err := s.spec.StreamHandler(ctx, s.call, cw)
	if err != nil {
		var te *Error
		if !errors.As(err, &te) {
			err = &Error{Code: CodeInternal, Message: "internal error", Reason: "handler failed"}
		}
		reason = ""
	} else if reason == "" {
		reason = EndCompleted
	}
	e := s.entry
	e.Event = audit.EventStreamEnd
	e.Bytes = cw.bytes
	e.EndReason = reason
	s.d.record(ctx, e, s.start, err)
	return reason, err
}

type countingWriter struct {
	w     StreamWriter
	bytes int64
}

func (c *countingWriter) WriteFrame(f Frame) error {
	if err := c.w.WriteFrame(f); err != nil {
		return err
	}
	c.bytes += int64(len(f.Line))
	return nil
}
