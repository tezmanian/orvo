package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/audit"
)

// streamWriteTimeout is the time one frame may take to reach the client. A
// client that does not read for longer ends the stream, so a stalled
// connection cannot hold the upstream stream open.
const streamWriteTimeout = 15 * time.Second

// Frames of the NDJSON stream (one JSON object per line).
type logFrame struct {
	Stream string `json:"stream"`
	Time   string `json:"ts,omitempty"`
	Line   string `json:"line"`
}

type endFrame struct {
	End struct {
		Reason string `json:"reason"`
	} `json:"end"`
}

type errorFrame struct {
	Error struct {
		Code action.Code `json:"code"`
	} `json:"error"`
}

// ndjsonWriter writes frames as chunked NDJSON. Writes are synchronous and
// flushed, so a slow client blocks the producer (backpressure) instead of
// growing a buffer. The response is committed with the first frame; until
// then an error can still be sent as a normal JSON error.
type ndjsonWriter struct {
	w       http.ResponseWriter
	rc      *http.ResponseController
	timeout time.Duration
	started bool
}

func (s *ndjsonWriter) WriteFrame(f action.Frame) error {
	return s.send(logFrame{Stream: f.Stream, Time: f.Time, Line: f.Line})
}

func (s *ndjsonWriter) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if !s.started {
		h := s.w.Header()
		h.Set("Content-Type", "application/x-ndjson")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		s.w.WriteHeader(http.StatusOK)
		s.started = true
	}
	// The server has no WriteTimeout; the deadline is set per frame. Test
	// recorders do not support it.
	if err := s.rc.SetWriteDeadline(time.Now().Add(s.timeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	if _, err := s.w.Write(b); err != nil {
		return err
	}
	return s.rc.Flush()
}

// handleStream runs one streaming action (POST /actions/stream). It performs
// the same checks as POST /actions before the first byte; failures up to
// then are normal JSON errors with a status code. Afterwards the status is
// 200 and the stream ends with an end frame or an error frame.
func handleStream(d *action.Dispatcher, writeTimeout time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := audit.WithRequestID(r.Context(), audit.NewRequestID())
		st, err := d.OpenStream(ctx, r.Body)
		if err != nil {
			writeActionError(w, err)
			return
		}
		sw := &ndjsonWriter{w: w, rc: http.NewResponseController(w), timeout: writeTimeout}
		reason, err := st.Run(ctx, sw)
		switch {
		case err != nil && !sw.started:
			writeActionError(w, err)
		case err != nil:
			var f errorFrame
			f.Error.Code = action.PublicError(err).Code
			_ = sw.send(f)
		case reason == action.EndClientGone || reason == action.EndWriteFailed:
			// The client is gone or stalled; there is nobody to tell.
		default:
			var f endFrame
			f.End.Reason = reason
			_ = sw.send(f)
		}
	}
}
