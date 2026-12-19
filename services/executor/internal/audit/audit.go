// Package audit writes the executor's structured action log.
//
// Entries contain who did what to which target with which outcome. They never
// contain parameter values or confirmation tokens. The only exception are
// Details: a few fixed, non-secret fields an action declared explicitly.
package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/identity"
)

// Outcomes.
const (
	OutcomeOK     = "ok"
	OutcomeDenied = "denied"
	OutcomeError  = "error"
)

// Events.
const (
	EventAction       = "action"
	EventConfirmation = "confirmation"
	EventStreamStart  = "stream_start"
	EventStreamEnd    = "stream_end"
	EventEnrolment    = "enrolment"
)

// Detail is one fixed, non-secret key/value pair of an entry (for example
// the site and MAC of a device restart). Actions declare their keys up front;
// see action.AddAuditDetail.
type Detail struct {
	Key   string
	Value string
}

// Entry is one log record.
type Entry struct {
	Event       string
	User        string
	Role        string
	Action      string
	Target      string
	Destructive bool
	Outcome     string
	ErrorCode   string

	// Reason is an internal detail (for example "expired"); never shown to the
	// caller.
	Reason   string
	Duration time.Duration

	// Bytes and EndReason describe a finished stream (EventStreamEnd). They
	// are metadata only; streamed content is never logged.
	Bytes     int64
	EndReason string

	// Details are optional, explicitly declared non-secret fields of the
	// action. They are logged as the group "details" and only when set.
	Details []Detail
}

// Logger writes entries through slog.
type Logger struct{ l *slog.Logger }

// New returns a Logger; a nil logger discards everything.
func New(l *slog.Logger) *Logger {
	if l == nil {
		l = slog.New(slog.DiscardHandler)
	}
	return &Logger{l: l}
}

type ctxKey struct{}

// NewRequestID returns a random request ID.
func NewRequestID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// WithRequestID stores the request ID in the context.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// Log writes the entry; request ID and client CN come from the context.
func (a *Logger) Log(ctx context.Context, e Entry) {
	reqID, _ := ctx.Value(ctxKey{}).(string)
	cn := ""
	if id, ok := identity.FromContext(ctx); ok {
		cn = id.CommonName
	}
	level := slog.LevelInfo
	switch e.Outcome {
	case OutcomeDenied:
		level = slog.LevelWarn
	case OutcomeError:
		level = slog.LevelError
	}
	attrs := []slog.Attr{
		slog.String("event", e.Event),
		slog.String("user", e.User),
		slog.String("role", e.Role),
		slog.String("action", e.Action),
		slog.String("target", e.Target),
		slog.Bool("destructive", e.Destructive),
		slog.String("outcome", e.Outcome),
		slog.String("request_id", reqID),
		slog.String("client_cn", cn),
		slog.Int64("duration_ms", e.Duration.Milliseconds()),
	}
	if e.ErrorCode != "" {
		attrs = append(attrs, slog.String("error_code", e.ErrorCode))
	}
	if e.Event == EventStreamEnd {
		attrs = append(attrs, slog.Int64("bytes", e.Bytes))
	}
	if e.EndReason != "" {
		attrs = append(attrs, slog.String("end_reason", e.EndReason))
	}
	if e.Reason != "" {
		attrs = append(attrs, slog.String("reason", e.Reason))
	}
	if len(e.Details) > 0 {
		args := make([]any, 0, len(e.Details))
		for _, d := range e.Details {
			args = append(args, slog.String(d.Key, d.Value))
		}
		attrs = append(attrs, slog.Group("details", args...))
	}
	a.l.LogAttrs(ctx, level, "action log", attrs...)
}
