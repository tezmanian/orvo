package action

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
)

// Dispatcher authorises and runs actions. Every decision is logged.
type Dispatcher struct {
	registry *Registry
	confirms *confirm.Store
	log      *audit.Logger
	now      func() time.Time
}

// NewDispatcher wires registry, token store and action log. A nil log
// discards entries.
func NewDispatcher(r *Registry, c *confirm.Store, l *audit.Logger) *Dispatcher {
	if l == nil {
		l = audit.New(nil)
	}
	return &Dispatcher{registry: r, confirms: c, log: l, now: time.Now}
}

// Confirmation is the answer to a successful confirmation request.
type Confirmation struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (d *Dispatcher) record(ctx context.Context, e audit.Entry, start time.Time, err error) {
	e.Duration = d.now().Sub(start)
	if err == nil {
		e.Outcome = audit.OutcomeOK
	} else {
		var te *Error
		e.ErrorCode = string(CodeOf(err))
		if errors.As(err, &te) {
			e.Reason = te.Reason
		}
		e.Outcome = audit.OutcomeDenied
		if CodeOf(err) == CodeInternal || IsUpstreamFailure(CodeOf(err)) {
			e.Outcome = audit.OutcomeError
		}
	}
	d.log.Log(ctx, e)
}

// HandleAction decodes an envelope from r and executes it.
func (d *Dispatcher) HandleAction(ctx context.Context, r io.Reader) (any, error) {
	env, err := DecodeEnvelope(r)
	if err != nil {
		d.record(ctx, audit.Entry{Event: audit.EventAction}, d.now(), err)
		return nil, err
	}
	return d.Execute(ctx, env)
}

// Execute runs the checks in a fixed order: envelope, action lookup, role,
// params, confirmation token (destructive only), handler.
func (d *Dispatcher) Execute(ctx context.Context, env Envelope) (any, error) {
	start := d.now()
	entry := audit.Entry{Event: audit.EventAction, User: env.User, Role: env.Role, Action: env.Action, Target: env.Target}
	res, err := d.execute(ctx, env, &entry)
	d.record(ctx, entry, start, err)
	return res, err
}

func (d *Dispatcher) execute(ctx context.Context, env Envelope, entry *audit.Entry) (any, error) {
	spec, call, err := d.authorise(env, entry, false)
	if err != nil {
		return nil, err
	}
	// The collector exists only after authorisation, so rejected calls never
	// carry details.
	ctx, details := withDetails(ctx, spec.AuditKeys)
	res, err := spec.Handler(ctx, call)
	entry.Details = details.snapshot()
	if err != nil {
		var te *Error
		if errors.As(err, &te) {
			return nil, err
		}
		return nil, &Error{Code: CodeInternal, Message: "internal error", Reason: "handler failed"}
	}
	return res, nil
}

// authorise runs every check before a handler: envelope, lookup, role,
// params and (destructive only) the confirmation token. Streaming and
// non-streaming actions share it, so the order cannot diverge. stream says
// which endpoint was called; an action of the other kind is rejected.
func (d *Dispatcher) authorise(env Envelope, entry *audit.Entry, stream bool) (Spec, Call, error) {
	role, err := env.Validate()
	if err != nil {
		return Spec{}, Call{}, err
	}
	spec, ok := d.registry.Lookup(env.Action)
	if !ok {
		return Spec{}, Call{}, newError(CodeUnknownAction, "unknown action")
	}
	entry.Destructive = spec.Destructive
	if (spec.StreamHandler != nil) != stream {
		if stream {
			return Spec{}, Call{}, newError(CodeInvalidRequest, "action is not a streaming action")
		}
		return Spec{}, Call{}, newError(CodeInvalidRequest, "streaming action: use the stream endpoint")
	}
	if !role.AtLeast(spec.MinRole) {
		return Spec{}, Call{}, newError(CodeForbidden, "insufficient role")
	}
	params, err := validateParams(spec, env.Params)
	if err != nil {
		return Spec{}, Call{}, err
	}
	if spec.Destructive {
		// Only now is the token consumed, so a request that fails the role
		// or params check does not burn a valid token.
		if env.ConfirmationToken == "" {
			return Spec{}, Call{}, newError(CodeConfirmationRequired, "confirmation required")
		}
		if err := d.confirms.Consume(env.ConfirmationToken, env.User, env.Action, env.Target, params.Digest()); err != nil {
			return Spec{}, Call{}, &Error{Code: CodeConfirmationInvalid, Message: "confirmation token invalid or expired", Reason: reasonOf(err)}
		}
	}
	return spec, Call{User: env.User, Role: role, Target: env.Target, Params: params}, nil
}

func reasonOf(err error) string {
	switch {
	case errors.Is(err, confirm.ErrExpired):
		return "token expired"
	case errors.Is(err, confirm.ErrMismatch):
		return "token binding mismatch"
	case errors.Is(err, confirm.ErrUnknown):
		return "token unknown or reused"
	}
	return "token rejected"
}

// HandleConfirmation decodes a confirmation request from r and issues a token
// if the action exists, is destructive and the role suffices.
func (d *Dispatcher) HandleConfirmation(ctx context.Context, r io.Reader) (Confirmation, error) {
	start := d.now()
	entry := audit.Entry{Event: audit.EventConfirmation}
	var req ConfirmationRequest
	var c Confirmation
	err := decodeStrict(r, &req)
	if err == nil {
		entry.User, entry.Role, entry.Action, entry.Target = req.User, req.Role, req.Action, req.Target
		c, err = d.issue(req, &entry)
	}
	d.record(ctx, entry, start, err)
	return c, err
}

func (d *Dispatcher) issue(req ConfirmationRequest, entry *audit.Entry) (Confirmation, error) {
	role, err := req.Validate()
	if err != nil {
		return Confirmation{}, err
	}
	spec, ok := d.registry.Lookup(req.Action)
	if !ok {
		return Confirmation{}, newError(CodeUnknownAction, "unknown action")
	}
	entry.Destructive = spec.Destructive
	if !spec.Destructive {
		return Confirmation{}, newError(CodeInvalidRequest, "action does not need confirmation")
	}
	if !role.AtLeast(spec.MinRole) {
		return Confirmation{}, newError(CodeForbidden, "insufficient role")
	}
	// Check order: envelope fields, lookup, destructive, role, params. Params
	// are never logged; only their digest is kept, in memory.
	params, err := validateParams(spec, req.Params)
	if err != nil {
		return Confirmation{}, err
	}
	token, exp, err := d.confirms.Issue(req.User, req.Action, req.Target, params.Digest())
	if err != nil {
		return Confirmation{}, &Error{Code: CodeInternal, Message: "internal error", Reason: err.Error()}
	}
	return Confirmation{Token: token, ExpiresAt: exp.UTC()}, nil
}

// validateParams validates raw with the schema and size limit of spec. Action
// execution and confirmation requests share it, so both see the same params.
func validateParams(spec Spec, raw json.RawMessage) (Params, error) {
	limit := MaxParamsBytes
	if spec.MaxParamsBytes > 0 {
		limit = spec.MaxParamsBytes
	}
	return spec.Schema.ValidateLimit(raw, limit)
}
