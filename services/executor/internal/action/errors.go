package action

import (
	"errors"
	"net/http"
)

// Code is a stable, machine-readable error code.
type Code string

// Error codes returned to the API.
const (
	CodeUnknownAction        Code = "unknown_action"
	CodeInvalidRequest       Code = "invalid_request"
	CodeInvalidParams        Code = "invalid_params"
	CodeNotFound             Code = "not_found"
	CodeForbidden            Code = "forbidden"
	CodeConfirmationRequired Code = "confirmation_required"
	CodeConfirmationInvalid  Code = "confirmation_invalid"
	CodeNotFound             Code = "not_found"
	CodeUpstreamUnavailable  Code = "upstream_unavailable"
	CodeUpstreamTimeout      Code = "upstream_timeout"
	CodeUpstreamError        Code = "upstream_error"
	CodeInternal             Code = "internal_error"
)

// IsUpstreamFailure reports whether the code means that an integration
// (not the caller) failed. Such failures are logged as errors, not denials.
func IsUpstreamFailure(c Code) bool {
	return c == CodeUpstreamUnavailable || c == CodeUpstreamTimeout || c == CodeUpstreamError
}

// Error is a typed error. Message is safe to show to the caller; Reason is
// internal (log only).
type Error struct {
	Code    Code
	Message string
	Reason  string
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Message }

func newError(code Code, msg string) *Error { return &Error{Code: code, Message: msg} }

// CodeOf returns the code of err, or CodeInternal for untyped errors.
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return CodeInternal
}

// HTTPStatus maps an error to an HTTP status code.
func HTTPStatus(err error) int {
	switch CodeOf(err) {
	case CodeUnknownAction, CodeNotFound:
		return http.StatusNotFound
	case CodeInvalidRequest:
		return http.StatusBadRequest
	case CodeInvalidParams:
		return http.StatusUnprocessableEntity
	case CodeForbidden, CodeConfirmationInvalid:
		return http.StatusForbidden
	case CodeConfirmationRequired:
		return http.StatusConflict
	case CodeNotFound:
		return http.StatusNotFound
	case CodeUpstreamUnavailable, CodeUpstreamError:
		return http.StatusBadGateway
	case CodeUpstreamTimeout:
		return http.StatusGatewayTimeout
	}
	return http.StatusInternalServerError
}

// PublicError returns the typed error to send to the caller. Untyped errors
// become a generic internal error without details.
func PublicError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return &Error{Code: e.Code, Message: e.Message}
	}
	return newError(CodeInternal, "internal error")
}
