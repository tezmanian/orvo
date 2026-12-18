// Package credactions registers the credential management actions
// (credentials.entry.*) in the action registry (ADR 0009).
//
// Secret values only travel as action params, in the request. No handler ever
// returns a secret, and the action log never contains params, so a secret does
// not appear in any response or log line.
package credactions

import (
	"context"
	"errors"
	"fmt"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/credstore"
)

// Action names.
const (
	ActionCreate  = "credentials.entry.create"
	ActionReplace = "credentials.entry.replace"
	ActionDelete  = "credentials.entry.delete"
	ActionList    = "credentials.entry.list"
)

// ListTarget is the fixed target of the list action.
const ListTarget = "all"

// MaxParamsBytes is the params size limit of create and replace. It leaves
// room for the largest secret (a kubeconfig, 96 KiB) plus JSON escaping.
const MaxParamsBytes = action.MaxParamsBytesCeiling

// Register adds the four credential actions, all admin-only; delete is
// destructive and needs a confirmation token.
func Register(reg *action.Registry, store *credstore.Store) error {
	h := &handlers{store: store}
	secretField := action.Field{
		Name:      "secret",
		Type:      action.String,
		Required:  true,
		MinLen:    1,
		MaxLen:    credstore.KubeconfigMaxSecretBytes,
		Multiline: true,
	}
	createSchema := action.Schema{
		{Name: "name", Type: action.String, Required: true, MinLen: 1, MaxLen: 64, Pattern: credstore.NameRE},
		secretField,
	}
	specs := []action.Spec{
		// The target of create is the credential type; the store generates the id.
		{
			Name:           ActionCreate,
			MinRole:        action.RoleAdmin,
			Schema:         createSchema,
			MaxParamsBytes: MaxParamsBytes,
			Handler:        h.create,
		},
		{
			Name:           ActionReplace,
			MinRole:        action.RoleAdmin,
			Schema:         action.Schema{secretField},
			MaxParamsBytes: MaxParamsBytes,
			Handler:        h.replace,
		},
		{Name: ActionDelete, MinRole: action.RoleAdmin, Destructive: true, Handler: h.delete},
		{Name: ActionList, MinRole: action.RoleAdmin, Handler: h.list},
	}
	for _, s := range specs {
		if err := reg.Register(s); err != nil {
			return fmt.Errorf("register credential actions: %w", err)
		}
	}
	return nil
}

type handlers struct{ store *credstore.Store }

func (h *handlers) create(_ context.Context, c action.Call) (any, error) {
	m, err := h.store.Create(c.Target, c.Params.String("name"), []byte(c.Params.String("secret")))
	if err != nil {
		return nil, mapError(err)
	}
	return m, nil
}

func (h *handlers) replace(_ context.Context, c action.Call) (any, error) {
	m, err := h.store.Replace(c.Target, []byte(c.Params.String("secret")))
	if err != nil {
		return nil, mapError(err)
	}
	return m, nil
}

func (h *handlers) delete(_ context.Context, c action.Call) (any, error) {
	if err := h.store.Delete(c.Target); err != nil {
		return nil, mapError(err)
	}
	return map[string]bool{"deleted": true}, nil
}

func (h *handlers) list(_ context.Context, c action.Call) (any, error) {
	if c.Target != ListTarget {
		return nil, &action.Error{Code: action.CodeInvalidRequest, Message: "target must be " + ListTarget}
	}
	return map[string]any{"entries": h.store.List()}, nil
}

// mapError turns store errors into typed errors with fixed messages. Any other
// error is returned as is; the dispatcher reports it as a generic internal
// error.
func mapError(err error) error {
	switch {
	case errors.Is(err, credstore.ErrNotFound):
		return &action.Error{Code: action.CodeNotFound, Message: "credential not found", Reason: "not found"}
	case errors.Is(err, credstore.ErrDuplicate):
		return &action.Error{Code: action.CodeInvalidParams, Message: "a credential with this type and name already exists", Reason: "duplicate"}
	case errors.Is(err, credstore.ErrInvalidType):
		return &action.Error{Code: action.CodeInvalidParams, Message: "unknown credential type", Reason: "unknown type"}
	case errors.Is(err, credstore.ErrInvalidID):
		return &action.Error{Code: action.CodeInvalidRequest, Message: "invalid credential id", Reason: "invalid id"}
	case errors.Is(err, credstore.ErrInvalidName):
		return &action.Error{Code: action.CodeInvalidParams, Message: "invalid credential name", Reason: "invalid name"}
	case errors.Is(err, credstore.ErrSecretSize):
		return &action.Error{Code: action.CodeInvalidParams, Message: "secret is empty or too large for this credential type", Reason: "secret size"}
	}
	return errors.New("credential store failure")
}
