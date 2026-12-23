package actions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/tezmanian/orvo/services/agent/internal/wireguard"
)

type wireguardHandler struct{ svc *wireguard.Service }

// mapWireGuardError keeps the error texts generic; ParseDump errors and
// runner errors never contain output.
func mapWireGuardError(err error) error {
	switch {
	case errors.Is(err, wireguard.ErrInvalidName),
		errors.Is(err, wireguard.ErrNotAllowed),
		errors.Is(err, wireguard.ErrNoInterface):
		return errInvalid(err.Error())
	}
	return errors.New("wg failed")
}

func (h *wireguardHandler) interfaceList(ctx context.Context, params json.RawMessage) (any, error) {
	var p struct {
		Interface *string `json:"interface"`
	}
	if t := bytes.TrimSpace(params); len(t) != 0 && string(t) != "null" {
		if err := decodeStrict(t, &p); err != nil {
			return nil, errInvalid("invalid params")
		}
	}
	name := ""
	if p.Interface != nil {
		name = *p.Interface
		if name == "" {
			return nil, errInvalid("invalid interface name")
		}
	}
	list, err := h.svc.Interfaces(ctx, name)
	if err != nil {
		return nil, mapWireGuardError(err)
	}
	return map[string]any{"interfaces": list}, nil
}

func (h *wireguardHandler) peerList(ctx context.Context, params json.RawMessage) (any, error) {
	var p struct {
		Interface *string `json:"interface"`
	}
	if err := decodeStrict(params, &p); err != nil || p.Interface == nil {
		return nil, errInvalid("invalid params")
	}
	peers, err := h.svc.Peers(ctx, *p.Interface)
	if err != nil {
		return nil, mapWireGuardError(err)
	}
	return map[string]any{"interface": *p.Interface, "peers": peers}, nil
}
