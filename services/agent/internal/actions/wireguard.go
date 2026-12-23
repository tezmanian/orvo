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
		errors.Is(err, wireguard.ErrNoInterface),
		errors.Is(err, wireguard.ErrInvalidKey),
		errors.Is(err, wireguard.ErrInvalidAllowedIPs),
		errors.Is(err, wireguard.ErrInvalidEndpoint),
		errors.Is(err, wireguard.ErrNoServerKey),
		errors.Is(err, wireguard.ErrPeerExists),
		errors.Is(err, wireguard.ErrPeerNotFound),
		errors.Is(err, wireguard.ErrConfig),
		errors.Is(err, wireguard.ErrManualCheck):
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

// peerAdd creates a peer. The result holds the private key and the client
// config exactly once; Registry.Execute wipes it after serialising.
func (h *wireguardHandler) peerAdd(ctx context.Context, params json.RawMessage) (any, error) {
	var p struct {
		Interface  *string   `json:"interface"`
		AllowedIPs *[]string `json:"allowedIps"`
		Endpoint   *string   `json:"endpoint"`
	}
	if err := decodeStrict(params, &p); err != nil || p.Interface == nil || p.AllowedIPs == nil {
		return nil, errInvalid("invalid params")
	}
	endpoint := ""
	if p.Endpoint != nil {
		endpoint = *p.Endpoint
	}
	res, err := h.svc.AddPeer(ctx, *p.Interface, *p.AllowedIPs, endpoint)
	if err != nil {
		return nil, mapWireGuardError(err)
	}
	return res, nil
}

// peerRemove removes a peer from the config file and the interface.
func (h *wireguardHandler) peerRemove(ctx context.Context, params json.RawMessage) (any, error) {
	var p struct {
		Interface *string `json:"interface"`
		PublicKey *string `json:"publicKey"`
	}
	if err := decodeStrict(params, &p); err != nil || p.Interface == nil || p.PublicKey == nil {
		return nil, errInvalid("invalid params")
	}
	if err := h.svc.RemovePeer(ctx, *p.Interface, *p.PublicKey); err != nil {
		return nil, mapWireGuardError(err)
	}
	return map[string]bool{"removed": true}, nil
}
