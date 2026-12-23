package agentreg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// Action names of the WireGuard peer changes (forwarded to the agent).
const (
	ActionWireGuardPeerAdd    = "wireguard.peer.add"
	ActionWireGuardPeerRemove = "wireguard.peer.remove"
)

const (
	maxWGPeerAllowedIPs = 8
	maxWGConfigBytes    = 4096
	maxAuditValue       = 64 // keep in line with the action package
)

var (
	// Coarse shape checks for the schema; exact checks follow in the handlers.
	allowedIPsRE = regexp.MustCompile(`^[0-9A-Fa-f:.]+/[0-9]{1,3}(,[0-9A-Fa-f:.]+/[0-9]{1,3}){0,7}$`)
	endpointRE   = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]{3,261}$`)
	pubKeyRE     = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
	hostnameRE   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

// WireGuardPeerAdded is the validated result of wireguard.peer.add. It holds
// the one-time private key and client config: it is never logged (the
// formatting methods redact it) and never kept by the executor.
type WireGuardPeerAdded struct {
	Interface  string   `json:"interface"`
	PublicKey  string   `json:"publicKey"`
	AllowedIPs []string `json:"allowedIps"`
	PrivateKey string   `json:"privateKey"`
	Config     string   `json:"config"`
}

// String, GoString and LogValue keep the secrets out of accidental logging.
func (WireGuardPeerAdded) String() string   { return "[redacted peer config]" }
func (WireGuardPeerAdded) GoString() string { return "[redacted peer config]" }

// LogValue implements slog.LogValuer.
func (WireGuardPeerAdded) LogValue() slog.Value { return slog.StringValue("[redacted peer config]") }

// WireGuardPeerRemoved is the validated result of wireguard.peer.remove.
type WireGuardPeerRemoved struct {
	Removed bool `json:"removed"`
}

// parsePeerAllowedIPs splits and validates the comma separated CIDR list:
// 1..8 canonical prefixes (host bits zero), no default route, no duplicates.
func parsePeerAllowedIPs(s string) ([]string, error) {
	parts := strings.Split(s, ",")
	if len(parts) == 0 || len(parts) > maxWGPeerAllowedIPs {
		return nil, errors.New("invalid allowed ips")
	}
	seen := map[string]bool{}
	for _, c := range parts {
		p, err := netip.ParsePrefix(c)
		if err != nil || p.String() != c || p != p.Masked() || p.Bits() == 0 || seen[c] {
			return nil, errors.New("invalid allowed ips")
		}
		seen[c] = true
	}
	return parts, nil
}

// validEndpoint checks host:port (IPv6 in brackets, DNS names allowed).
func validEndpoint(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return false
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Zone() == ""
	}
	return hostnameRE.MatchString(host) && !strings.Contains(host, "..")
}

// auditList joins items for an audit detail (at most 64 bytes); when they do
// not fit, the rest is summarised as ",+N".
func auditList(items []string) string {
	full := strings.Join(items, ",")
	if len(full) <= maxAuditValue {
		return full
	}
	out := ""
	for i, it := range items {
		more := fmt.Sprintf(",+%d", len(items)-i)
		cand := it
		if out != "" {
			cand = out + "," + it
		}
		if len(cand)+len(more) > maxAuditValue {
			return out + more
		}
		out = cand
	}
	return out
}

func (s *Service) wireguardPeerAdd(ctx context.Context, c action.Call) (any, error) {
	name := c.Params.String("interface")
	if !validIfname(name) {
		return nil, &action.Error{Code: action.CodeInvalidParams, Message: "invalid interface name", Reason: "invalid interface"}
	}
	cidrs, err := parsePeerAllowedIPs(c.Params.String("allowedIps"))
	if err != nil {
		return nil, &action.Error{Code: action.CodeInvalidParams, Message: "invalid allowed ips", Reason: "invalid allowed ips"}
	}
	endpoint := c.Params.String("endpoint")
	if endpoint != "" && !validEndpoint(endpoint) {
		return nil, &action.Error{Code: action.CodeInvalidParams, Message: "invalid endpoint", Reason: "invalid endpoint"}
	}
	if err := s.activeAgent(c.Target); err != nil {
		return nil, err
	}
	// Audit details: interface and allowed ips now, the public key (chosen by
	// the agent) once it is known. Never the result.
	action.AddAuditDetail(ctx, "interface", name)
	action.AddAuditDetail(ctx, "allowed_ips", auditList(cidrs))
	payload := map[string]any{"interface": name, "allowedIps": cidrs}
	if endpoint != "" {
		payload["endpoint"] = endpoint
	}
	params, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	v, err := s.dispatch(ctx, c.Target, ActionWireGuardPeerAdd, params, validateWireGuardPeerAdded(name, cidrs))
	if err != nil {
		return nil, err
	}
	if added, ok := v.(WireGuardPeerAdded); ok {
		action.AddAuditDetail(ctx, "public_key", added.PublicKey)
	}
	return v, nil
}

func (s *Service) wireguardPeerRemove(ctx context.Context, c action.Call) (any, error) {
	name := c.Params.String("interface")
	key := c.Params.String("publicKey")
	if !validIfname(name) {
		return nil, &action.Error{Code: action.CodeInvalidParams, Message: "invalid interface name", Reason: "invalid interface"}
	}
	if !validWGKey(key) {
		return nil, &action.Error{Code: action.CodeInvalidParams, Message: "invalid public key", Reason: "invalid public key"}
	}
	if err := s.activeAgent(c.Target); err != nil {
		return nil, err
	}
	action.AddAuditDetail(ctx, "interface", name)
	action.AddAuditDetail(ctx, "public_key", key)
	params, err := json.Marshal(map[string]string{"interface": name, "publicKey": key})
	if err != nil {
		return nil, err
	}
	return s.dispatch(ctx, c.Target, ActionWireGuardPeerRemove, params, validateWireGuardPeerRemoved)
}

// validWGConfigText accepts printable ASCII plus CR, LF and tab, bounded.
func validWGConfigText(s string) bool {
	if len(s) == 0 || len(s) > maxWGConfigBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c > 0x7e {
			return false
		}
	}
	return true
}

// validateWireGuardPeerAdded insists on exactly the expected fields and on an
// answer about the interface and allowed ips that were asked for. Errors never
// carry the result.
func validateWireGuardPeerAdded(iface string, allowed []string) Validator {
	return func(data json.RawMessage) (any, error) {
		var raw struct {
			Interface  *string   `json:"interface"`
			PublicKey  *string   `json:"publicKey"`
			AllowedIPs *[]string `json:"allowedIps"`
			PrivateKey *string   `json:"privateKey"`
			Config     *string   `json:"config"`
		}
		if err := decodeStrict(data, &raw); err != nil {
			return nil, ErrInvalidResult
		}
		if raw.Interface == nil || raw.PublicKey == nil || raw.AllowedIPs == nil || raw.PrivateKey == nil || raw.Config == nil {
			return nil, ErrInvalidResult
		}
		if *raw.Interface != iface || !validWGKey(*raw.PublicKey) || !validWGKey(*raw.PrivateKey) ||
			*raw.PublicKey == *raw.PrivateKey || !validWGConfigText(*raw.Config) ||
			!strings.Contains(*raw.Config, "PrivateKey = "+*raw.PrivateKey) || len(*raw.AllowedIPs) != len(allowed) {
			return nil, ErrInvalidResult
		}
		for i, a := range *raw.AllowedIPs {
			if a != allowed[i] {
				return nil, ErrInvalidResult
			}
		}
		return WireGuardPeerAdded{
			Interface: *raw.Interface, PublicKey: *raw.PublicKey, AllowedIPs: *raw.AllowedIPs,
			PrivateKey: *raw.PrivateKey, Config: *raw.Config,
		}, nil
	}
}

func validateWireGuardPeerRemoved(data json.RawMessage) (any, error) {
	var raw struct {
		Removed *bool `json:"removed"`
	}
	if err := decodeStrict(data, &raw); err != nil || raw.Removed == nil || !*raw.Removed {
		return nil, ErrInvalidResult
	}
	return WireGuardPeerRemoved{Removed: true}, nil
}
