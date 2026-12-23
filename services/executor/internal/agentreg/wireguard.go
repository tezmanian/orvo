package agentreg

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"regexp"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// Action names of the read-only WireGuard queries (forwarded to the agent).
const (
	ActionWireGuardInterfaceList = "wireguard.interface.list"
	ActionWireGuardPeerList      = "wireguard.peer.list"
)

// ifnameRE accepts Linux interface names (1..15 bytes, no leading "-").
// "." and ".." are rejected in validIfname.
var ifnameRE = regexp.MustCompile(`^[A-Za-z0-9_=+.][A-Za-z0-9_=+.-]{0,14}$`)

const (
	maxWGInterfaces = 64
	maxWGPeers      = 1024
	maxWGAllowedIPs = 512
	maxWGCounter    = uint64(1) << 53
	maxWGHandshake  = int64(1) << 40
)

func validIfname(n string) bool {
	return ifnameRE.MatchString(n) && n != "." && n != ".." && n != "all" && n != "interfaces"
}

// WireGuardInterface is the validated per-interface result. There is no key
// field other than the public key.
type WireGuardInterface struct {
	Name       string `json:"name"`
	PublicKey  string `json:"publicKey"`
	ListenPort int    `json:"listenPort"`
	Fwmark     uint32 `json:"fwmark"`
	PeerCount  int    `json:"peerCount"`
}

// WireGuardPeer is the validated per-peer result.
type WireGuardPeer struct {
	PublicKey           string   `json:"publicKey"`
	Endpoint            string   `json:"endpoint"`
	AllowedIPs          []string `json:"allowedIps"`
	LatestHandshake     int64    `json:"latestHandshake"`
	TransferRx          uint64   `json:"transferRx"`
	TransferTx          uint64   `json:"transferTx"`
	PersistentKeepalive int      `json:"persistentKeepalive"`
}

// WireGuardInterfaces is the validated result of wireguard.interface.list.
type WireGuardInterfaces struct {
	Interfaces []WireGuardInterface `json:"interfaces"`
}

// WireGuardPeers is the validated result of wireguard.peer.list.
type WireGuardPeers struct {
	Interface string          `json:"interface"`
	Peers     []WireGuardPeer `json:"peers"`
}

func (s *Service) wireguardInterfaceList(ctx context.Context, c action.Call) (any, error) {
	name := c.Params.String("interface")
	if name != "" && !validIfname(name) {
		return nil, &action.Error{Code: action.CodeInvalidParams, Message: "invalid interface name", Reason: "invalid interface"}
	}
	if err := s.activeAgent(c.Target); err != nil {
		return nil, err
	}
	params := json.RawMessage("{}")
	if name != "" {
		b, err := json.Marshal(map[string]string{"interface": name})
		if err != nil {
			return nil, err
		}
		params = b
	}
	return s.dispatch(ctx, c.Target, ActionWireGuardInterfaceList, params, validateWireGuardInterfaces(name))
}

func (s *Service) wireguardPeerList(ctx context.Context, c action.Call) (any, error) {
	name := c.Params.String("interface")
	if !validIfname(name) {
		return nil, &action.Error{Code: action.CodeInvalidParams, Message: "invalid interface name", Reason: "invalid interface"}
	}
	if err := s.activeAgent(c.Target); err != nil {
		return nil, err
	}
	params, err := json.Marshal(map[string]string{"interface": name})
	if err != nil {
		return nil, err
	}
	return s.dispatch(ctx, c.Target, ActionWireGuardPeerList, params, validateWireGuardPeers(name))
}

// validWGKey checks a base64 encoded 32 byte public key.
func validWGKey(k string) bool {
	if len(k) != 44 {
		return false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(k)
	return err == nil && len(raw) == 32
}

func validateWireGuardInterfaces(want string) Validator {
	return func(data json.RawMessage) (any, error) {
		var raw struct {
			Interfaces *[]WireGuardInterface `json:"interfaces"`
		}
		if err := decodeStrict(data, &raw); err != nil || raw.Interfaces == nil {
			return nil, ErrInvalidResult
		}
		list := *raw.Interfaces
		if len(list) == 0 || len(list) > maxWGInterfaces || (want != "" && len(list) != 1) {
			return nil, ErrInvalidResult
		}
		seen := map[string]bool{}
		for _, i := range list {
			if !validIfname(i.Name) || seen[i.Name] || (want != "" && i.Name != want) {
				return nil, ErrInvalidResult
			}
			seen[i.Name] = true
			if (i.PublicKey != "" && !validWGKey(i.PublicKey)) || i.ListenPort < 0 || i.ListenPort > 65535 ||
				i.PeerCount < 0 || i.PeerCount > maxWGPeers {
				return nil, ErrInvalidResult
			}
		}
		return WireGuardInterfaces{Interfaces: list}, nil
	}
}

func validateWireGuardPeers(want string) Validator {
	return func(data json.RawMessage) (any, error) {
		var raw struct {
			Interface *string          `json:"interface"`
			Peers     *[]WireGuardPeer `json:"peers"`
		}
		if err := decodeStrict(data, &raw); err != nil || raw.Interface == nil || raw.Peers == nil {
			return nil, ErrInvalidResult
		}
		if *raw.Interface != want || len(*raw.Peers) > maxWGPeers {
			return nil, ErrInvalidResult
		}
		for i := range *raw.Peers {
			p := &(*raw.Peers)[i]
			if !validWGKey(p.PublicKey) || p.AllowedIPs == nil || len(p.AllowedIPs) > maxWGAllowedIPs ||
				p.LatestHandshake < 0 || p.LatestHandshake > maxWGHandshake ||
				p.TransferRx > maxWGCounter || p.TransferTx > maxWGCounter ||
				p.PersistentKeepalive < 0 || p.PersistentKeepalive > 65535 {
				return nil, ErrInvalidResult
			}
			if p.Endpoint != "" {
				ap, err := netip.ParseAddrPort(p.Endpoint)
				if err != nil || ap.Port() == 0 || ap.String() != p.Endpoint {
					return nil, ErrInvalidResult
				}
			}
			for _, cidr := range p.AllowedIPs {
				pfx, err := netip.ParsePrefix(cidr)
				if err != nil || pfx.String() != cidr {
					return nil, ErrInvalidResult
				}
			}
		}
		return WireGuardPeers{Interface: *raw.Interface, Peers: *raw.Peers}, nil
	}
}
