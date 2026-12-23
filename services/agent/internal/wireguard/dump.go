package wireguard

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/netip"
	"strconv"
)

// Limits for the dump parser.
const (
	maxPeers         = 1024
	maxLineBytes     = 8 << 10
	maxAllowedIPs    = 512
	maxCounter       = uint64(1) << 53 // keeps JSON numbers exact
	maxHandshakeUnix = uint64(1) << 40
)

const (
	none = "(none)"
	off  = "off"
)

// errDump is the only error the parser returns. It never carries input.
var errDump = errors.New("unexpected wg output")

// InterfaceInfo is the result for one interface. It has no private key.
// PublicKey is empty if the interface has no key, Fwmark 0 means off.
type InterfaceInfo struct {
	Name       string `json:"name"`
	PublicKey  string `json:"publicKey"`
	ListenPort int    `json:"listenPort"`
	Fwmark     uint32 `json:"fwmark"`
	PeerCount  int    `json:"peerCount"`
}

// PeerInfo is the result for one peer. It has no preshared key. Endpoint is
// empty if unknown, LatestHandshake is unix seconds (0 = never),
// PersistentKeepalive is in seconds (0 = off).
type PeerInfo struct {
	PublicKey           string   `json:"publicKey"`
	Endpoint            string   `json:"endpoint"`
	AllowedIPs          []string `json:"allowedIps"`
	LatestHandshake     int64    `json:"latestHandshake"`
	TransferRx          uint64   `json:"transferRx"`
	TransferTx          uint64   `json:"transferTx"`
	PersistentKeepalive int      `json:"persistentKeepalive"`
}

// ParseDump parses the output of "wg show <iface> dump". Line 1 is the
// interface (private-key, public-key, listen-port, fwmark), every further
// line a peer (public-key, preshared-key, endpoint, allowed-ips,
// latest-handshake, transfer-rx, transfer-tx, persistent-keepalive), all
// tab separated. The private key and the preshared keys are skipped by
// position: they are neither validated, converted to strings nor stored. Any
// deviation yields errDump without echoing input.
func ParseDump(out []byte) (InterfaceInfo, []PeerInfo, error) {
	var info InterfaceInfo
	if len(out) == 0 || out[len(out)-1] != '\n' {
		return info, nil, errDump
	}
	out = out[:len(out)-1]
	peers := []PeerInfo{}
	first := true
	for {
		line := out
		rest, more := []byte(nil), false
		if i := bytes.IndexByte(out, '\n'); i >= 0 {
			line, rest, more = out[:i], out[i+1:], true
		}
		if len(line) == 0 || len(line) > maxLineBytes {
			return InterfaceInfo{}, nil, errDump
		}
		fields := bytes.Split(line, []byte{'\t'})
		if first {
			var err error
			if info, err = parseInterface(fields); err != nil {
				return InterfaceInfo{}, nil, errDump
			}
			first = false
		} else {
			if len(peers) >= maxPeers {
				return InterfaceInfo{}, nil, errDump
			}
			p, err := parsePeer(fields)
			if err != nil {
				return InterfaceInfo{}, nil, errDump
			}
			peers = append(peers, p)
		}
		if !more {
			break
		}
		out = rest
	}
	info.PeerCount = len(peers)
	return info, peers, nil
}

func parseInterface(f [][]byte) (InterfaceInfo, error) {
	if len(f) != 4 {
		return InterfaceInfo{}, errDump
	}
	// f[0] is the private key: skipped.
	var info InterfaceInfo
	if string(f[1]) != none {
		k, err := publicKey(f[1])
		if err != nil {
			return info, err
		}
		info.PublicKey = k
	}
	port, err := parseUint(f[2], 65535)
	if err != nil {
		return info, err
	}
	info.ListenPort = int(port)
	if string(f[3]) != off {
		s := string(f[3])
		base := 10
		if len(s) > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
			s, base = s[2:], 16
		}
		v, err := strconv.ParseUint(s, base, 32)
		if err != nil {
			return info, errDump
		}
		info.Fwmark = uint32(v)
	}
	return info, nil
}

func parsePeer(f [][]byte) (PeerInfo, error) {
	if len(f) != 8 {
		return PeerInfo{}, errDump
	}
	// f[1] is the preshared key: skipped.
	p := PeerInfo{AllowedIPs: []string{}}
	var err error
	if p.PublicKey, err = publicKey(f[0]); err != nil {
		return PeerInfo{}, err
	}
	if string(f[2]) != none {
		ap, err := netip.ParseAddrPort(string(f[2]))
		if err != nil || ap.Port() == 0 {
			return PeerInfo{}, errDump
		}
		p.Endpoint = ap.String()
	}
	if string(f[3]) != none {
		parts := bytes.Split(f[3], []byte{','})
		if len(parts) > maxAllowedIPs {
			return PeerInfo{}, errDump
		}
		for _, part := range parts {
			pfx, err := netip.ParsePrefix(string(part))
			if err != nil {
				return PeerInfo{}, errDump
			}
			p.AllowedIPs = append(p.AllowedIPs, pfx.String())
		}
	}
	hs, err := parseUint(f[4], maxHandshakeUnix)
	if err != nil {
		return PeerInfo{}, err
	}
	p.LatestHandshake = int64(hs)
	rx, err := parseUint(f[5], maxCounter)
	if err != nil {
		return PeerInfo{}, err
	}
	tx, err := parseUint(f[6], maxCounter)
	if err != nil {
		return PeerInfo{}, err
	}
	p.TransferRx, p.TransferTx = rx, tx
	if string(f[7]) != off {
		ka, err := parseUint(f[7], 65535)
		if err != nil {
			return PeerInfo{}, err
		}
		p.PersistentKeepalive = int(ka)
	}
	return p, nil
}

// parseUint parses a plain decimal number 0..max.
func parseUint(b []byte, max uint64) (uint64, error) {
	if len(b) == 0 || len(b) > 20 {
		return 0, errDump
	}
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, errDump
		}
	}
	v, err := strconv.ParseUint(string(b), 10, 64)
	if err != nil || v > max {
		return 0, errDump
	}
	return v, nil
}

// publicKey checks a base64 encoded 32 byte key and returns it as text.
func publicKey(b []byte) (string, error) {
	if len(b) != 44 {
		return "", errDump
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(string(b))
	if err != nil || len(raw) != 32 {
		return "", errDump
	}
	return string(b), nil
}
