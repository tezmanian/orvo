package wireguard

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// maxPeerAllowedIPs bounds the allowed-ips list of one added peer.
const maxPeerAllowedIPs = 8

// GenerateKeyPair creates a WireGuard key pair with X25519 from crypto/ecdh
// (no "wg genkey"). The private key is returned as raw bytes, the caller must
// clear it after use. The public key is returned base64 encoded.
func GenerateKeyPair() (priv []byte, pub string, err error) {
	priv = make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		clear(priv)
		return nil, "", errors.New("key generation failed")
	}
	// Clamp like "wg genkey" does.
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		clear(priv)
		return nil, "", errors.New("key generation failed")
	}
	pub = base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	return priv, pub, nil
}

// ValidPublicKey reports whether s is a canonical base64 encoded 32 byte key.
func ValidPublicKey(s string) bool {
	if len(s) != 44 {
		return false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(raw) == 32
}

// ParseAllowedIPs validates the allowed-ips of a peer: 1..maxPeerAllowedIPs
// canonical CIDRs (host bits zero, as printed by netip), no default route, no
// duplicates.
func ParseAllowedIPs(list []string) ([]netip.Prefix, error) {
	if len(list) == 0 || len(list) > maxPeerAllowedIPs {
		return nil, ErrInvalidAllowedIPs
	}
	out := make([]netip.Prefix, 0, len(list))
	seen := map[netip.Prefix]bool{}
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.String() != s || p != p.Masked() || p.Bits() == 0 || seen[p] {
			return nil, ErrInvalidAllowedIPs
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

var hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// ValidEndpoint checks an optional "host:port" (IPv6 in brackets) and returns
// its canonical form.
func ValidEndpoint(s string) (string, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return "", ErrInvalidEndpoint
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "", ErrInvalidEndpoint
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return "", ErrInvalidEndpoint
		}
	} else if !hostRE.MatchString(host) || strings.Contains(host, "..") {
		return "", ErrInvalidEndpoint
	}
	return net.JoinHostPort(host, port), nil
}
