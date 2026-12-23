package wireguard

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
)

// More errors whose text is safe to report to the executor.
var (
	ErrInvalidKey        = errors.New("invalid public key")
	ErrInvalidAllowedIPs = errors.New("invalid allowed ips")
	ErrInvalidEndpoint   = errors.New("invalid endpoint")
	ErrNoServerKey       = errors.New("interface has no public key")
	// ErrManualCheck means a step failed and the config could not be put
	// back: the operator has to look at the interface and its file.
	ErrManualCheck = errors.New("rollback failed, check interface and config manually")
	errWgFailed    = errors.New("wg failed")
)

// AddResult is the answer of AddPeer. It holds the only copy of the new
// peer's private key and the client config. It is serialised once by
// MarshalJSON and then wiped with Wipe; the agent keeps nothing.
type AddResult struct {
	Interface  string
	PublicKey  string
	AllowedIPs []string
	privateKey []byte
	config     []byte
}

// Wipe overwrites the secret parts.
func (r *AddResult) Wipe() {
	clear(r.privateKey)
	clear(r.config)
}

// MarshalJSON writes {interface, publicKey, allowedIps, privateKey, config}.
// The secrets are copied straight from the byte slices.
func (r *AddResult) MarshalJSON() ([]byte, error) {
	b := make([]byte, 0, 256+len(r.config))
	b = append(b, `{"interface":`...)
	b = appendJSONString(b, []byte(r.Interface))
	b = append(b, `,"publicKey":`...)
	b = appendJSONString(b, []byte(r.PublicKey))
	b = append(b, `,"allowedIps":[`...)
	for i, a := range r.AllowedIPs {
		if i > 0 {
			b = append(b, ',')
		}
		b = appendJSONString(b, []byte(a))
	}
	b = append(b, `],"privateKey":`...)
	b = appendJSONString(b, r.privateKey)
	b = append(b, `,"config":`...)
	b = appendJSONString(b, r.config)
	return append(b, '}'), nil
}

const hexDigits = "0123456789abcdef"

// appendJSONString appends s as a JSON string. All inputs are ASCII.
func appendJSONString(dst, s []byte) []byte {
	dst = append(dst, '"')
	for _, c := range s {
		switch {
		case c == '"' || c == '\\':
			dst = append(dst, '\\', c)
		case c == '\n':
			dst = append(dst, '\\', 'n')
		case c == '\r':
			dst = append(dst, '\\', 'r')
		case c == '\t':
			dst = append(dst, '\\', 't')
		case c < 0x20 || c >= 0x7f:
			dst = append(dst, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&15])
		default:
			dst = append(dst, c)
		}
	}
	return append(dst, '"')
}

// run starts one fixed wg form and drops its output.
func (s *Service) run(ctx context.Context, args []string) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	out, err := s.runner.Run(ctx, args)
	clear(out)
	if err != nil {
		return errWgFailed
	}
	return nil
}

// rollback puts the original config back after a failed step and returns
// cause, or ErrManualCheck if even that fails.
func (s *Service) rollback(iface string, orig []byte, cause error) error {
	if err := s.store.Restore(iface, orig); err != nil {
		return ErrManualCheck
	}
	return cause
}

// AddPeer creates a key pair, adds the peer to the config file and to the
// running interface and returns the private key and a client config once.
// Order: validate, key pair, config (with backup), wg set; if wg set fails
// the config is restored. The private key is never written to the server
// config, passed to wg, logged or put into an error.
func (s *Service) AddPeer(ctx context.Context, iface string, allowedIPs []string, endpoint string) (*AddResult, error) {
	if err := s.check(iface); err != nil {
		return nil, err
	}
	prefixes, err := ParseAllowedIPs(allowedIPs)
	if err != nil {
		return nil, err
	}
	if endpoint != "" {
		if endpoint, err = ValidEndpoint(endpoint); err != nil {
			return nil, err
		}
	}
	canon := make([]string, len(prefixes))
	for i, p := range prefixes {
		canon[i] = p.String()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	info, peers, err := s.query(ctx, iface)
	if err != nil {
		return nil, err
	}
	if info.PublicKey == "" {
		return nil, ErrNoServerKey
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return nil, errWgFailed
	}
	defer clear(priv)
	for _, p := range peers {
		if p.PublicKey == pub {
			return nil, ErrPeerExists
		}
	}

	orig, err := s.store.Load(iface)
	if err != nil {
		return nil, err
	}
	defer clear(orig)
	updated, err := AddPeerSection(orig, pub, prefixes)
	if err != nil {
		return nil, err
	}
	defer clear(updated)
	if err := s.store.Write(iface, orig, updated); err != nil {
		return nil, s.rollback(iface, orig, err)
	}
	if err := s.run(ctx, SetArgs(iface, pub, canon)); err != nil {
		return nil, s.rollback(iface, orig, err)
	}

	privB64 := make([]byte, base64.StdEncoding.EncodedLen(len(priv)))
	base64.StdEncoding.Encode(privB64, priv)
	addrs := strings.Join(canon, ", ")
	cfg := make([]byte, 0, 512)
	cfg = append(cfg, "[Interface]\nPrivateKey = "...)
	cfg = append(cfg, privB64...)
	cfg = append(cfg, "\nAddress = "+addrs+"\n\n[Peer]\nPublicKey = "+info.PublicKey+"\nAllowedIPs = "+addrs+"\n"...)
	if endpoint != "" {
		cfg = append(cfg, "Endpoint = "+endpoint+"\nPersistentKeepalive = 25\n"...)
	}
	return &AddResult{Interface: iface, PublicKey: pub, AllowedIPs: canon, privateKey: privB64, config: cfg}, nil
}

// RemovePeer removes the peer from the config file and the running
// interface. Order: validate, config (with backup), wg set remove; if wg
// fails the config is restored.
func (s *Service) RemovePeer(ctx context.Context, iface, pub string) error {
	if err := s.check(iface); err != nil {
		return err
	}
	if !ValidPublicKey(pub) {
		return ErrInvalidKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	orig, err := s.store.Load(iface)
	if err != nil {
		return err
	}
	defer clear(orig)
	updated, err := RemovePeerSection(orig, pub)
	if err != nil {
		return err
	}
	defer clear(updated)
	if err := s.store.Write(iface, orig, updated); err != nil {
		return s.rollback(iface, orig, err)
	}
	if err := s.run(ctx, RemoveArgs(iface, pub)); err != nil {
		return s.rollback(iface, orig, err)
	}
	return nil
}
