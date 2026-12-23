package wireguard

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

// Errors whose text is safe to report to the executor.
var (
	ErrInvalidName = errors.New("invalid interface name")
	ErrNotAllowed  = errors.New("interface not allowed")
	ErrNoInterface = errors.New("interface required")
)

// Service answers the read-only WireGuard queries.
type Service struct {
	// mu serialises the read-modify-write cycles of add and remove.
	mu      sync.Mutex
	store   *ConfigStore
	allowed map[string]bool
	names   []string
	runner  Runner
	timeout time.Duration
}

// NewService builds the service. allowed is the optional local allowlist
// (empty = every syntactically valid name). A nil runner means WgRunner.
func NewService(allowed []string, r Runner, timeout time.Duration) (*Service, error) {
	s := &Service{allowed: map[string]bool{}, runner: r, timeout: timeout, store: NewConfigStore("")}
	for _, n := range allowed {
		if !validName(n) {
			return nil, errors.New("wireguard: invalid interface name in allowlist")
		}
		if !s.allowed[n] {
			s.allowed[n] = true
			s.names = append(s.names, n)
		}
	}
	sort.Strings(s.names)
	if s.runner == nil {
		s.runner = WgRunner{}
	}
	if s.timeout <= 0 {
		s.timeout = runnerTimeout
	}
	return s, nil
}

// check validates name before any process is started.
func (s *Service) check(name string) error {
	if !validName(name) {
		return ErrInvalidName
	}
	if len(s.allowed) > 0 && !s.allowed[name] {
		return ErrNotAllowed
	}
	return nil
}

func (s *Service) query(ctx context.Context, name string) (InterfaceInfo, []PeerInfo, error) {
	if err := s.check(name); err != nil {
		return InterfaceInfo{}, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	out, err := s.runner.Run(ctx, Args(name))
	if err != nil {
		return InterfaceInfo{}, nil, errors.New("wg failed")
	}
	info, peers, err := ParseDump(out)
	// The dump holds key material: wipe our copy.
	clear(out)
	if err != nil {
		return InterfaceInfo{}, nil, err
	}
	info.Name = name
	return info, peers, nil
}

// Interfaces returns one interface (name != "") or all allowlisted ones.
func (s *Service) Interfaces(ctx context.Context, name string) ([]InterfaceInfo, error) {
	names := []string{name}
	if name == "" {
		if len(s.names) == 0 {
			return nil, ErrNoInterface
		}
		names = s.names
	}
	res := make([]InterfaceInfo, 0, len(names))
	for _, n := range names {
		info, _, err := s.query(ctx, n)
		if err != nil {
			return nil, err
		}
		res = append(res, info)
	}
	return res, nil
}

// Peers returns the peers of one interface.
func (s *Service) Peers(ctx context.Context, name string) ([]PeerInfo, error) {
	_, peers, err := s.query(ctx, name)
	return peers, err
}

// UseConfig replaces the config store (default: /etc/wireguard).
func (s *Service) UseConfig(c *ConfigStore) { s.store = c }
