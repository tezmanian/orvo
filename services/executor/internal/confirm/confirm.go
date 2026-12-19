// Package confirm issues and verifies short-lived, single-use confirmation
// tokens for destructive actions (ADR 0002).
//
// A token is bound to user + action + target + a digest of the validated
// action params (a token for one container cannot stop another one on the
// same host). Only its SHA-256 hash is kept,
// and only in memory: a restart invalidates all open tokens (intended).
// Verification fails closed: any consume attempt removes the token, so a
// token presented with a wrong binding cannot be used afterwards.
package confirm

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	// TTL is the lifetime of a confirmation token.
	TTL = 60 * time.Second

	// DefaultMaxOpen bounds the number of open tokens.
	DefaultMaxOpen = 1024
)

// Internal failure reasons. They are for the executor log only; callers must
// report a generic error to the outside.
var (
	ErrUnknown  = errors.New("confirmation token unknown or already used")
	ErrExpired  = errors.New("confirmation token expired")
	ErrMismatch = errors.New("confirmation token bound to another user, action, target or params")
	ErrCapacity = errors.New("too many open confirmation tokens")
)

type entry struct {
	user, action, target string
	params               [sha256.Size]byte
	expires              time.Time
}

// Store holds open confirmation tokens.
type Store struct {
	mu      sync.Mutex
	now     func() time.Time
	ttl     time.Duration
	maxOpen int
	entries map[[sha256.Size]byte]entry
}

// Option customises a Store (used by tests).
type Option func(*Store)

// WithClock replaces the time source.
func WithClock(now func() time.Time) Option { return func(s *Store) { s.now = now } }

// WithMaxOpen sets the maximum number of open tokens.
func WithMaxOpen(n int) Option { return func(s *Store) { s.maxOpen = n } }

// New returns an empty store with a 60 s TTL.
func New(opts ...Option) *Store {
	s := &Store{now: time.Now, ttl: TTL, maxOpen: DefaultMaxOpen, entries: map[[sha256.Size]byte]entry{}}
	for _, o := range opts {
		o(s)
	}
	return s
}

func hash(token string) [sha256.Size]byte { return sha256.Sum256([]byte(token)) }

// Issue creates a token bound to user, action, target and params digest.
func (s *Store) Issue(user, action, target string, params [sha256.Size]byte) (token string, expires time.Time, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", time.Time{}, fmt.Errorf("generate confirmation token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(buf)

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if len(s.entries) >= s.maxOpen {
		s.purgeLocked(now)
	}
	if len(s.entries) >= s.maxOpen {
		return "", time.Time{}, ErrCapacity
	}
	expires = now.Add(s.ttl)
	s.entries[hash(token)] = entry{user: user, action: action, target: target, params: params, expires: expires}
	return token, expires, nil
}

// Consume verifies the token and removes it in every case (fail closed).
func (s *Store) Consume(token, user, action, target string, params [sha256.Size]byte) error {
	h := hash(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[h]
	if !ok {
		return ErrUnknown
	}
	delete(s.entries, h)
	if !s.now().Before(e.expires) {
		return ErrExpired
	}
	if e.user != user || e.action != action || e.target != target {
		return ErrMismatch
	}
	if subtle.ConstantTimeCompare(e.params[:], params[:]) != 1 {
		return ErrMismatch
	}
	return nil
}

// Sweep removes expired tokens.
func (s *Store) Sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked(s.now())
}

// Len returns the number of open tokens.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

func (s *Store) purgeLocked(now time.Time) {
	for h, e := range s.entries {
		if !now.Before(e.expires) {
			delete(s.entries, h)
		}
	}
}
