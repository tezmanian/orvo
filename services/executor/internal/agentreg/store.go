// Package agentreg is the host agent registry of the executor (ADR 0013): it
// stores enrolled agents, issues one-time enrolment tokens, signs agent
// certificates, revokes agents and hands jobs to enrolled agents over a
// separate mTLS listener. Standard library only.
package agentreg

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sync"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/pki"
)

// FileName is the registry file inside the executor data directory.
const FileName = "agents.json"

const (
	dirMode  os.FileMode = 0o700
	fileMode os.FileMode = 0o600
)

const (
	maxFileBytes = 4 << 20
	maxAgents    = 1000
)

// Errors. ErrInvalidToken is the only error for every kind of token failure
// (wrong, unknown, expired, used), so callers cannot tell them apart.
var (
	ErrInvalidToken  = errors.New("invalid or expired enrolment token")
	ErrInvalidCSR    = errors.New("invalid certificate request")
	ErrTooManyTokens = errors.New("too many open enrolment tokens")
	ErrTooManyAgents = errors.New("too many enrolled agents")
	ErrInvalidName   = errors.New("invalid agent name")
	ErrUnknownAgent  = errors.New("unknown agent")
	ErrRevoked       = errors.New("agent revoked")
	ErrNotAgent      = errors.New("not an agent certificate")
	ErrUnavailable   = errors.New("agent registry unavailable")
)

// NameRE is the shape of an agent name.
var NameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

var hashRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Agent is one enrolled host agent.
type Agent struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Serial     string     `json:"serial"` // hex serial of the current certificate
	EnrolledAt time.Time  `json:"enrolledAt"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
}

// Revoked reports whether the agent has been revoked.
func (a Agent) Revoked() bool { return a.RevokedAt != nil }

// tokenRecord is an open enrolment token. Only the SHA-256 hash is stored.
type tokenRecord struct {
	Hash      string    `json:"hash"`
	Name      string    `json:"name"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type fileData struct {
	Agents []Agent       `json:"agents"`
	Tokens []tokenRecord `json:"tokens"`
}

func (d fileData) clone() fileData {
	return fileData{
		Agents: append([]Agent(nil), d.Agents...),
		Tokens: append([]tokenRecord(nil), d.Tokens...),
	}
}

// Registry is the persistent agent registry.
type Registry struct {
	mu       sync.Mutex
	path     string
	now      func() time.Time
	data     fileData
	signer   *pki.Signer
	deny     *pki.DenyList
	denyPath string

	// persist writes the registry file; tests replace it to simulate failures.
	persist func(path string, data []byte) error
}

// Open loads (or creates) the registry in dataDir and the signing CA from the
// PKI directory below it. It fails closed: a registry file that is accessible
// by group/others, unreadable or invalid, or a PKI with open permissions
// stops the start. now may be nil (time.Now).
func Open(dataDir string, now func() time.Time) (*Registry, error) {
	if now == nil {
		now = time.Now
	}
	pkiDir := pki.PKIDir(dataDir)
	signer, err := pki.LoadSigner(pkiDir)
	if err != nil {
		return nil, fmt.Errorf("agent registry: %w", err)
	}
	denyPath := filepath.Join(pkiDir, pki.AgentRevokedFile)
	if err := pki.InitDenyList(denyPath); err != nil {
		return nil, fmt.Errorf("agent registry: agent deny list: %w", err)
	}
	deny := pki.NewDenyList(denyPath)
	if err := deny.Check(); err != nil {
		return nil, fmt.Errorf("agent registry: %w", err)
	}
	if err := os.MkdirAll(dataDir, dirMode); err != nil {
		return nil, fmt.Errorf("agent registry: create data directory: %w", err)
	}
	r := &Registry{
		path:     filepath.Join(dataDir, FileName),
		now:      now,
		signer:   signer,
		deny:     deny,
		denyPath: denyPath,
		persist:  writeFileAtomic,
	}
	if err := r.load(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Registry) load() error {
	info, err := os.Lstat(r.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("agent registry: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("agent registry %s is not a regular file", r.path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("agent registry %s has mode %04o and is accessible by group/others; run: chmod 600 %s", r.path, info.Mode().Perm(), r.path)
	}
	if info.Size() > maxFileBytes {
		return fmt.Errorf("agent registry %s is too large", r.path)
	}
	raw, err := os.ReadFile(r.path)
	if err != nil {
		return fmt.Errorf("agent registry: %w", err)
	}
	var d fileData
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return fmt.Errorf("agent registry %s: %w", r.path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("agent registry %s: unexpected data after JSON object", r.path)
	}
	seen := map[string]bool{}
	for _, a := range d.Agents {
		if !pki.ValidAgentID(a.ID) || a.Serial == "" || seen[a.ID] {
			return fmt.Errorf("agent registry %s: invalid agent entry", r.path)
		}
		seen[a.ID] = true
	}
	for _, t := range d.Tokens {
		if !hashRE.MatchString(t.Hash) {
			return fmt.Errorf("agent registry %s: invalid token entry", r.path)
		}
	}
	r.data = d
	return nil
}

// commit persists next and, only if that worked, makes it the current state.
func (r *Registry) commit(next fileData) error {
	if next.Agents == nil {
		next.Agents = []Agent{}
	}
	if next.Tokens == nil {
		next.Tokens = []tokenRecord{}
	}
	raw, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if err := r.persist(r.path, append(raw, '\n')); err != nil {
		return fmt.Errorf("write agent registry: %w", err)
	}
	r.data = next
	return nil
}

// Get returns the agent with the given ID.
func (r *Registry) Get(id string) (Agent, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.getLocked(id)
}

func (r *Registry) getLocked(id string) (Agent, bool) {
	for _, a := range r.data.Agents {
		if a.ID == id {
			return a, true
		}
	}
	return Agent{}, false
}

// List returns all agents (revoked ones included) and the number of open
// enrolment tokens.
func (r *Registry) List() ([]Agent, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	open := 0
	now := r.now()
	for _, t := range r.data.Tokens {
		if now.Before(t.ExpiresAt) {
			open++
		}
	}
	return append([]Agent(nil), r.data.Agents...), open
}

// Authenticate checks a verified agent certificate: well-formed agent
// identity, not on the agent deny list, known, not revoked and the current
// certificate of that agent. Any error means "deny" (fail closed). It runs on
// every handshake and every request.
func (r *Registry) Authenticate(cert *x509.Certificate) (string, error) {
	id, ok := pki.AgentID(cert)
	if !ok {
		return "", ErrNotAgent
	}
	revoked, err := r.deny.IsRevoked(cert)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if revoked {
		return "", ErrRevoked
	}
	a, found := r.Get(id)
	switch {
	case !found:
		return "", ErrUnknownAgent
	case a.Revoked():
		return "", ErrRevoked
	case a.Serial != pki.SerialString(cert):
		return "", ErrUnknownAgent
	}
	return id, nil
}

// Revoke revokes an agent. The serial goes on the agent deny list first, so a
// failure while writing the registry never leaves the certificate usable.
// Revoking an already revoked agent succeeds.
func (r *Registry) Revoke(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	idx := -1
	for i, a := range r.data.Agents {
		if a.ID == id {
			idx = i
		}
	}
	if idx < 0 {
		return ErrUnknownAgent
	}
	a := r.data.Agents[idx]
	if a.Revoked() {
		return nil
	}
	at := r.now().UTC()
	if err := pki.RevokeSerial(r.denyPath, a.Serial, "orvo-agent-"+a.ID, at); err != nil {
		return fmt.Errorf("revoke agent certificate: %w", err)
	}
	next := r.data.clone()
	next.Agents[idx].RevokedAt = &at
	return r.commit(next)
}

// writeFileAtomic writes data to a temporary file in the same directory and
// renames it into place. The file never exists with wider permissions.
func writeFileAtomic(path string, data []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if err = tmp.Chmod(fileMode); err != nil {
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
