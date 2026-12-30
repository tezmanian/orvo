package credstore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const tmpPrefix = ".tmp-"

// Credential types (allowlist) and the maximum secret size per type.
const (
	TypeProxmoxToken    = "proxmox.token"
	TypeDockerEndpoint  = "docker.endpoint"
	TypeUnifiLogin      = "unifi.login"
	TypeTailscaleAPIKey = "tailscale.apikey"
	TypeKubeconfig      = "kubeconfig"
	TypeDocoCDAPIKey    = "dococd.apikey"

	// DefaultMaxSecretBytes applies to all types without a larger limit.
	DefaultMaxSecretBytes = 8 << 10
	// KubeconfigMaxSecretBytes is larger because kubeconfigs often embed
	// certificates.
	KubeconfigMaxSecretBytes = 96 << 10
)

var typeLimits = map[string]int{
	TypeProxmoxToken:    DefaultMaxSecretBytes,
	TypeDockerEndpoint:  DefaultMaxSecretBytes,
	TypeUnifiLogin:      DefaultMaxSecretBytes,
	TypeTailscaleAPIKey: DefaultMaxSecretBytes,
	TypeKubeconfig:      KubeconfigMaxSecretBytes,
	TypeDocoCDAPIKey:    DefaultMaxSecretBytes,
}

// Types returns the allowed credential types, sorted.
func Types() []string {
	out := make([]string, 0, len(typeLimits))
	for t := range typeLimits {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// MaxSecretBytes returns the secret size limit of a type (0 if the type is not
// allowed).
func MaxSecretBytes(typ string) int { return typeLimits[typ] }

var idRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// NameRE is the pattern for entry names.
var NameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)

// Errors. None of them carries a secret or a parameter value.
var (
	ErrInvalidID   = errors.New("invalid credential id")
	ErrInvalidType = errors.New("unknown credential type")
	ErrInvalidName = errors.New("invalid credential name")
	ErrSecretSize  = errors.New("secret is empty or too large")
	ErrDuplicate   = errors.New("a credential with this type and name already exists")
	ErrNotFound    = errors.New("credential not found")
	ErrCorrupt     = errors.New("credential entry is corrupt or cannot be authenticated")
)

// Meta is the non-secret part of an entry. It is the only thing the store
// hands out to callers other than Decrypt.
type Meta struct {
	ID      string    `json:"id"`
	Type    string    `json:"type"`
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
	Updated time.Time `json:"updated"`
}

// entryFile is the on-disk format of one entry.
type entryFile struct {
	Meta
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// Store is the encrypted credential store. It is safe for concurrent use
// within one process; running several executors on one data directory is not
// supported.
type Store struct {
	mu      sync.Mutex
	dir     string
	aead    cipher.AEAD
	entries map[string]Meta
	now     func() time.Time
}

// Option configures a Store.
type Option func(*Store)

// WithClock replaces the time source (for tests).
func WithClock(now func() time.Time) Option { return func(s *Store) { s.now = now } }

// Open opens the store below dataDir and verifies every existing entry: files
// with group/other permissions, invalid JSON, a mismatching id or a failed
// authentication (wrong key, tampering, swapped id/type) make Open fail.
func Open(dataDir string, key []byte, opts ...Option) (*Store, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("credential key must be %d bytes", KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init cipher: %w", err)
	}
	s := &Store{
		dir:     filepath.Join(dataDir, DirName),
		aead:    aead,
		entries: map[string]Meta{},
		now:     time.Now,
	}
	for _, o := range opts {
		o(s)
	}
	if err := os.MkdirAll(s.dir, dirMode); err != nil {
		return nil, fmt.Errorf("create credentials directory: %w", err)
	}
	if err := os.Chmod(s.dir, dirMode); err != nil {
		return nil, fmt.Errorf("set credentials directory permissions: %w", err)
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) path(id string) string { return filepath.Join(s.dir, id+".json") }

func aad(id, typ string) []byte { return []byte(id + "\x00" + typ) }

func (s *Store) load() error {
	des, err := os.ReadDir(s.dir)
	if err != nil {
		return fmt.Errorf("read credentials directory: %w", err)
	}
	for _, de := range des {
		name := de.Name()
		if strings.HasPrefix(name, tmpPrefix) {
			continue // leftover of an interrupted write
		}
		id, ok := strings.CutSuffix(name, ".json")
		if !ok || !idRE.MatchString(id) {
			return fmt.Errorf("credentials directory: unexpected file %q", name)
		}
		f, err := s.readFile(id)
		if err != nil {
			return fmt.Errorf("credential entry %s: %w", id, err)
		}
		if _, err := s.decrypt(f); err != nil {
			return fmt.Errorf("credential entry %s: %w", id, err)
		}
		s.entries[id] = f.Meta
	}
	return nil
}

func (s *Store) readFile(id string) (entryFile, error) {
	var f entryFile
	path := s.path(id)
	info, err := os.Lstat(path)
	if err != nil {
		return f, err
	}
	if !info.Mode().IsRegular() {
		return f, errors.New("not a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return f, fmt.Errorf("mode %04o is accessible by group/others", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return f, err
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return f, ErrCorrupt
	}
	if f.ID != id {
		return f, ErrCorrupt
	}
	return f, nil
}

func (s *Store) decrypt(f entryFile) ([]byte, error) {
	if _, ok := typeLimits[f.Type]; !ok || !idRE.MatchString(f.ID) || len(f.Nonce) != s.aead.NonceSize() {
		return nil, ErrCorrupt
	}
	plain, err := s.aead.Open(nil, f.Nonce, f.Ciphertext, aad(f.ID, f.Type))
	if err != nil {
		return nil, ErrCorrupt
	}
	return plain, nil
}

// write seals the secret with a fresh nonce and stores the entry atomically.
func (s *Store) write(m Meta, secret []byte) error {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}
	f := entryFile{Meta: m, Nonce: nonce, Ciphertext: s.aead.Seal(nil, nonce, secret, aad(m.ID, m.Type))}
	data, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("encode entry: %w", err)
	}
	if err := writeFileAtomic(s.path(m.ID), data, fileMode); err != nil {
		return fmt.Errorf("write entry: %w", err)
	}
	return nil
}

func checkSecret(typ string, secret []byte) error {
	limit, ok := typeLimits[typ]
	if !ok {
		return ErrInvalidType
	}
	if len(secret) == 0 || len(secret) > limit {
		return ErrSecretSize
	}
	return nil
}

func newID() (string, error) {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// Create stores a new entry and returns its metadata. The store generates the
// id. The name must be unique per type.
func (s *Store) Create(typ, name string, secret []byte) (Meta, error) {
	if err := checkSecret(typ, secret); err != nil {
		return Meta{}, err
	}
	if !NameRE.MatchString(name) {
		return Meta{}, ErrInvalidName
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.entries {
		if m.Type == typ && strings.EqualFold(m.Name, name) {
			return Meta{}, ErrDuplicate
		}
	}
	id, err := newID()
	if err != nil {
		return Meta{}, err
	}
	now := s.now().UTC()
	m := Meta{ID: id, Type: typ, Name: name, Created: now, Updated: now}
	if err := s.write(m, secret); err != nil {
		return Meta{}, err
	}
	s.entries[id] = m
	return m, nil
}

// Replace swaps the secret of an existing entry (new nonce, updated time;
// created, type and name stay).
func (s *Store) Replace(id string, secret []byte) (Meta, error) {
	if !idRE.MatchString(id) {
		return Meta{}, ErrInvalidID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.entries[id]
	if !ok {
		return Meta{}, ErrNotFound
	}
	if err := checkSecret(m.Type, secret); err != nil {
		return Meta{}, err
	}
	m.Updated = s.now().UTC()
	if err := s.write(m, secret); err != nil {
		return Meta{}, err
	}
	s.entries[id] = m
	return m, nil
}

// Delete removes an entry.
func (s *Store) Delete(id string) error {
	if !idRE.MatchString(id) {
		return ErrInvalidID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entries[id]; !ok {
		return ErrNotFound
	}
	if err := os.Remove(s.path(id)); err != nil {
		return fmt.Errorf("remove entry: %w", err)
	}
	delete(s.entries, id)
	return nil
}

// List returns the metadata of all entries, oldest first. It never contains
// secret or ciphertext.
func (s *Store) List() []Meta {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Meta, 0, len(s.entries))
	for _, m := range s.entries {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Created.Equal(out[j].Created) {
			return out[i].Created.Before(out[j].Created)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Decrypt returns the secret of an entry. It is for in-process use by future
// integrations inside the executor only; no handler may return its result to
// the caller.
func (s *Store) Decrypt(id string) ([]byte, error) {
	if !idRE.MatchString(id) {
		return nil, ErrInvalidID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entries[id]; !ok {
		return nil, ErrNotFound
	}
	f, err := s.readFile(id)
	if err != nil {
		return nil, ErrCorrupt
	}
	return s.decrypt(f)
}
