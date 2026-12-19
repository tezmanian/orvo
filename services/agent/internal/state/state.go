// Package state manages the agent state directory: private key, certificate,
// CA certificate and agent ID. The private key is generated locally and never
// leaves the host.
package state

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// File names inside the state directory.
const (
	KeyFile     = "agent.key"
	CertFile    = "agent.crt"
	CAFile      = "ca.crt"
	AgentIDFile = "agent-id"
)

const (
	dirMode  = 0o700
	fileMode = 0o600
	// maxFileBytes bounds what Load reads from any state file.
	maxFileBytes = 64 << 10
)

var agentIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ErrAlreadyEnrolled is returned by Save if a certificate already exists.
var ErrAlreadyEnrolled = errors.New("state: agent.crt already exists, refusing to overwrite (remove the state directory to re-enrol)")

// Material is everything the agent needs to authenticate.
type Material struct {
	Key     *ecdsa.PrivateKey
	CertPEM []byte
	CAPEM   []byte
	AgentID string
}

// Store is a state directory.
type Store struct{ dir string }

// Open returns the store for dir. With create the directory is created (0700)
// if missing. An existing directory must not be accessible by group/others.
func Open(dir string, create bool) (*Store, error) {
	if dir == "" {
		return nil, errors.New("state: empty directory")
	}
	dir = filepath.Clean(dir)
	info, err := os.Stat(dir)
	switch {
	case err == nil:
	case os.IsNotExist(err) && create:
		if err := os.MkdirAll(dir, dirMode); err != nil {
			return nil, fmt.Errorf("state: create directory: %w", err)
		}
		if err := os.Chmod(dir, dirMode); err != nil {
			return nil, fmt.Errorf("state: chmod directory: %w", err)
		}
		info, err = os.Stat(dir)
		if err != nil {
			return nil, fmt.Errorf("state: stat directory: %w", err)
		}
	default:
		return nil, fmt.Errorf("state: stat directory: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("state: not a directory")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("state: directory %s must not be accessible by group or others (mode %04o)", dir, info.Mode().Perm())
	}
	return &Store{dir: dir}, nil
}

// Dir returns the directory path.
func (s *Store) Dir() string { return s.dir }

// HasCertificate reports whether agent.crt exists.
func (s *Store) HasCertificate() bool {
	_, err := os.Lstat(filepath.Join(s.dir, CertFile))
	return err == nil
}

// Save writes the state files atomically. agent.crt is written last and acts
// as the marker for a complete enrolment. Save refuses to overwrite an
// existing certificate.
func (s *Store) Save(m Material) error {
	if s.HasCertificate() {
		return ErrAlreadyEnrolled
	}
	if m.Key == nil || len(m.CertPEM) == 0 || len(m.CAPEM) == 0 || !agentIDRE.MatchString(m.AgentID) {
		return errors.New("state: incomplete material")
	}
	keyDER, err := x509.MarshalECPrivateKey(m.Key)
	if err != nil {
		return fmt.Errorf("state: encode key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	files := []struct {
		name string
		data []byte
	}{
		{KeyFile, keyPEM},
		{CAFile, m.CAPEM},
		{AgentIDFile, []byte(m.AgentID + "\n")},
		{CertFile, m.CertPEM},
	}
	for _, f := range files {
		if err := writeAtomic(s.dir, f.name, f.data); err != nil {
			return fmt.Errorf("state: write %s: %w", f.name, err)
		}
	}
	return nil
}

// Load reads the state. It fails closed if any file is accessible by group or
// others.
func (s *Store) Load() (*Material, error) {
	keyPEM, err := s.read(KeyFile)
	if err != nil {
		return nil, err
	}
	certPEM, err := s.read(CertFile)
	if err != nil {
		return nil, err
	}
	caPEM, err := s.read(CAFile)
	if err != nil {
		return nil, err
	}
	idRaw, err := s.read(AgentIDFile)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil || block.Type != "EC PRIVATE KEY" {
		return nil, errors.New("state: agent.key is not an EC private key")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("state: agent.key is invalid")
	}
	id := string(idRaw)
	for len(id) > 0 && (id[len(id)-1] == '\n' || id[len(id)-1] == '\r') {
		id = id[:len(id)-1]
	}
	if !agentIDRE.MatchString(id) {
		return nil, errors.New("state: agent-id is invalid")
	}
	return &Material{Key: key, CertPEM: certPEM, CAPEM: caPEM, AgentID: id}, nil
}

func (s *Store) read(name string) ([]byte, error) {
	path := filepath.Join(s.dir, name)
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("state: open %s: %w", name, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("state: stat %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("state: %s is not a regular file", name)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("state: %s must not be accessible by group or others (mode %04o)", name, info.Mode().Perm())
	}
	if info.Size() > maxFileBytes {
		return nil, fmt.Errorf("state: %s too large", name)
	}
	buf := make([]byte, info.Size())
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, fmt.Errorf("state: read %s: %w", name, err)
	}
	return buf, nil
}

// writeAtomic writes data to dir/name via a temp file in the same directory.
// The file is created with mode 0600 before any data is written.
func writeAtomic(dir, name string, data []byte) (err error) {
	tmp, err := os.CreateTemp(dir, "."+name+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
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
	return os.Rename(tmpName, filepath.Join(dir, name))
}
