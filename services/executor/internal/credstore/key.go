// Package credstore keeps credentials encrypted at rest (ADR 0002).
//
// Each entry is one file below <data-dir>/credentials/, sealed with AES-256-GCM
// under the key from <data-dir>/credentials.key. Secret values are write-only:
// List returns metadata only and nothing in this package's API is meant to be
// exposed over HTTP.
package credstore

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// Key file and entry directory below the executor data directory.
const (
	KeyFileName = "credentials.key"
	DirName     = "credentials"

	// KeySize is the AES-256 key length in bytes.
	KeySize = 32

	dirMode  os.FileMode = 0o700
	fileMode os.FileMode = 0o600
)

// ErrKeyExists is returned by GenerateKey when a key file is already present
// and force is not set.
var ErrKeyExists = errors.New("credential key already exists")

// KeyPath returns the key file path below dataDir.
func KeyPath(dataDir string) string { return filepath.Join(dataDir, KeyFileName) }

// KeyExists reports whether a key file (or anything at its path) exists.
func KeyExists(dataDir string) bool {
	_, err := os.Lstat(KeyPath(dataDir))
	return err == nil
}

// GenerateKey creates a new random key file with mode 0600. An existing key is
// never overwritten unless force is set; replacing a key makes all stored
// entries unreadable.
func GenerateKey(dataDir string, force bool) error {
	path := KeyPath(dataDir)
	if _, err := os.Lstat(path); err == nil && !force {
		return fmt.Errorf("%w: %s", ErrKeyExists, path)
	}
	if err := os.MkdirAll(dataDir, dirMode); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("generate credential key: %w", err)
	}
	if err := writeFileAtomic(path, key, fileMode); err != nil {
		return fmt.Errorf("write credential key: %w", err)
	}
	return nil
}

// LoadKey reads the key file. It fails if the file is missing, not a regular
// file, accessible by group/others (not checked on Windows) or not exactly
// KeySize bytes long. Error messages never contain key material.
func LoadKey(dataDir string) ([]byte, error) {
	path := KeyPath(dataDir)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("credential key %s: %w (run 'executor init' first)", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("credential key %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("credential key %s has mode %04o and is accessible by group/others; run: chmod 600 %s", path, info.Mode().Perm(), path)
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read credential key: %w", err)
	}
	if len(key) != KeySize {
		return nil, fmt.Errorf("credential key %s must be exactly %d bytes, found %d", path, KeySize, len(key))
	}
	return key, nil
}

// writeFileAtomic writes data to a temporary file in the same directory and
// renames it into place, so readers never see a partial file.
func writeFileAtomic(path string, data []byte, mode os.FileMode) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), tmpPrefix+"*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if err = tmp.Chmod(mode); err != nil {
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
