package pki

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

var emptyDenyListJSON = []byte("{\"revoked\":[]}\n")

// Entry is one revoked client certificate.
type Entry struct {
	Serial     string    `json:"serial"` // hex
	CommonName string    `json:"cn"`
	RevokedAt  time.Time `json:"revokedAt"`
}

type denyListFile struct {
	Revoked []Entry `json:"revoked"`
}

var revokeMu sync.Mutex

// DenyList is a simple file-based deny list of certificate serial numbers. The
// file is re-read on every check, so a revocation takes effect immediately
// without restarting the executor. A missing or defective file is an error;
// callers must treat that as "deny" (fail closed).
type DenyList struct{ path string }

// NewDenyList returns a deny list backed by path.
func NewDenyList(path string) *DenyList { return &DenyList{path: path} }

// IsRevoked reports whether the certificate's serial is on the deny list.
func (d *DenyList) IsRevoked(cert *x509.Certificate) (bool, error) {
	return d.IsSerialRevoked(SerialString(cert))
}

// IsSerialRevoked reports whether the serial (hex) is on the deny list.
func (d *DenyList) IsSerialRevoked(serial string) (bool, error) {
	entries, err := readDenyList(d.path, false)
	if err != nil {
		return false, err
	}
	return containsSerial(entries, serial), nil
}

func containsSerial(entries []Entry, serial string) bool {
	for _, e := range entries {
		if e.Serial == serial {
			return true
		}
	}
	return false
}

// Revoke appends cert to the deny list file (idempotent, atomic, mode 0600).
func Revoke(path string, cert *x509.Certificate, at time.Time) error {
	return RevokeSerial(path, SerialString(cert), cert.Subject.CommonName, at)
}

// RevokeSerial appends a serial (hex) to the deny list file (idempotent,
// atomic, mode 0600). cn is informational.
func RevokeSerial(path, serial, cn string, at time.Time) error {
	revokeMu.Lock()
	defer revokeMu.Unlock()
	entries, err := readDenyList(path, true)
	if err != nil {
		return err
	}
	if containsSerial(entries, serial) {
		return nil
	}
	entries = append(entries, Entry{Serial: serial, CommonName: cn, RevokedAt: at.UTC()})
	data, err := json.MarshalIndent(denyListFile{Revoked: entries}, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(data, '\n'), fileMode)
}

// InitDenyList creates an empty deny list at path if none exists (mode 0600).
// An existing file is left untouched.
func InitDenyList(path string) error {
	revokeMu.Lock()
	defer revokeMu.Unlock()
	if _, err := os.Lstat(path); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeFileAtomic(path, emptyDenyListJSON, fileMode)
}

func readDenyList(path string, allowMissing bool) ([]Entry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if allowMissing && errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read deny list: %w", err)
	}
	var f denyListFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse deny list %s: %w", path, err)
	}
	for _, e := range f.Revoked {
		if e.Serial == "" {
			return nil, fmt.Errorf("parse deny list %s: entry without serial", path)
		}
	}
	return f.Revoked, nil
}

// Check verifies that the deny list file exists and can be parsed.
func (d *DenyList) Check() error {
	_, err := readDenyList(d.path, false)
	return err
}
