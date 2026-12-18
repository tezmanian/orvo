// Package pki manages the local certificate authority of the executor.
//
// `executor init` creates a CA, the executor's server certificate and one
// client certificate for the API (mutual TLS, ADR 0002). Everything lives in
// the executor's data directory; the CA key never leaves it. Standard library
// only.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// File and directory names inside the executor data directory.
const (
	DirName        = "pki"
	CACertFile     = "ca.crt"
	CAKeyFile      = "ca.key"
	ServerCertFile = "server.crt"
	ServerKeyFile  = "server.key"
	ClientCertFile = "api-client.crt"
	ClientKeyFile  = "api-client.key"
	RevokedFile    = "revoked.json"

	// APIClientName is the CN (and DNS SAN) of the API's client certificate.
	APIClientName = "orvo-api"
	serverName    = "orvo-executor"

	dirMode  os.FileMode = 0o700
	fileMode os.FileMode = 0o600

	caValidity     = 10 * 365 * 24 * time.Hour
	leafValidity   = 365 * 24 * time.Hour
	clockSkewAllow = 5 * time.Minute
)

// InitOptions controls Init.
type InitOptions struct {
	// Force replaces an existing PKI (all issued certificates become invalid).
	Force bool
	// ExtraSANs are additional DNS names or IPs for the server certificate.
	// 127.0.0.1, ::1 and localhost are always included.
	ExtraSANs []string
}

// PKIDir returns the PKI directory below the executor data directory.
func PKIDir(dataDir string) string { return filepath.Join(dataDir, DirName) }

// Init creates the PKI below dataDir and returns the PKI directory. It refuses
// to overwrite an existing PKI unless opts.Force is set.
func Init(dataDir string, opts InitOptions) (string, error) {
	dir := PKIDir(dataDir)
	for _, name := range []string{CACertFile, CAKeyFile} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil && !opts.Force {
			return "", fmt.Errorf("a PKI already exists in %s; refusing to overwrite (use -force to replace it, which invalidates all issued certificates)", dir)
		}
	}
	if err := os.MkdirAll(dataDir, dirMode); err != nil {
		return "", fmt.Errorf("create data directory: %w", err)
	}
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return "", fmt.Errorf("create pki directory: %w", err)
	}
	if err := os.Chmod(dir, dirMode); err != nil {
		return "", fmt.Errorf("set pki directory permissions: %w", err)
	}

	caKey, caCert, caPEM, err := newCA()
	if err != nil {
		return "", err
	}
	if err := writeKeyAndCert(dir, CAKeyFile, caKey, CACertFile, caPEM); err != nil {
		return "", err
	}

	srvKey, srvPEM, err := issueServer(caCert, caKey, opts.ExtraSANs)
	if err != nil {
		return "", err
	}
	if err := writeKeyAndCert(dir, ServerKeyFile, srvKey, ServerCertFile, srvPEM); err != nil {
		return "", err
	}

	if _, err := issueAndWriteClient(dir, caCert, caKey); err != nil {
		return "", err
	}
	if err := writeFileAtomic(filepath.Join(dir, RevokedFile), emptyDenyListJSON, fileMode); err != nil {
		return "", fmt.Errorf("write deny list: %w", err)
	}
	return dir, nil
}

// RotateResult describes a client certificate rotation.
type RotateResult struct {
	OldSerial string
	NewSerial string
}

// RotateClient issues a new API client certificate and puts the old one on the
// deny list. The deny list is updated first, so a failure never leaves the old
// certificate valid.
func RotateClient(pkiDir string) (RotateResult, error) {
	if err := CheckPermissions(pkiDir); err != nil {
		return RotateResult{}, err
	}
	caCert, caKey, err := loadCA(pkiDir)
	if err != nil {
		return RotateResult{}, err
	}
	old, err := ReadCertificate(filepath.Join(pkiDir, ClientCertFile))
	if err != nil {
		return RotateResult{}, fmt.Errorf("read current client certificate (run 'executor init' first): %w", err)
	}
	if err := Revoke(filepath.Join(pkiDir, RevokedFile), old, time.Now()); err != nil {
		return RotateResult{}, fmt.Errorf("revoke old client certificate: %w", err)
	}
	fresh, err := issueAndWriteClient(pkiDir, caCert, caKey)
	if err != nil {
		return RotateResult{}, err
	}
	return RotateResult{OldSerial: SerialString(old), NewSerial: SerialString(fresh)}, nil
}

// ExportClient copies the API client certificate, its key and the CA
// certificate (never the CA key) into targetDir, so the API can use them.
func ExportClient(pkiDir, targetDir string) error {
	if err := os.MkdirAll(targetDir, dirMode); err != nil {
		return fmt.Errorf("create export directory: %w", err)
	}
	for _, name := range []string{CACertFile, ClientCertFile, ClientKeyFile} {
		data, err := os.ReadFile(filepath.Join(pkiDir, name))
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		if err := writeFileAtomic(filepath.Join(targetDir, name), data, fileMode); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	return nil
}

// CheckPermissions fails if the PKI directory or any private key is
// accessible by group or others (fail closed). It is a no-op on Windows.
func CheckPermissions(pkiDir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Lstat(pkiDir)
	if err != nil {
		return fmt.Errorf("pki directory %s: %w (run 'executor init' first)", pkiDir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("pki path %s is not a directory", pkiDir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("pki directory %s has mode %04o and is accessible by group/others; run: chmod 700 %s", pkiDir, info.Mode().Perm(), pkiDir)
	}
	for _, name := range []string{CAKeyFile, ServerKeyFile, ClientKeyFile} {
		path := filepath.Join(pkiDir, name)
		fi, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) && name == ClientKeyFile {
			continue // the API key may have been moved away after export
		}
		if err != nil {
			return fmt.Errorf("private key %s: %w (run 'executor init' first)", path, err)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("private key %s is not a regular file", path)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("private key %s has mode %04o and is accessible by group/others; run: chmod 600 %s", path, fi.Mode().Perm(), path)
		}
	}
	return nil
}

// ReadCertificate reads the first certificate of a PEM file.
func ReadCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: no PEM certificate found", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

// SerialString formats a certificate serial number as hex.
func SerialString(c *x509.Certificate) string { return c.SerialNumber.Text(16) }

func newKey() (*ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	return key, nil
}

func newSerial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	return n.Add(n, big.NewInt(1)), nil // positive, never zero
}

func newCA() (*ecdsa.PrivateKey, *x509.Certificate, []byte, error) {
	key, err := newKey()
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Orvo Executor CA", Organization: []string{"Orvo"}},
		NotBefore:             now.Add(-clockSkewAllow),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	return key, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func issueServer(ca *x509.Certificate, caKey *ecdsa.PrivateKey, extra []string) (*ecdsa.PrivateKey, []byte, error) {
	key, err := newKey()
	if err != nil {
		return nil, nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, nil, err
	}
	dns := []string{"localhost"}
	ips := []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	for _, san := range extra {
		if san == "" {
			continue
		}
		if ip := net.ParseIP(san); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, san)
		}
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: serverName, Organization: []string{"Orvo"}},
		NotBefore:    now.Add(-clockSkewAllow),
		NotAfter:     now.Add(leafValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dns,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create server certificate: %w", err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func issueAndWriteClient(dir string, ca *x509.Certificate, caKey *ecdsa.PrivateKey) (*x509.Certificate, error) {
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: APIClientName, Organization: []string{"Orvo"}},
		NotBefore:    now.Add(-clockSkewAllow),
		NotAfter:     now.Add(leafValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{APIClientName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create client certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse client certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writeKeyAndCert(dir, ClientKeyFile, key, ClientCertFile, certPEM); err != nil {
		return nil, err
	}
	return cert, nil
}

func loadCA(dir string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cert, err := ReadCertificate(filepath.Join(dir, CACertFile))
	if err != nil {
		return nil, nil, fmt.Errorf("read CA certificate: %w", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, CAKeyFile))
	if err != nil {
		return nil, nil, fmt.Errorf("read CA key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, nil, errors.New("CA key: no PEM block found")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA key: %w", err)
	}
	return cert, key, nil
}

func writeKeyAndCert(dir, keyName string, key *ecdsa.PrivateKey, certName string, certPEM []byte) error {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := writeFileAtomic(filepath.Join(dir, keyName), keyPEM, fileMode); err != nil {
		return fmt.Errorf("write %s: %w", keyName, err)
	}
	if err := writeFileAtomic(filepath.Join(dir, certName), certPEM, fileMode); err != nil {
		return fmt.Errorf("write %s: %w", certName, err)
	}
	return nil
}

// writeFileAtomic writes data to a temporary file in the same directory and
// renames it into place. The file never exists with wider permissions.
func writeFileAtomic(path string, data []byte, mode os.FileMode) (err error) {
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
