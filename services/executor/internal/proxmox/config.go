// Package proxmox is the Proxmox VE integration of the executor. It holds the
// API client and the read-only actions proxmox.cluster.status,
// proxmox.node.list, proxmox.guest.list and proxmox.guest.status.
//
// The client talks HTTPS to the Proxmox API with the standard library only.
// The API token comes from the credential vault (type proxmox.token), is read
// per request and never logged. Only GET requests to fixed paths are sent;
// raw Proxmox JSON never leaves this package.
package proxmox

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// ConfigFile is the default file name inside the executor data directory.
const ConfigFile = "proxmox.json"

// ConfigEnv overrides the path of the configuration file.
const ConfigEnv = "ORVO_EXECUTOR_PROXMOX_CONFIG"

const (
	defaultTimeout    = 10 * time.Second
	maxTimeoutSeconds = 120
	maxConfigBytes    = 64 << 10
	maxClusters       = 32
)

var (
	clusterNameRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
	credentialIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	hostnameRE     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	fingerprintRE  = regexp.MustCompile(`^(?:[0-9A-Fa-f]{64}|(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2})$`)
)

// Cluster is one Proxmox VE cluster (or single node) the executor may talk to.
// The configuration holds no secret: CredentialID points to a vault entry of
// type proxmox.token. Exactly one of CACert and FingerprintSHA256 is set.
// There is no option to disable certificate verification.
type Cluster struct {
	Name              string `json:"name"`
	Host              string `json:"host"`
	CredentialID      string `json:"credentialId"`
	CACert            string `json:"caCert,omitempty"`
	FingerprintSHA256 string `json:"fingerprintSha256,omitempty"`
	TimeoutSeconds    int    `json:"timeoutSeconds,omitempty"`
}

type fileConfig struct {
	Clusters []Cluster `json:"clusters"`
}

// ConfigPath returns the configuration file path: the environment override or
// <dataDir>/proxmox.json.
func ConfigPath(dataDir string) string {
	if v := os.Getenv(ConfigEnv); v != "" {
		return v
	}
	return filepath.Join(dataDir, ConfigFile)
}

func (c Cluster) timeout() time.Duration {
	if c.TimeoutSeconds <= 0 {
		return defaultTimeout
	}
	return time.Duration(c.TimeoutSeconds) * time.Second
}

// LoadConfig reads and validates the configuration file. A missing file gives
// found=false and no error (no Proxmox actions). Any other problem is an
// error: there is no silent fallback.
func LoadConfig(path string) (clusters []Cluster, found bool, err error) {
	if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
		return nil, false, nil
	}
	if err := checkPrivateFile(path); err != nil {
		return nil, true, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, true, fmt.Errorf("open proxmox config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, true, fmt.Errorf("read proxmox config %s: %w", path, err)
	}
	if len(data) > maxConfigBytes {
		return nil, true, fmt.Errorf("proxmox config %s is too large", path)
	}
	cl, err := ParseConfig(data, filepath.Dir(path))
	if err != nil {
		return nil, true, fmt.Errorf("proxmox config %s: %w", path, err)
	}
	return cl, true, nil
}

// ParseConfig validates configuration JSON. A relative caCert path resolves
// against baseDir.
func ParseConfig(data []byte, baseDir string) ([]Cluster, error) {
	var cfg fileConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("invalid JSON or unknown field: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after JSON object")
	}
	if len(cfg.Clusters) > maxClusters {
		return nil, fmt.Errorf("too many clusters (max %d)", maxClusters)
	}
	seen := map[string]bool{}
	for i := range cfg.Clusters {
		c := &cfg.Clusters[i]
		if err := c.validate(baseDir); err != nil {
			return nil, fmt.Errorf("cluster %d (%q): %w", i, c.Name, err)
		}
		if seen[c.Name] {
			return nil, fmt.Errorf("cluster %q is defined twice", c.Name)
		}
		seen[c.Name] = true
	}
	return cfg.Clusters, nil
}

func (c *Cluster) validate(baseDir string) error {
	if !clusterNameRE.MatchString(c.Name) {
		return errors.New("name must match " + clusterNameRE.String())
	}
	if c.TimeoutSeconds < 0 || c.TimeoutSeconds > maxTimeoutSeconds {
		return fmt.Errorf("timeoutSeconds must be between 0 and %d", maxTimeoutSeconds)
	}
	if !credentialIDRE.MatchString(c.CredentialID) {
		return errors.New("credentialId must be the id of a proxmox.token vault entry")
	}
	if err := validateHost(c.Host); err != nil {
		return err
	}
	switch {
	case c.CACert != "" && c.FingerprintSHA256 != "":
		return errors.New("exactly one of caCert and fingerprintSha256 allowed")
	case c.CACert == "" && c.FingerprintSHA256 == "":
		return errors.New("caCert or fingerprintSha256 is required; certificate verification cannot be disabled")
	case c.CACert != "":
		if !filepath.IsAbs(c.CACert) {
			c.CACert = filepath.Join(baseDir, c.CACert)
		}
	default:
		if !fingerprintRE.MatchString(c.FingerprintSHA256) {
			return errors.New("fingerprintSha256 must be 64 hex digits (colons allowed)")
		}
		c.FingerprintSHA256 = strings.ToLower(strings.ReplaceAll(c.FingerprintSHA256, ":", ""))
	}
	return nil
}

func validateHost(h string) error {
	host, port, err := net.SplitHostPort(h)
	if err != nil || host == "" {
		return errors.New("host must be host:port (no scheme, no path)")
	}
	if net.ParseIP(host) == nil && !hostnameRE.MatchString(host) {
		return errors.New("host contains invalid characters")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return errors.New("host has an invalid port")
	}
	return nil
}

// checkPrivateFile fails if path is not a regular file or is accessible by
// group or others. No-op on Windows.
func checkPrivateFile(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s has mode %04o and is accessible by group/others; run: chmod 600 %s", path, fi.Mode().Perm(), path)
	}
	return nil
}
