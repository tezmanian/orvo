// Package unifi is the UniFi Network integration of the executor: read actions
// for sites, devices and clients of a local controller or UniFi OS console.
//
// It uses only the standard library. Apart from the fixed login call of the
// username/password fallback, only GET requests to fixed paths are ever sent;
// raw controller JSON never leaves this package.
package unifi

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// ConfigFile is the default file name inside the executor data directory.
const ConfigFile = "unifi.json"

// ConfigEnv overrides the path of the configuration file.
const ConfigEnv = "ORVO_EXECUTOR_UNIFI_CONFIG"

// Controller variants.
const (
	VariantUniFiOS = "unifios"
	VariantClassic = "classic"
)

const (
	defaultTimeout    = 10 * time.Second
	maxTimeoutSeconds = 120
	maxConfigBytes    = 64 << 10
	maxEndpoints      = 32
)

var (
	endpointNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
	credentialIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	fingerprintRE  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// Endpoint is one UniFi controller the executor may talk to. The file holds
// no secrets: Credential is the ID of a credential store entry of type
// unifi.login. Exactly one TLS trust anchor is configured: CACert or
// FingerprintSHA256.
type Endpoint struct {
	Name              string `json:"name"`
	URL               string `json:"url"`
	Credential        string `json:"credential"`
	Variant           string `json:"variant"`
	CACert            string `json:"caCert,omitempty"`
	FingerprintSHA256 string `json:"fingerprintSha256,omitempty"`
	TimeoutSeconds    int    `json:"timeoutSeconds,omitempty"`
}

type fileConfig struct {
	Endpoints []Endpoint `json:"endpoints"`
}

// ConfigPath returns the configuration file path: the environment override or
// <dataDir>/unifi.json.
func ConfigPath(dataDir string) string {
	if v := os.Getenv(ConfigEnv); v != "" {
		return v
	}
	return filepath.Join(dataDir, ConfigFile)
}

func (e Endpoint) timeout() time.Duration {
	if e.TimeoutSeconds <= 0 {
		return defaultTimeout
	}
	return time.Duration(e.TimeoutSeconds) * time.Second
}

// LoadConfig reads and validates the configuration file. If the file does not
// exist, found is false and err is nil (no UniFi actions). Any other problem
// is an error: there is no silent fallback.
func LoadConfig(path string) (endpoints []Endpoint, found bool, err error) {
	if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
		return nil, false, nil
	}
	if err := checkPrivateFile(path); err != nil {
		return nil, true, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, true, fmt.Errorf("open unifi config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, true, fmt.Errorf("read unifi config %s: %w", path, err)
	}
	if len(data) > maxConfigBytes {
		return nil, true, fmt.Errorf("unifi config %s is too large", path)
	}
	eps, err := ParseConfig(data, filepath.Dir(path))
	if err != nil {
		return nil, true, fmt.Errorf("unifi config %s: %w", path, err)
	}
	return eps, true, nil
}

// ParseConfig validates configuration JSON. A relative caCert path resolves
// against baseDir.
func ParseConfig(data []byte, baseDir string) ([]Endpoint, error) {
	var cfg fileConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("invalid JSON or unknown field: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after JSON object")
	}
	if len(cfg.Endpoints) > maxEndpoints {
		return nil, fmt.Errorf("too many endpoints (max %d)", maxEndpoints)
	}
	seen := map[string]bool{}
	for i := range cfg.Endpoints {
		ep := &cfg.Endpoints[i]
		if err := ep.validate(baseDir); err != nil {
			return nil, fmt.Errorf("endpoint %d (%q): %w", i, ep.Name, err)
		}
		if seen[ep.Name] {
			return nil, fmt.Errorf("endpoint %q is defined twice", ep.Name)
		}
		seen[ep.Name] = true
	}
	return cfg.Endpoints, nil
}

func (e *Endpoint) validate(baseDir string) error {
	if !endpointNameRE.MatchString(e.Name) {
		return errors.New("name must match " + endpointNameRE.String())
	}
	if e.TimeoutSeconds < 0 || e.TimeoutSeconds > maxTimeoutSeconds {
		return fmt.Errorf("timeoutSeconds must be between 0 and %d", maxTimeoutSeconds)
	}
	if _, err := e.baseURL(); err != nil {
		return err
	}
	if !credentialIDRE.MatchString(e.Credential) {
		return errors.New("credential must be the ID of a credential store entry")
	}
	if e.Variant != VariantUniFiOS && e.Variant != VariantClassic {
		return fmt.Errorf("variant must be %q or %q", VariantUniFiOS, VariantClassic)
	}
	switch {
	case e.CACert != "" && e.FingerprintSHA256 != "":
		return errors.New("exactly one TLS trust anchor allowed: caCert or fingerprintSha256")
	case e.CACert == "" && e.FingerprintSHA256 == "":
		return errors.New("a TLS trust anchor is required: caCert or fingerprintSha256")
	case e.CACert != "":
		if !filepath.IsAbs(e.CACert) {
			e.CACert = filepath.Join(baseDir, e.CACert)
		}
	default:
		if !fingerprintRE.MatchString(e.FingerprintSHA256) {
			return errors.New("fingerprintSha256 must be 64 hex characters")
		}
		e.FingerprintSHA256 = strings.ToLower(e.FingerprintSHA256)
	}
	return nil
}

// fingerprint returns the decoded pin (nil in CA mode).
func (e Endpoint) fingerprint() ([]byte, error) {
	if e.FingerprintSHA256 == "" {
		return nil, nil
	}
	b, err := hex.DecodeString(e.FingerprintSHA256)
	if err != nil || len(b) != 32 {
		return nil, errors.New("invalid fingerprintSha256")
	}
	return b, nil
}

// baseURL validates the URL and returns scheme://host[:port] without a
// trailing slash. Only https is allowed; userinfo, query and fragment are not.
func (e Endpoint) baseURL() (string, error) {
	u, err := url.Parse(e.URL)
	if err != nil {
		return "", errors.New("url is invalid")
	}
	switch {
	case u.Scheme != "https":
		return "", errors.New("url must use https")
	case u.Host == "" || u.Hostname() == "":
		return "", errors.New("url needs a host")
	case u.User != nil:
		return "", errors.New("url must not contain credentials")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return "", errors.New("url must not contain a query or fragment")
	case u.Path != "" && u.Path != "/":
		return "", errors.New("url must not contain a path")
	}
	return "https://" + u.Host, nil
}

// checkPrivateFile fails if path is not a regular file or is accessible by
// group or others (same rule as the PKI private keys). No-op on Windows.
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
