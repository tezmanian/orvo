// Package docker is the Docker Engine integration of the executor: read actions, container start/stop/restart and log streaming.
//
// It talks plain HTTP to the Engine API over a Unix socket, or HTTPS with
// mutual TLS over TCP, using only the standard library. Only GET requests to
// fixed paths are ever sent; raw Engine JSON never leaves this package.
package docker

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
	"time"
)

// ConfigFile is the default file name inside the executor data directory.
const ConfigFile = "docker.json"

// ConfigEnv overrides the path of the configuration file.
const ConfigEnv = "ORVO_EXECUTOR_DOCKER_CONFIG"

const (
	defaultTimeout    = 10 * time.Second
	maxTimeoutSeconds = 120
	maxConfigBytes    = 64 << 10
	maxEndpoints      = 32
)

var endpointNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)

// Endpoint is one Docker daemon the executor may talk to. Exactly one
// transport is configured: Socket (Unix socket) or Host plus TLS files.
//
// This file based configuration is a stop-gap until the credential store
// (ticket #29) exists.
type Endpoint struct {
	Name           string `json:"name"`
	Socket         string `json:"socket,omitempty"`
	Host           string `json:"host,omitempty"`
	CACert         string `json:"caCert,omitempty"`
	ClientCert     string `json:"clientCert,omitempty"`
	ClientKey      string `json:"clientKey,omitempty"`
	TimeoutSeconds int    `json:"timeoutSeconds,omitempty"`
}

type fileConfig struct {
	Endpoints []Endpoint `json:"endpoints"`
}

// ConfigPath returns the configuration file path: the environment override or
// <dataDir>/docker.json.
func ConfigPath(dataDir string) string {
	if v := os.Getenv(ConfigEnv); v != "" {
		return v
	}
	return filepath.Join(dataDir, ConfigFile)
}

// timeout returns the effective per-request timeout.
func (e Endpoint) timeout() time.Duration {
	if e.TimeoutSeconds <= 0 {
		return defaultTimeout
	}
	return time.Duration(e.TimeoutSeconds) * time.Second
}

// LoadConfig reads and validates the configuration file. If the file does not
// exist, found is false and err is nil (no Docker actions). Any other problem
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
		return nil, true, fmt.Errorf("open docker config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, true, fmt.Errorf("read docker config %s: %w", path, err)
	}
	if len(data) > maxConfigBytes {
		return nil, true, fmt.Errorf("docker config %s is too large", path)
	}
	eps, err := ParseConfig(data, filepath.Dir(path))
	if err != nil {
		return nil, true, fmt.Errorf("docker config %s: %w", path, err)
	}
	return eps, true, nil
}

// ParseConfig validates configuration JSON. Relative TLS file paths resolve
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
	hasTLS := e.CACert != "" || e.ClientCert != "" || e.ClientKey != ""
	switch {
	case e.Socket != "" && (e.Host != "" || hasTLS):
		return errors.New("exactly one transport allowed: socket or host")
	case e.Socket != "":
		if !filepath.IsAbs(e.Socket) {
			return errors.New("socket must be an absolute path")
		}
		return nil
	case e.Host != "":
		return e.validateTCP(baseDir)
	}
	return errors.New("either socket or host is required")
}

func (e *Endpoint) validateTCP(baseDir string) error {
	host, port, err := net.SplitHostPort(e.Host)
	if err != nil || host == "" {
		return errors.New("host must be host:port (no scheme); plain-text TCP is not supported")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return errors.New("host has an invalid port")
	}
	if e.CACert == "" || e.ClientCert == "" || e.ClientKey == "" {
		return errors.New("TCP endpoints require TLS: caCert, clientCert and clientKey")
	}
	for _, p := range []*string{&e.CACert, &e.ClientCert, &e.ClientKey} {
		if !filepath.IsAbs(*p) {
			*p = filepath.Join(baseDir, *p)
		}
	}
	return checkPrivateFile(e.ClientKey)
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
