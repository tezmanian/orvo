package kubernetes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// ConfigFile is the default file name inside the executor data directory.
const ConfigFile = "kubernetes.json"

// ConfigEnv overrides the path of the configuration file.
const ConfigEnv = "ORVO_EXECUTOR_KUBERNETES_CONFIG"

const (
	maxConfigBytes = 64 << 10
	maxClusters    = 32
)

var (
	clusterNameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
	credentialRefRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

// Cluster maps a cluster name to the credential that holds its kubeconfig.
// The file contains no secrets.
type Cluster struct {
	Name           string `json:"name"`
	CredentialRef  string `json:"credentialRef"`
	TimeoutSeconds int    `json:"timeoutSeconds,omitempty"`
}

type fileConfig struct {
	Clusters []Cluster `json:"clusters"`
}

// ConfigPath returns the configuration file path: the environment override or
// <dataDir>/kubernetes.json.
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

// LoadConfig reads and validates the configuration file. A missing file is
// not an error (found is false: no Kubernetes actions); any other problem is.
func LoadConfig(path string) (clusters []Cluster, found bool, err error) {
	if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
		return nil, false, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, true, fmt.Errorf("open kubernetes config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, true, fmt.Errorf("read kubernetes config %s: %w", path, err)
	}
	if len(data) > maxConfigBytes {
		return nil, true, fmt.Errorf("kubernetes config %s is too large", path)
	}
	cs, err := ParseConfig(data)
	if err != nil {
		return nil, true, fmt.Errorf("kubernetes config %s: %w", path, err)
	}
	return cs, true, nil
}

// ParseConfig validates configuration JSON. Unknown fields are rejected.
func ParseConfig(data []byte) ([]Cluster, error) {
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
	for i, c := range cfg.Clusters {
		if !clusterNameRE.MatchString(c.Name) {
			return nil, fmt.Errorf("cluster %d: invalid name", i)
		}
		if !credentialRefRE.MatchString(c.CredentialRef) {
			return nil, fmt.Errorf("cluster %q: credentialRef is missing or invalid", c.Name)
		}
		if c.TimeoutSeconds < 0 || c.TimeoutSeconds > maxTimeoutSeconds {
			return nil, fmt.Errorf("cluster %q: timeoutSeconds must be between 0 and %d", c.Name, maxTimeoutSeconds)
		}
		if seen[c.Name] {
			return nil, fmt.Errorf("cluster %q is defined twice", c.Name)
		}
		seen[c.Name] = true
	}
	return cfg.Clusters, nil
}
