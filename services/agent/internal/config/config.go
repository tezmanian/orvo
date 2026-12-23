// Package config loads the agent configuration file.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// MaxFileBytes limits the size of the configuration file.
const MaxFileBytes = 64 << 10

// DefaultStateDir is used when neither the configuration nor a flag sets one.
const DefaultStateDir = "/var/lib/orvo-agent"

// unitRE is the same expression the executor uses for systemd unit names.
var unitRE = regexp.MustCompile(`^[A-Za-z0-9:_.@-]{1,200}\.(service|socket|timer|target|mount)$`)

// ValidUnit reports whether name is an acceptable systemd unit name. In
// addition to unitRE it refuses a leading "-", so a unit can never be read as
// an option.
func ValidUnit(name string) bool {
	return !strings.HasPrefix(name, "-") && unitRE.MatchString(name)
}

// ValidIfname reports whether name is a valid Linux interface name: 1..15
// bytes of [A-Za-z0-9_=+.-], not "." or "..", no leading "-" (so it can never
// be read as an option), no "/", whitespace or control characters.
func ValidIfname(name string) bool {
	if len(name) < 1 || len(name) > 15 || name == "." || name == ".." || name[0] == '-' {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '_', c == '=', c == '+', c == '.', c == '-':
		default:
			return false
		}
	}
	return true
}

// Config is the content of the JSON configuration file.
type Config struct {
	// Executor is the https URL of the executor's agent listener.
	Executor string `json:"executor"`
	// StateDir holds key, certificate and agent ID (default DefaultStateDir).
	StateDir string `json:"stateDir"`
	// Units is the allowlist for host.service.status. Empty = everything is
	// rejected.
	Units []string `json:"units"`
	// WireGuardInterfaces is the optional allowlist for the wireguard.*
	// actions. Empty = every syntactically valid interface name is allowed.
	WireGuardInterfaces []string `json:"wireguardInterfaces"`
	// WireGuardConfigDir is where <iface>.conf lives for wireguard.peer.add and
	// wireguard.peer.remove (optional, default /etc/wireguard). Absolute path.
	WireGuardConfigDir string `json:"wireguardConfigDir"`
}

// Load reads and validates the configuration file at path. It fails closed if
// the file is writable by group or others.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat config: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("config: not a regular file")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("config: %s must not be writable by group or others (mode %04o)", path, info.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if len(data) > MaxFileBytes {
		return nil, errors.New("config: file too large")
	}
	return Parse(data)
}

// Parse decodes and validates configuration data strictly.
func Parse(data []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("parse config: unexpected data after JSON object")
	}
	if err := ValidateExecutorURL(c.Executor); err != nil {
		return nil, err
	}
	if c.StateDir == "" {
		c.StateDir = DefaultStateDir
	}
	seen := make(map[string]bool, len(c.Units))
	for _, u := range c.Units {
		if !ValidUnit(u) {
			return nil, fmt.Errorf("config: invalid unit name %q", u)
		}
		if seen[u] {
			return nil, fmt.Errorf("config: duplicate unit %q", u)
		}
		seen[u] = true
	}
	seenIf := make(map[string]bool, len(c.WireGuardInterfaces))
	for _, n := range c.WireGuardInterfaces {
		if !ValidIfname(n) {
			return nil, fmt.Errorf("config: invalid wireguard interface name %q", n)
		}
		if seenIf[n] {
			return nil, fmt.Errorf("config: duplicate wireguard interface %q", n)
		}
		seenIf[n] = true
	}
	if c.WireGuardConfigDir != "" && (!filepath.IsAbs(c.WireGuardConfigDir) || filepath.Clean(c.WireGuardConfigDir) != c.WireGuardConfigDir) {
		return nil, errors.New("config: wireguardConfigDir must be a clean absolute path")
	}
	return &c, nil
}

// ValidateExecutorURL requires an https URL with a host, no credentials, no
// query and no fragment.
func ValidateExecutorURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("config: executor is not a valid URL")
	}
	if u.Scheme != "https" {
		return errors.New("config: executor must be an https URL")
	}
	if u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("config: executor must be https://host[:port] without credentials, query or fragment")
	}
	return nil
}
