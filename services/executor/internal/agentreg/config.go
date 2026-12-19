package agentreg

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
)

// Configuration names.
const (
	// AddrEnv enables the agent listener and sets its address.
	AddrEnv = "ORVO_EXECUTOR_AGENT_ADDR"
	// AllowLANEnv must be "true" to bind the agent listener to anything other
	// than loopback.
	AllowLANEnv = "ORVO_EXECUTOR_AGENT_ALLOW_LAN"
	// DefaultAddr is used when the listener is enabled by flag only.
	DefaultAddr = "127.0.0.1:4101"
	// UnitsFile is the allowlist of systemd units (data directory).
	UnitsFile = "agent-services.json"

	maxUnitsFileBytes = 64 << 10
	maxUnits          = 256
)

// ResolveAddr decides whether the agent listener runs and where. The listener
// is disabled unless envAddr is set or enabledByFlag is true; the default
// address is loopback. Any other host (including a wildcard) needs allowLAN.
// An invalid address is an error, never a silent fallback.
func ResolveAddr(envAddr string, enabledByFlag, allowLAN bool) (string, bool, error) {
	if envAddr == "" && !enabledByFlag {
		return "", false, nil
	}
	addr := envAddr
	if addr == "" {
		addr = DefaultAddr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", false, fmt.Errorf("%s: invalid address: %w", AddrEnv, err)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", false, fmt.Errorf("%s: invalid port", AddrEnv)
	}
	if !isLoopbackHost(host) && !allowLAN {
		return "", false, fmt.Errorf("%s: binding the agent listener to %q needs %s=true", AddrEnv, host, AllowLANEnv)
	}
	return addr, true, nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

var unitRE = regexp.MustCompile(`^[A-Za-z0-9:_.@-]{1,200}\.(service|socket|timer|target|mount)$`)

// Allowlist is the set of systemd units host.service.status may ask about.
// The zero value (and nil) allows nothing.
type Allowlist struct{ set map[string]struct{} }

// NewAllowlist validates units and returns the allowlist.
func NewAllowlist(units []string) (*Allowlist, error) {
	if len(units) > maxUnits {
		return nil, fmt.Errorf("too many units (max %d)", maxUnits)
	}
	a := &Allowlist{set: make(map[string]struct{}, len(units))}
	for _, u := range units {
		if !unitRE.MatchString(u) {
			return nil, errors.New("invalid systemd unit name in allowlist")
		}
		a.set[u] = struct{}{}
	}
	return a, nil
}

// Allowed reports whether unit is on the allowlist.
func (a *Allowlist) Allowed(unit string) bool {
	if a == nil {
		return false
	}
	_, ok := a.set[unit]
	return ok
}

// Len returns the number of allowed units.
func (a *Allowlist) Len() int {
	if a == nil {
		return 0
	}
	return len(a.set)
}

// UnitsPath returns the allowlist file path below the data directory.
func UnitsPath(dataDir string) string { return filepath.Join(dataDir, UnitsFile) }

// LoadAllowlist reads the allowlist file. A missing file yields an empty
// allowlist (everything is rejected). An invalid file, unknown fields or a file
// writable by group/others is an error.
func LoadAllowlist(path string) (*Allowlist, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return NewAllowlist(nil)
	}
	if err != nil {
		return nil, fmt.Errorf("service allowlist: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("service allowlist %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("service allowlist %s is writable by group/others; run: chmod 600 %s", path, path)
	}
	if info.Size() > maxUnitsFileBytes {
		return nil, fmt.Errorf("service allowlist %s is too large", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("service allowlist: %w", err)
	}
	var f struct {
		Units []string `json:"units"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("service allowlist %s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("service allowlist %s: unexpected data after JSON object", path)
	}
	a, err := NewAllowlist(f.Units)
	if err != nil {
		return nil, fmt.Errorf("service allowlist %s: %w", path, err)
	}
	return a, nil
}
