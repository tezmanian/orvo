package actions

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxInfoFileBytes = 64 << 10
	maxInfoTextBytes = 128
	maxUptimeSeconds = int64(1) << 40
)

// InfoSources are the files host.system.info reads. Empty fields select the
// real paths; tests point them at fixtures.
type InfoSources struct {
	// OSRelease is /etc/os-release.
	OSRelease string
	// KernelRelease is /proc/sys/kernel/osrelease.
	KernelRelease string
	// ProcVersion is /proc/version (fallback for the kernel).
	ProcVersion string
	// Uptime is /proc/uptime.
	Uptime string
}

func (s InfoSources) withDefaults() InfoSources {
	if s.OSRelease == "" {
		s.OSRelease = "/etc/os-release"
	}
	if s.KernelRelease == "" {
		s.KernelRelease = "/proc/sys/kernel/osrelease"
	}
	if s.ProcVersion == "" {
		s.ProcVersion = "/proc/version"
	}
	if s.Uptime == "" {
		s.Uptime = "/proc/uptime"
	}
	return s
}

// SystemInfo is the result of host.system.info.
type SystemInfo struct {
	OS            string `json:"os"`
	Kernel        string `json:"kernel"`
	UptimeSeconds int64  `json:"uptimeSeconds"`
}

func (s InfoSources) handle(_ context.Context, params json.RawMessage) (any, error) {
	if !isEmptyParams(params) {
		return nil, errInvalid("invalid params")
	}
	osName, err := s.osName()
	if err != nil {
		return nil, err
	}
	kernel, err := s.kernel()
	if err != nil {
		return nil, err
	}
	uptime, err := s.uptime()
	if err != nil {
		return nil, err
	}
	return SystemInfo{OS: osName, Kernel: kernel, UptimeSeconds: uptime}, nil
}

func readSmallFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxInfoFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxInfoFileBytes {
		return nil, errors.New("file too large")
	}
	return data, nil
}

// sanitize makes s fit the result schema: valid UTF-8, no control characters,
// at most maxInfoTextBytes bytes, not empty.
func sanitize(s string) (string, error) {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	for len(s) > maxInfoTextBytes {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("empty value")
	}
	return s, nil
}

func (s InfoSources) osName() (string, error) {
	data, err := readSmallFile(s.OSRelease)
	if err != nil {
		return "", err
	}
	vars := parseOSRelease(data)
	for _, k := range []string{"PRETTY_NAME", "NAME", "ID"} {
		if v, ok := vars[k]; ok {
			if clean, err := sanitize(v); err == nil {
				return clean, nil
			}
		}
	}
	return "", errors.New("no OS name found")
}

// parseOSRelease parses KEY=VALUE lines; values may be quoted.
func parseOSRelease(data []byte) map[string]string {
	vars := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || key == "" {
			continue
		}
		vars[key] = unquote(val)
	}
	return vars
}

func unquote(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		quote := v[0]
		v = v[1 : len(v)-1]
		if quote == '\'' {
			return v
		}
		var b strings.Builder
		for i := 0; i < len(v); i++ {
			if v[i] == '\\' && i+1 < len(v) {
				switch v[i+1] {
				case '"', '\\', '$', '`':
					i++
				}
			}
			b.WriteByte(v[i])
		}
		return b.String()
	}
	return v
}

func (s InfoSources) kernel() (string, error) {
	if data, err := readSmallFile(s.KernelRelease); err == nil {
		if clean, err := sanitize(string(data)); err == nil {
			return clean, nil
		}
	}
	data, err := readSmallFile(s.ProcVersion)
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(data))
	if len(fields) >= 3 && fields[0] == "Linux" && fields[1] == "version" {
		return sanitize(fields[2])
	}
	return "", errors.New("kernel version not found")
}

func (s InfoSources) uptime() (int64, error) {
	data, err := readSmallFile(s.Uptime)
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, errors.New("empty uptime")
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > float64(maxUptimeSeconds) {
		return 0, errors.New("invalid uptime")
	}
	return int64(math.Floor(f)), nil
}
