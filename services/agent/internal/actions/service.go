package actions

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/tezmanian/orvo/services/agent/internal/config"
)

// maxOutputBytes bounds what is read from the systemctl query.
const maxOutputBytes = 4 << 10

var (
	activeStates = map[string]bool{
		"active":       true,
		"inactive":     true,
		"activating":   true,
		"deactivating": true,
		"failed":       true,
		"reloading":    true,
		"maintenance":  true,
	}
	subStateRE = regexp.MustCompile(`^[a-z][a-z-]{0,31}$`)
)

// Runner runs the one fixed systemctl query and returns its stdout. The
// production implementation is SystemctlRunner; tests use a fake.
type Runner interface {
	Run(ctx context.Context, args []string) ([]byte, error)
}

// ServiceStatus is the result of host.service.status.
type ServiceStatus struct {
	Unit        string `json:"unit"`
	ActiveState string `json:"activeState"`
	SubState    string `json:"subState"`
}

type serviceHandler struct {
	allowed map[string]bool
	runner  Runner
	timeout time.Duration
}

// systemctlArgs is the only argument list the agent ever hands to systemctl.
// The unit comes after "--" and has been validated before.
func systemctlArgs(unit string) []string {
	return []string{"show", "--no-pager", "--property=ActiveState,SubState", "--", unit}
}

func (h *serviceHandler) handle(ctx context.Context, params json.RawMessage) (any, error) {
	var p struct {
		Unit *string `json:"unit"`
	}
	if err := decodeStrict(params, &p); err != nil || p.Unit == nil {
		return nil, errInvalid("invalid params")
	}
	unit := *p.Unit
	// First line of defence: syntax. Second: the local allowlist, independent
	// of whatever the executor allows.
	if !config.ValidUnit(unit) {
		return nil, errInvalid("invalid unit name")
	}
	if !h.allowed[unit] {
		return nil, errInvalid("unit not allowed")
	}
	ctx, cancel := context.WithTimeout(ctx, h.timeout)
	defer cancel()
	out, err := h.runner.Run(ctx, systemctlArgs(unit))
	if err != nil {
		return nil, errors.New("systemctl failed")
	}
	state, sub, err := parseShowOutput(out)
	if err != nil {
		return nil, err
	}
	return ServiceStatus{Unit: unit, ActiveState: state, SubState: sub}, nil
}

// parseShowOutput parses "Key=Value" lines of systemctl show. Only the two
// requested properties are accepted, each exactly once.
func parseShowOutput(out []byte) (string, string, error) {
	bad := errors.New("unexpected systemctl output")
	if len(out) == 0 || len(out) > maxOutputBytes {
		return "", "", bad
	}
	var active, sub string
	var haveActive, haveSub bool
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return "", "", bad
		}
		switch key {
		case "ActiveState":
			if haveActive {
				return "", "", bad
			}
			active, haveActive = val, true
		case "SubState":
			if haveSub {
				return "", "", bad
			}
			sub, haveSub = val, true
		default:
			return "", "", bad
		}
	}
	if !haveActive || !haveSub || !activeStates[active] || !subStateRE.MatchString(sub) {
		return "", "", bad
	}
	return active, sub, nil
}
