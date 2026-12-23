// Package actions contains the fixed set of actions the agent can execute.
//
// There is no generic command or shell action: the registry is a small fixed
// set (host.system.info, host.service.status, the read-only
// wireguard.interface.list / wireguard.peer.list and the config-changing
// wireguard.peer.add / wireguard.peer.remove), unknown actions are
// rejected without running anything, and every parameter is decoded strictly
// and validated.
package actions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/tezmanian/orvo/services/agent/internal/config"
	"github.com/tezmanian/orvo/services/agent/internal/wireguard"
)

// Action names, identical to the names registered by the executor.
const (
	ActionSystemInfo    = "host.system.info"
	ActionServiceStatus = "host.service.status"

	ActionWireGuardInterfaceList = "wireguard.interface.list"
	ActionWireGuardPeerList      = "wireguard.peer.list"
	ActionWireGuardPeerAdd       = "wireguard.peer.add"
	ActionWireGuardPeerRemove    = "wireguard.peer.remove"
)

// DefaultServiceTimeout limits one systemctl query.
const DefaultServiceTimeout = 5 * time.Second

// Result is what the agent reports for a job. Error texts are short and
// generic: they never contain command output or file contents.
type Result struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data,omitempty"`
	Error string          `json:"error,omitempty"`
}

// Options configures the registry.
type Options struct {
	// Units is the local allowlist for host.service.status. Empty = all rejected.
	Units []string
	// Runner executes systemctl queries (default: SystemctlRunner).
	Runner Runner
	// ServiceTimeout limits a systemctl query (default DefaultServiceTimeout).
	ServiceTimeout time.Duration
	// WireGuardInterfaces is the optional allowlist for the wireguard.*
	// actions (empty = any valid interface name).
	WireGuardInterfaces []string
	// WireGuard executes the fixed wg forms (default: wireguard.WgRunner).
	WireGuard wireguard.Runner
	// WireGuardConfigDir holds <iface>.conf (default /etc/wireguard).
	WireGuardConfigDir string
	// Info holds the files read by host.system.info (default: the real ones).
	Info InfoSources
}

type handler func(ctx context.Context, params json.RawMessage) (any, error)

// Registry maps action names to handlers.
type Registry struct {
	handlers map[string]handler
}

// errInvalid marks errors whose text may be reported to the executor as is.
type errInvalid string

func (e errInvalid) Error() string { return string(e) }

// New builds the registry. Allowlist entries are validated again here.
func New(o Options) (*Registry, error) {
	allowed := make(map[string]bool, len(o.Units))
	for _, u := range o.Units {
		if !config.ValidUnit(u) {
			return nil, fmt.Errorf("actions: invalid unit name %q in allowlist", u)
		}
		allowed[u] = true
	}
	if o.Runner == nil {
		o.Runner = SystemctlRunner{}
	}
	if o.ServiceTimeout <= 0 {
		o.ServiceTimeout = DefaultServiceTimeout
	}
	info := o.Info.withDefaults()
	svc := &serviceHandler{allowed: allowed, runner: o.Runner, timeout: o.ServiceTimeout}
	wg, err := wireguard.NewService(o.WireGuardInterfaces, o.WireGuard, 0)
	if err != nil {
		return nil, fmt.Errorf("actions: %w", err)
	}
	wg.UseConfig(wireguard.NewConfigStore(o.WireGuardConfigDir))
	wgh := &wireguardHandler{svc: wg}
	return &Registry{handlers: map[string]handler{
		ActionSystemInfo:             info.handle,
		ActionServiceStatus:          svc.handle,
		ActionWireGuardInterfaceList: wgh.interfaceList,
		ActionWireGuardPeerList:      wgh.peerList,
		ActionWireGuardPeerAdd:       wgh.peerAdd,
		ActionWireGuardPeerRemove:    wgh.peerRemove,
	}}, nil
}

// Names returns the registered action names, sorted.
func (r *Registry) Names() []string {
	names := make([]string, 0, len(r.handlers))
	for n := range r.handlers {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Execute runs one job. Unknown actions and invalid parameters yield an error
// result; nothing is executed in that case.
func (r *Registry) Execute(ctx context.Context, action string, params json.RawMessage) Result {
	h, ok := r.handlers[action]
	if !ok {
		return Result{Error: "unknown action"}
	}
	out, err := h(ctx, params)
	if err != nil {
		var inv errInvalid
		if errors.As(err, &inv) {
			return Result{Error: inv.Error()}
		}
		return Result{Error: "action failed"}
	}
	data, err := json.Marshal(out)
	// Results with secrets (peer.add) are wiped once serialised.
	if w, ok := out.(interface{ Wipe() }); ok {
		defer w.Wipe()
	}
	if err != nil {
		return Result{Error: "action failed"}
	}
	return Result{OK: true, Data: data}
}

// decodeStrict decodes exactly one JSON value without unknown fields.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected data after JSON value")
	}
	return nil
}

// isEmptyParams reports whether params are absent, null or an empty object.
func isEmptyParams(params json.RawMessage) bool {
	p := bytes.TrimSpace(params)
	if len(p) == 0 || string(p) == "null" {
		return true
	}
	var empty struct{}
	return decodeStrict(p, &empty) == nil
}
