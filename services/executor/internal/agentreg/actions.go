package agentreg

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/pki"
)

// Action names.
const (
	ActionTokenCreate   = "agents.token.create"
	ActionList          = "agents.agent.list"
	ActionRevoke        = "agents.agent.revoke"
	ActionSystemInfo    = "host.system.info"
	ActionServiceStatus = "host.service.status"
)

// FixedTarget is the target of the agents.token.* and agents.agent.list actions.
const FixedTarget = "all"

// Service ties the registry, the job hub and the unit allowlist together for
// the actions.
type Service struct {
	Registry *Registry
	Hub      *Hub
	Units    *Allowlist
	// JobTimeout is how long a host action waits for the agent (default
	// DefaultJobTimeout).
	JobTimeout time.Duration
}

// Register adds the agent administration actions (admin only, revoke is
// destructive and needs a confirmation token) and the two fixed host actions
// (viewer; target = agent ID). Every state-changing action runs through the
// audit dispatcher.
func Register(reg *action.Registry, svc *Service) error {
	if svc == nil || svc.Registry == nil || svc.Hub == nil {
		return errors.New("register agent actions: registry and hub required")
	}
	nameSchema := action.Schema{
		{Name: "name", Type: action.String, Required: true, MinLen: 1, MaxLen: 63, Pattern: NameRE},
	}
	ifaceSchema := action.Schema{
		{Name: "interface", Type: action.String, Required: true, MinLen: 1, MaxLen: 15, Pattern: ifnameRE},
	}
	ifaceOptSchema := action.Schema{
		{Name: "interface", Type: action.String, MinLen: 1, MaxLen: 15, Pattern: ifnameRE},
	}
	addSchema := action.Schema{
		{Name: "interface", Type: action.String, Required: true, MinLen: 1, MaxLen: 15, Pattern: ifnameRE},
		{Name: "allowedIps", Type: action.String, Required: true, MinLen: 3, MaxLen: 400, Pattern: allowedIPsRE},
		{Name: "endpoint", Type: action.String, MinLen: 3, MaxLen: 261, Pattern: endpointRE},
	}
	removeSchema := action.Schema{
		{Name: "interface", Type: action.String, Required: true, MinLen: 1, MaxLen: 15, Pattern: ifnameRE},
		{Name: "publicKey", Type: action.String, Required: true, MinLen: 44, MaxLen: 44, Pattern: pubKeyRE},
	}
	unitSchema := action.Schema{
		{Name: "unit", Type: action.String, Required: true, MinLen: 1, MaxLen: 255, Pattern: unitRE},
	}
	specs := []action.Spec{
		{Name: ActionTokenCreate, MinRole: action.RoleAdmin, Schema: nameSchema, Handler: svc.tokenCreate},
		{Name: ActionList, MinRole: action.RoleAdmin, Handler: svc.list},
		{Name: ActionRevoke, MinRole: action.RoleAdmin, Destructive: true, Handler: svc.revoke},
		{Name: ActionSystemInfo, MinRole: action.RoleViewer, Handler: svc.systemInfo},
		{Name: ActionServiceStatus, MinRole: action.RoleViewer, Schema: unitSchema, Handler: svc.serviceStatus},
		{Name: ActionWireGuardInterfaceList, MinRole: action.RoleViewer, Schema: ifaceOptSchema, Handler: svc.wireguardInterfaceList},
		{Name: ActionWireGuardPeerList, MinRole: action.RoleViewer, Schema: ifaceSchema, Handler: svc.wireguardPeerList},
		{Name: ActionWireGuardPeerAdd, MinRole: action.RoleOperator, Schema: addSchema, Handler: svc.wireguardPeerAdd,
			AuditKeys: []string{"interface", "allowed_ips", "public_key"}},
		{Name: ActionWireGuardPeerRemove, MinRole: action.RoleAdmin, Destructive: true, Schema: removeSchema, Handler: svc.wireguardPeerRemove,
			AuditKeys: []string{"interface", "public_key"}},
	}
	for _, s := range specs {
		if err := reg.Register(s); err != nil {
			return fmt.Errorf("register agent actions: %w", err)
		}
	}
	return nil
}

func (s *Service) tokenCreate(_ context.Context, c action.Call) (any, error) {
	if c.Target != FixedTarget {
		return nil, &action.Error{Code: action.CodeInvalidRequest, Message: "target must be " + FixedTarget}
	}
	name := c.Params.String("name")
	token, exp, err := s.Registry.CreateToken(name)
	switch {
	case errors.Is(err, ErrTooManyTokens):
		return nil, &action.Error{Code: action.CodeInvalidRequest, Message: "too many open enrolment tokens", Reason: "token limit"}
	case errors.Is(err, ErrInvalidName):
		return nil, &action.Error{Code: action.CodeInvalidParams, Message: "invalid agent name", Reason: "invalid name"}
	case err != nil:
		return nil, errors.New("agent registry failure")
	}
	// The plaintext token appears only in this response. The audit log never
	// contains results.
	return map[string]any{"name": name, "token": token, "expiresAt": exp}, nil
}

type agentView struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Status     string     `json:"status"`
	EnrolledAt time.Time  `json:"enrolledAt"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
}

func (s *Service) list(_ context.Context, c action.Call) (any, error) {
	if c.Target != FixedTarget {
		return nil, &action.Error{Code: action.CodeInvalidRequest, Message: "target must be " + FixedTarget}
	}
	agents, open := s.Registry.List()
	views := make([]agentView, 0, len(agents))
	for _, a := range agents {
		v := agentView{ID: a.ID, Name: a.Name, Status: "active", EnrolledAt: a.EnrolledAt, RevokedAt: a.RevokedAt}
		if a.Revoked() {
			v.Status = "revoked"
		}
		views = append(views, v)
	}
	return map[string]any{"agents": views, "openTokens": open}, nil
}

func (s *Service) revoke(_ context.Context, c action.Call) (any, error) {
	if !pki.ValidAgentID(c.Target) {
		return nil, &action.Error{Code: action.CodeInvalidRequest, Message: "invalid agent id"}
	}
	err := s.Registry.Revoke(c.Target)
	if errors.Is(err, ErrUnknownAgent) {
		return nil, &action.Error{Code: action.CodeNotFound, Message: "agent not found", Reason: "not found"}
	}
	// Even when persisting failed the serial is already denied; end all
	// waiting polls and jobs regardless.
	s.Hub.Revoke(c.Target)
	if err != nil {
		return nil, errors.New("agent registry failure")
	}
	return map[string]bool{"revoked": true}, nil
}

// activeAgent checks that target is the ID of an enrolled, not revoked agent.
func (s *Service) activeAgent(target string) error {
	if !pki.ValidAgentID(target) {
		return &action.Error{Code: action.CodeInvalidRequest, Message: "invalid agent id"}
	}
	a, ok := s.Registry.Get(target)
	if !ok || a.Revoked() {
		return &action.Error{Code: action.CodeNotFound, Message: "agent not found", Reason: "unknown or revoked"}
	}
	return nil
}

func (s *Service) dispatch(ctx context.Context, agentID, name string, params json.RawMessage, validate Validator) (any, error) {
	timeout := s.JobTimeout
	if timeout <= 0 {
		timeout = DefaultJobTimeout
	}
	v, err := s.Hub.Submit(ctx, agentID, name, params, timeout, validate)
	if err != nil {
		return nil, mapSubmitError(err)
	}
	return v, nil
}

func mapSubmitError(err error) error {
	switch {
	case errors.Is(err, ErrQueueFull):
		return &action.Error{Code: action.CodeUpstreamUnavailable, Message: "agent is busy", Reason: "queue full"}
	case errors.Is(err, ErrJobTimeout):
		return &action.Error{Code: action.CodeUpstreamUnavailable, Message: "agent is not responding", Reason: "agent did not poll or answer"}
	case errors.Is(err, ErrAgentRevoked):
		return &action.Error{Code: action.CodeNotFound, Message: "agent not found", Reason: "revoked"}
	case errors.Is(err, ErrAgentReported):
		return &action.Error{Code: action.CodeUpstreamError, Message: "agent reported an error", Reason: "agent error"}
	case errors.Is(err, ErrInvalidResult):
		return &action.Error{Code: action.CodeUpstreamError, Message: "agent returned an invalid result", Reason: "schema mismatch"}
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return &action.Error{Code: action.CodeUpstreamTimeout, Message: "request ended before the agent answered", Reason: "context ended"}
	}
	return err
}

func (s *Service) systemInfo(ctx context.Context, c action.Call) (any, error) {
	if err := s.activeAgent(c.Target); err != nil {
		return nil, err
	}
	return s.dispatch(ctx, c.Target, ActionSystemInfo, json.RawMessage("{}"), validateSystemInfo)
}

func (s *Service) serviceStatus(ctx context.Context, c action.Call) (any, error) {
	unit := c.Params.String("unit")
	if !s.Units.Allowed(unit) {
		return nil, &action.Error{Code: action.CodeInvalidParams, Message: "unit is not allowed", Reason: "unit not in allowlist"}
	}
	if err := s.activeAgent(c.Target); err != nil {
		return nil, err
	}
	params, err := json.Marshal(map[string]string{"unit": unit})
	if err != nil {
		return nil, err
	}
	return s.dispatch(ctx, c.Target, ActionServiceStatus, params, validateServiceStatus(unit))
}

// SystemInfo is the validated result of host.system.info.
type SystemInfo struct {
	OS            string `json:"os"`
	Kernel        string `json:"kernel"`
	UptimeSeconds int64  `json:"uptimeSeconds"`
}

// ServiceStatus is the validated result of host.service.status.
type ServiceStatus struct {
	Unit        string `json:"unit"`
	ActiveState string `json:"activeState"`
	SubState    string `json:"subState"`
}

const maxUptimeSeconds = int64(1) << 40

var (
	activeStates = map[string]bool{
		"active": true, "inactive": true, "activating": true, "deactivating": true,
		"failed": true, "reloading": true, "maintenance": true,
	}
	subStateRE = regexp.MustCompile(`^[a-z][a-z-]{0,31}$`)
)

func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected data after JSON object")
	}
	return nil
}

// cleanText reports whether s is 1..max bytes of valid UTF-8 without control
// characters.
func cleanText(s string, max int) bool {
	if len(s) == 0 || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validateSystemInfo(data json.RawMessage) (any, error) {
	var raw struct {
		OS            *string `json:"os"`
		Kernel        *string `json:"kernel"`
		UptimeSeconds *int64  `json:"uptimeSeconds"`
	}
	if err := decodeStrict(data, &raw); err != nil {
		return nil, ErrInvalidResult
	}
	if raw.OS == nil || raw.Kernel == nil || raw.UptimeSeconds == nil {
		return nil, ErrInvalidResult
	}
	if !cleanText(*raw.OS, 128) || !cleanText(*raw.Kernel, 128) || *raw.UptimeSeconds < 0 || *raw.UptimeSeconds > maxUptimeSeconds {
		return nil, ErrInvalidResult
	}
	return SystemInfo{OS: *raw.OS, Kernel: *raw.Kernel, UptimeSeconds: *raw.UptimeSeconds}, nil
}

// validateServiceStatus returns a validator that also insists the answer is
// about the unit that was asked for.
func validateServiceStatus(unit string) Validator {
	return func(data json.RawMessage) (any, error) {
		var raw struct {
			Unit        *string `json:"unit"`
			ActiveState *string `json:"activeState"`
			SubState    *string `json:"subState"`
		}
		if err := decodeStrict(data, &raw); err != nil {
			return nil, ErrInvalidResult
		}
		if raw.Unit == nil || raw.ActiveState == nil || raw.SubState == nil {
			return nil, ErrInvalidResult
		}
		if *raw.Unit != unit || !activeStates[*raw.ActiveState] || !subStateRE.MatchString(*raw.SubState) {
			return nil, ErrInvalidResult
		}
		return ServiceStatus{Unit: *raw.Unit, ActiveState: *raw.ActiveState, SubState: *raw.SubState}, nil
	}
}
