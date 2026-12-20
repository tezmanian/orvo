package action

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Call is what a handler receives: the validated request.
type Call struct {
	User   string
	Role   Role
	Target string
	Params Params
}

// Handler performs an action. It only runs after role, params and (for
// destructive actions) confirmation have been verified.
type Handler func(ctx context.Context, call Call) (any, error)

// Spec describes one registered action.
type Spec struct {
	Name        string // "domain.object.verb", e.g. "docker.container.restart"
	MinRole     Role
	Destructive bool
	Schema      Schema
	Handler     Handler

	// StreamHandler is set instead of Handler for streaming actions. They run
	// through Dispatcher.OpenStream (POST /actions/stream) and never through
	// Execute.
	StreamHandler StreamHandler

	// MaxParamsBytes overrides the default params size limit
	// (action.MaxParamsBytes) for this action. 0 keeps the default; the value
	// must not exceed MaxParamsBytesCeiling.
	MaxParamsBytes int

	// AuditKeys lists the fixed, non-secret detail keys the handler may add
	// to the audit entry with AddAuditDetail (for example "site"). Keys not
	// listed here are dropped. Default: none.
	AuditKeys []string
}

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9]*\.[a-z][a-z0-9]*\.[a-z][a-z0-9]*$`)

// forbiddenWords must not appear as a name segment or parameter name: they
// would indicate a generic command or HTTP passthrough.
var forbiddenWords = []string{
	"exec", "command", "cmd", "shell", "sh", "bash", "script", "eval",
	"http", "https", "proxy", "request", "url", "passthrough", "raw",
}

func isForbidden(word string) bool {
	w := strings.ToLower(word)
	for _, f := range forbiddenWords {
		if w == f {
			return true
		}
	}
	return false
}

// Registry is the fixed set of named actions. It is filled at start-up;
// integrations register their actions in their own packages.
type Registry struct {
	mu    sync.RWMutex
	specs map[string]Spec
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{specs: map[string]Spec{}} }

// Register adds an action after checking name, role, schema and handler.
func (r *Registry) Register(s Spec) error {
	if !nameRE.MatchString(s.Name) {
		return fmt.Errorf("action %q: name must look like domain.object.verb", s.Name)
	}
	for _, seg := range strings.Split(s.Name, ".") {
		if isForbidden(seg) {
			return fmt.Errorf("action %q: segment %q is reserved (no generic passthrough actions)", s.Name, seg)
		}
	}
	if !s.MinRole.Valid() {
		return fmt.Errorf("action %q: invalid minimum role", s.Name)
	}
	if (s.Handler == nil) == (s.StreamHandler == nil) {
		return fmt.Errorf("action %q: exactly one of Handler and StreamHandler required", s.Name)
	}
	if s.MaxParamsBytes < 0 || s.MaxParamsBytes > MaxParamsBytesCeiling {
		return fmt.Errorf("action %q: params limit must be between 0 and %d", s.Name, MaxParamsBytesCeiling)
	}
	if err := s.Schema.check(); err != nil {
		return fmt.Errorf("action %q: %w", s.Name, err)
	}
	for _, f := range s.Schema {
		if isForbidden(f.Name) {
			return fmt.Errorf("action %q: parameter name %q is reserved", s.Name, f.Name)
		}
	}
	if len(s.AuditKeys) > maxAuditKeys {
		return fmt.Errorf("action %q: at most %d audit keys", s.Name, maxAuditKeys)
	}
	for _, k := range s.AuditKeys {
		if !auditKeyRE.MatchString(k) {
			return fmt.Errorf("action %q: invalid audit key %q", s.Name, k)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.specs[s.Name]; dup {
		return errors.New("action " + s.Name + ": already registered")
	}
	r.specs[s.Name] = s
	return nil
}

// Lookup returns the action with the given name.
func (r *Registry) Lookup(name string) (Spec, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.specs[name]
	return s, ok
}

// Names returns all registered action names, sorted.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.specs))
	for n := range r.specs {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
