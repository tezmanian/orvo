package action

import (
	"context"
	"regexp"
	"sync"

	"github.com/tezmanian/orvo/services/executor/internal/audit"
)

const (
	// maxAuditKeys caps the keys one action may declare.
	maxAuditKeys = 4
	// maxAuditValueLen caps the length of one audit detail value.
	maxAuditValueLen = 64
)

var auditKeyRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,15}$`)

// detailCollector gathers the audit details a handler sets. Only keys the
// action declared in Spec.AuditKeys are kept; everything else is dropped.
type detailCollector struct {
	mu      sync.Mutex
	allowed map[string]bool
	details []audit.Detail
}

type detailKey struct{}

func withDetails(ctx context.Context, keys []string) (context.Context, *detailCollector) {
	c := &detailCollector{allowed: make(map[string]bool, len(keys))}
	for _, k := range keys {
		c.allowed[k] = true
	}
	return context.WithValue(ctx, detailKey{}, c), c
}

func (c *detailCollector) snapshot() []audit.Detail {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]audit.Detail(nil), c.details...)
}

// AddAuditDetail attaches a non-secret key/value pair to the audit entry of
// the running action. The key must be declared in Spec.AuditKeys and the value
// must be printable ASCII of at most 64 bytes; anything else is dropped
// silently. A key is recorded once (the first value wins). Handlers must
// never pass secrets here.
func AddAuditDetail(ctx context.Context, key, value string) {
	c, ok := ctx.Value(detailKey{}).(*detailCollector)
	if !ok || !c.allowed[key] || value == "" || len(value) > maxAuditValueLen {
		return
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] > 0x7e {
			return
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, d := range c.details {
		if d.Key == key {
			return
		}
	}
	c.details = append(c.details, audit.Detail{Key: key, Value: value})
}
