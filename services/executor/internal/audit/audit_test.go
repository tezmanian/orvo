package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/identity"
)

func TestEntryFields(t *testing.T) {
	var buf bytes.Buffer
	l := New(slog.New(slog.NewJSONHandler(&buf, nil)))
	ctx := identity.NewContext(WithRequestID(context.Background(), "req1"), identity.Identity{CommonName: "orvo-api"})

	l.Log(ctx, Entry{
		Event: EventAction, User: "u1", Role: "admin", Action: "docker.container.stop",
		Target: "web", Destructive: true, Outcome: OutcomeDenied, ErrorCode: "forbidden",
		Reason: "token expired", Duration: 5 * time.Millisecond,
	})
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"event": "action", "user": "u1", "role": "admin", "action": "docker.container.stop",
		"target": "web", "destructive": true, "outcome": "denied", "error_code": "forbidden",
		"request_id": "req1", "client_cn": "orvo-api", "level": "WARN",
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %v, want %v", k, m[k], v)
		}
	}
}

func TestNilLoggerDiscards(t *testing.T) {
	New(nil).Log(context.Background(), Entry{Outcome: OutcomeOK})
}

func TestDetailsAreLoggedAsGroup(t *testing.T) {
	var buf bytes.Buffer
	l := New(slog.New(slog.NewJSONHandler(&buf, nil)))
	l.Log(context.Background(), Entry{Event: EventAction, Outcome: OutcomeOK, Details: []Detail{{Key: "site", Value: "default"}, {Key: "mac", Value: "aa:bb:cc:00:00:01"}}})
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	det, _ := m["details"].(map[string]any)
	if len(det) != 2 || det["site"] != "default" || det["mac"] != "aa:bb:cc:00:00:01" {
		t.Errorf("details = %v", m["details"])
	}

	buf.Reset()
	l.Log(context.Background(), Entry{Event: EventAction, Outcome: OutcomeOK})
	if strings.Contains(buf.String(), "details") {
		t.Errorf("entry without details has a details field: %s", buf.String())
	}
}
