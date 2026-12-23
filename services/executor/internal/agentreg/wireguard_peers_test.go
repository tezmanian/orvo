package agentreg

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

const otherAgent = "00000000000000000000000000000001"

func peerAddAnswer(j Job) (bool, any) {
	if j.Action != ActionWireGuardPeerAdd {
		return false, nil
	}
	var p struct {
		Interface  string   `json:"interface"`
		AllowedIPs []string `json:"allowedIps"`
	}
	_ = json.Unmarshal(j.Params, &p)
	return true, map[string]any{
		"interface": p.Interface, "publicKey": wgTestKey(7), "allowedIps": p.AllowedIPs,
		"privateKey": wgTestKey(8),
		"config":     "[Interface]\nPrivateKey = " + wgTestKey(8) + "\nAddress = " + strings.Join(p.AllowedIPs, ", ") + "\n",
	}
}

func TestWireGuardPeerActionsRegistered(t *testing.T) {
	reg := action.NewRegistry()
	if err := Register(reg, &Service{Registry: &Registry{}, Hub: NewHub()}); err != nil {
		t.Fatal(err)
	}
	add, ok := reg.Lookup(ActionWireGuardPeerAdd)
	if !ok || add.MinRole != action.RoleOperator || add.Destructive {
		t.Errorf("peer.add: %+v", add)
	}
	rm, ok := reg.Lookup(ActionWireGuardPeerRemove)
	if !ok || rm.MinRole != action.RoleAdmin || !rm.Destructive {
		t.Errorf("peer.remove: %+v", rm)
	}
}

func TestWireGuardPeerParameterChecks(t *testing.T) {
	e := newEnv(t)
	k := wgTestKey(2)
	cases := map[string][3]string{
		"add: missing":       {"operator", ActionWireGuardPeerAdd, `{"interface":"wg0"}`},
		"add: unknown":       {"operator", ActionWireGuardPeerAdd, `{"interface":"wg0","allowedIps":"10.0.0.2/32","privateKey":"x"}`},
		"add: host bits":     {"operator", ActionWireGuardPeerAdd, `{"interface":"wg0","allowedIps":"10.0.0.2/24"}`},
		"add: default route": {"operator", ActionWireGuardPeerAdd, `{"interface":"wg0","allowedIps":"0.0.0.0/0"}`},
		"add: too many":      {"operator", ActionWireGuardPeerAdd, `{"interface":"wg0","allowedIps":"10.0.0.1/32,10.0.0.2/32,10.0.0.3/32,10.0.0.4/32,10.0.0.5/32,10.0.0.6/32,10.0.0.7/32,10.0.0.8/32,10.0.0.9/32"}`},
		"add: duplicate":     {"operator", ActionWireGuardPeerAdd, `{"interface":"wg0","allowedIps":"10.0.0.2/32,10.0.0.2/32"}`},
		"add: shell":         {"operator", ActionWireGuardPeerAdd, `{"interface":"wg0","allowedIps":"10.0.0.2/32;id"}`},
		"add: iface":         {"operator", ActionWireGuardPeerAdd, `{"interface":"wg/0","allowedIps":"10.0.0.2/32"}`},
		"add: endpoint":      {"operator", ActionWireGuardPeerAdd, `{"interface":"wg0","allowedIps":"10.0.0.2/32","endpoint":"nohost"}`},
		"add: endpoint port": {"operator", ActionWireGuardPeerAdd, `{"interface":"wg0","allowedIps":"10.0.0.2/32","endpoint":"a.b:99999"}`},
		"rm: missing":        {"admin", ActionWireGuardPeerRemove, `{"interface":"wg0"}`},
		"rm: short key":      {"admin", ActionWireGuardPeerRemove, `{"interface":"wg0","publicKey":"abc"}`},
		"rm: bad base64":     {"admin", ActionWireGuardPeerRemove, `{"interface":"wg0","publicKey":"` + strings.Repeat("!", 44) + `"}`},
		"rm: iface":          {"admin", ActionWireGuardPeerRemove, `{"interface":"wg/0","publicKey":"` + k + `"}`},
		"rm: unknown":        {"admin", ActionWireGuardPeerRemove, `{"interface":"wg0","publicKey":"` + k + `","x":1}`},
	}
	for name, c := range cases {
		if _, err := e.run(c[0], c[1], e.agent, c[2]); action.CodeOf(err) != action.CodeInvalidParams {
			t.Errorf("%s: code = %s", name, action.CodeOf(err))
		}
	}
	if _, err := e.run("viewer", ActionWireGuardPeerAdd, e.agent, `{"interface":"wg0","allowedIps":"10.0.0.2/32"}`); action.CodeOf(err) != action.CodeForbidden {
		t.Errorf("viewer: %v", err)
	}
	if _, err := e.run("operator", ActionWireGuardPeerRemove, e.agent, `{"interface":"wg0","publicKey":"`+k+`"}`); action.CodeOf(err) != action.CodeForbidden {
		t.Errorf("operator remove: %v", err)
	}
}

// The schema lets ".." through; validIfname in the handler must reject it
// even with a valid, bound confirmation token (the dispatcher checks the
// token before the handler runs, so the case needs its own test).
func TestWireGuardPeerRemoveRejectsDotDotInterface(t *testing.T) {
	e := newEnv(t)
	k := wgTestKey(2)
	for _, iface := range []string{"..", ".", "all"} {
		params := `{"interface":"` + iface + `","publicKey":"` + k + `"}`
		req, _ := json.Marshal(map[string]any{"user": "alice", "role": "admin", "action": ActionWireGuardPeerRemove, "target": e.agent, "params": json.RawMessage(params)})
		c, err := e.disp.HandleConfirmation(context.Background(), strings.NewReader(string(req)))
		if err != nil {
			t.Fatalf("%q: confirmation: %v", iface, err)
		}
		_, err = e.disp.Execute(context.Background(), action.Envelope{
			User: "alice", Role: "admin", Action: ActionWireGuardPeerRemove, Target: e.agent,
			Params: json.RawMessage(params), ConfirmationToken: c.Token,
		})
		if action.CodeOf(err) != action.CodeInvalidParams {
			t.Errorf("%q: code = %s", iface, action.CodeOf(err))
		}
	}
}

func TestWireGuardPeerAddEndToEnd(t *testing.T) {
	e := newEnv(t)
	fakeAgent(t, e.c, e.base, peerAddAnswer)
	got, err := e.run("operator", ActionWireGuardPeerAdd, e.agent, `{"interface":"wg0","allowedIps":"10.0.0.9/32,fd00::9/128","endpoint":"vpn.example.org:51820"}`)
	if err != nil {
		t.Fatal(err)
	}
	added, ok := got.(WireGuardPeerAdded)
	if !ok || added.PrivateKey != wgTestKey(8) || added.PublicKey != wgTestKey(7) || len(added.AllowedIPs) != 2 {
		t.Fatalf("result = %v", got)
	}
	// The result prints redacted.
	if s := fmt.Sprintf("%v %+v %#v", added, added, added); strings.Contains(s, added.PrivateKey) {
		t.Error("formatting leaks the private key")
	}
	var logs strings.Builder
	slog.New(slog.NewTextHandler(&logs, nil)).Info("x", "result", added)
	if strings.Contains(logs.String(), added.PrivateKey) {
		t.Error("slog leaks the private key")
	}

	logged := e.log.String()
	for _, secret := range []string{wgTestKey(8), "PrivateKey", "[Interface]"} {
		if strings.Contains(logged, secret) {
			t.Errorf("audit log contains %q", secret)
		}
	}
	for _, want := range []string{ActionWireGuardPeerAdd, e.agent, `"interface":"wg0"`, `"public_key":"` + wgTestKey(7) + `"`, `"allowed_ips":"10.0.0.9/32,fd00::9/128"`} {
		if !strings.Contains(logged, want) {
			t.Errorf("audit log lacks %s:\n%s", want, logged)
		}
	}
	if strings.Contains(logged, "vpn.example.org") {
		t.Error("endpoint is not an audit detail")
	}
}

func TestWireGuardPeerAddSecretNeverLeaksOnFailure(t *testing.T) {
	// Timeout: nobody polls. The error and the audit log stay clean and the
	// hub keeps no job.
	e := newEnv(t)
	e.svc.JobTimeout = 150 * time.Millisecond
	_, err := e.run("operator", ActionWireGuardPeerAdd, e.agent, `{"interface":"wg0","allowedIps":"10.0.0.9/32"}`)
	if action.CodeOf(err) != action.CodeUpstreamUnavailable {
		t.Fatalf("code = %s", action.CodeOf(err))
	}
	e.svc.Hub.mu.Lock()
	open := len(e.svc.Hub.jobs)
	e.svc.Hub.mu.Unlock()
	if open != 0 {
		t.Errorf("%d jobs left in the hub after timeout", open)
	}

	// Invalid result with a secret in it: rejected, error text and audit log
	// carry nothing of it.
	e2 := newEnv(t)
	fakeAgent(t, e2.c, e2.base, func(j Job) (bool, any) {
		ok, m := peerAddAnswer(j)
		m.(map[string]any)["presharedKey"] = wgTestKey(9)
		return ok, m
	})
	_, err = e2.run("operator", ActionWireGuardPeerAdd, e2.agent, `{"interface":"wg0","allowedIps":"10.0.0.9/32"}`)
	if action.CodeOf(err) != action.CodeUpstreamError {
		t.Fatalf("code = %s", action.CodeOf(err))
	}
	for _, s := range []string{err.Error(), e2.log.String()} {
		if strings.Contains(s, wgTestKey(8)) || strings.Contains(s, wgTestKey(9)) {
			t.Error("secret leaked into error or audit log")
		}
	}
}

func TestWireGuardPeerRemoveNeedsBoundToken(t *testing.T) {
	e := newEnv(t)
	fakeAgent(t, e.c, e.base, func(j Job) (bool, any) {
		if j.Action == ActionWireGuardPeerRemove {
			return true, map[string]any{"removed": true}
		}
		return false, nil
	})
	k := wgTestKey(2)
	params := `{"interface":"wg0","publicKey":"` + k + `"}`
	token := func(user, target, params string) string {
		t.Helper()
		req, _ := json.Marshal(map[string]any{"user": user, "role": "admin", "action": ActionWireGuardPeerRemove, "target": target, "params": json.RawMessage(params)})
		c, err := e.disp.HandleConfirmation(context.Background(), strings.NewReader(string(req)))
		if err != nil {
			t.Fatal(err)
		}
		return c.Token
	}
	run := func(tok, params string) error {
		_, err := e.disp.Execute(context.Background(), action.Envelope{
			User: "alice", Role: "admin", Action: ActionWireGuardPeerRemove, Target: e.agent,
			Params: json.RawMessage(params), ConfirmationToken: tok,
		})
		return err
	}

	if err := run("", params); action.CodeOf(err) != action.CodeConfirmationRequired {
		t.Errorf("no token: %v", err)
	}
	if err := run("bogus", params); action.CodeOf(err) != action.CodeConfirmationInvalid {
		t.Errorf("bogus token: %v", err)
	}
	for name, tok := range map[string]string{
		"other host":      token("alice", otherAgent, params),
		"other interface": token("alice", e.agent, `{"interface":"wg1","publicKey":"`+k+`"}`),
		"other key":       token("alice", e.agent, `{"interface":"wg0","publicKey":"`+wgTestKey(3)+`"}`),
		"other user":      token("bob", e.agent, params),
	} {
		if err := run(tok, params); action.CodeOf(err) != action.CodeConfirmationInvalid {
			t.Errorf("%s: %v", name, err)
		}
		// The failed attempt consumed the token.
		if err := run(tok, params); action.CodeOf(err) != action.CodeConfirmationInvalid {
			t.Errorf("%s: token usable after mismatch: %v", name, err)
		}
	}

	good := token("alice", e.agent, params)
	got, err := e.disp.Execute(context.Background(), action.Envelope{
		User: "alice", Role: "admin", Action: ActionWireGuardPeerRemove, Target: e.agent,
		Params: json.RawMessage(params), ConfirmationToken: good,
	})
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := got.(WireGuardPeerRemoved); !ok || !r.Removed {
		t.Fatalf("result = %#v", got)
	}
	if err := run(good, params); action.CodeOf(err) != action.CodeConfirmationInvalid {
		t.Errorf("token reused: %v", err)
	}
	logged := e.log.String()
	for _, want := range []string{`"interface":"wg0"`, `"public_key":"` + k + `"`, e.agent, `"destructive":true`} {
		if !strings.Contains(logged, want) {
			t.Errorf("audit log lacks %s", want)
		}
	}
	if strings.Contains(logged, good) {
		t.Error("confirmation token in audit log")
	}
}

func TestValidateWireGuardPeerAdded(t *testing.T) {
	allowed := []string{"10.0.0.9/32"}
	good := func(extra map[string]any) json.RawMessage {
		m := map[string]any{
			"interface": "wg0", "publicKey": wgTestKey(7), "allowedIps": allowed, "privateKey": wgTestKey(8),
			"config": "[Interface]\nPrivateKey = " + wgTestKey(8) + "\nAddress = 10.0.0.9/32\n",
		}
		for k, v := range extra {
			if v == nil {
				delete(m, k)
				continue
			}
			m[k] = v
		}
		b, _ := json.Marshal(m)
		return b
	}
	v := validateWireGuardPeerAdded("wg0", allowed)
	if _, err := v(good(nil)); err != nil {
		t.Fatalf("valid result rejected: %v", err)
	}
	bad := map[string]json.RawMessage{
		"unknown field":   good(map[string]any{"presharedKey": wgTestKey(9)}),
		"missing private": good(map[string]any{"privateKey": nil}),
		"missing config":  good(map[string]any{"config": nil}),
		"wrong interface": good(map[string]any{"interface": "wg1"}),
		"wrong ips":       good(map[string]any{"allowedIps": []string{"10.0.0.10/32"}}),
		"extra ips":       good(map[string]any{"allowedIps": []string{"10.0.0.9/32", "10.0.0.10/32"}}),
		"short private":   good(map[string]any{"privateKey": "abc"}),
		"short public":    good(map[string]any{"publicKey": "abc"}),
		"same keys":       good(map[string]any{"publicKey": wgTestKey(8)}),
		"config no key":   good(map[string]any{"config": "[Interface]\n"}),
		"config control":  good(map[string]any{"config": "PrivateKey = " + wgTestKey(8) + "\x00"}),
		"config huge":     good(map[string]any{"config": "PrivateKey = " + wgTestKey(8) + strings.Repeat("a", maxWGConfigBytes)}),
		"garbage":         json.RawMessage(`"x"`),
		"trailing":        json.RawMessage(string(good(nil)) + ` {}`),
	}
	for name, data := range bad {
		if _, err := v(data); err != ErrInvalidResult {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestValidateWireGuardPeerRemoved(t *testing.T) {
	if _, err := validateWireGuardPeerRemoved(json.RawMessage(`{"removed":true}`)); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{`{}`, `{"removed":false}`, `{"removed":true,"x":1}`, `{"removed":"yes"}`, `[]`, `{"removed":true} {}`} {
		if _, err := validateWireGuardPeerRemoved(json.RawMessage(d)); err != ErrInvalidResult {
			t.Errorf("%s: err = %v", d, err)
		}
	}
}

func TestAuditList(t *testing.T) {
	if got := auditList([]string{"10.0.0.1/32", "10.0.0.2/32"}); got != "10.0.0.1/32,10.0.0.2/32" {
		t.Errorf("short list = %q", got)
	}
	var many []string
	for i := 1; i <= 8; i++ {
		many = append(many, fmt.Sprintf("10.0.0.%d/32", i))
	}
	got := auditList(many)
	if len(got) > maxAuditValue || !strings.HasSuffix(got, ",+3") || !strings.HasPrefix(got, "10.0.0.1/32,") {
		t.Errorf("long list = %q", got)
	}
}
