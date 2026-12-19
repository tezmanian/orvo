package unifi

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
)

func newDispatcher(t *testing.T, clients map[string]*Client, logs *bytes.Buffer) *action.Dispatcher {
	t.Helper()
	reg := action.NewRegistry()
	if err := registerClients(reg, clients); err != nil {
		t.Fatal(err)
	}
	var l *audit.Logger
	if logs != nil {
		l = audit.New(slog.New(slog.NewJSONHandler(logs, nil)))
	}
	return action.NewDispatcher(reg, confirm.New(), l)
}

func run(d *action.Dispatcher, role, act, target, params string) (any, error) {
	env := action.Envelope{User: "u1", Role: role, Action: act, Target: target}
	if params != "" {
		env.Params = json.RawMessage(params)
	}
	return d.Execute(context.Background(), env)
}

func TestReadActionsReturnOnlyDTOFields(t *testing.T) {
	f := newFakeController(t, VariantUniFiOS)
	d := newDispatcher(t, map[string]*Client{"main": f.client(t, apiKeySecrets())}, nil)

	res, err := run(d, "viewer", ActionSiteList, "main", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := res.(SiteList); len(got.Sites) != 2 || got.Sites[1].Name != "abc12def" {
		t.Fatalf("sites = %+v", got)
	}

	res, err = run(d, "viewer", ActionDeviceList, "main", `{"site":"default"}`)
	if err != nil {
		t.Fatal(err)
	}
	devs := res.(DeviceList)
	want := []Device{
		{ID: "d1", Name: "AP Wohnzimmer", Model: "U7PG2", IP: "192.168.1.10", MAC: "aa:bb:cc:00:00:01", Status: "online", UptimeSeconds: 86400, Firmware: "6.6.77"},
		{ID: "d2", Name: "Switch Keller", Model: "USW24P", IP: "192.168.1.11", MAC: "aa:bb:cc:00:00:02", Status: "offline", Firmware: "7.0.50"},
		{ID: "d3", Model: "UDMPRO", MAC: "aa:bb:cc:00:00:03", Status: "unknown", UptimeSeconds: 12, Firmware: "4.0.6"},
	}
	if devs.Site != "default" || len(devs.Devices) != len(want) {
		t.Fatalf("devices = %+v", devs)
	}
	for i := range want {
		if devs.Devices[i] != want[i] {
			t.Errorf("device %d = %+v, want %+v", i, devs.Devices[i], want[i])
		}
	}

	res, err = run(d, "viewer", ActionClientList, "main", "")
	if err != nil {
		t.Fatal(err)
	}
	wantClients := []NetworkClient{
		{Name: "Laptop", IP: "192.168.1.50", MAC: "11:22:33:44:55:01", Connection: "wireless", SSID: "HomeNet"},
		{Name: "nas", IP: "192.168.1.60", MAC: "11:22:33:44:55:02", Connection: "wired"},
		{MAC: "11:22:33:44:55:03", Connection: "wireless"},
	}
	cl := res.(ClientList)
	if len(cl.Clients) != len(wantClients) {
		t.Fatalf("clients = %+v", cl)
	}
	for i := range wantClients {
		if cl.Clients[i] != wantClients[i] {
			t.Errorf("client %d = %+v, want %+v", i, cl.Clients[i], wantClients[i])
		}
	}

	// Nothing from the raw controller data may appear in the serialised output.
	for _, v := range []any{devs, cl} {
		b, _ := json.Marshal(v)
		for _, leak := range []string{"device-secret-key", "hunter2", "wifi-secret", "x_authkey", "tx_bytes"} {
			if strings.Contains(string(b), leak) {
				t.Errorf("output contains %q: %s", leak, b)
			}
		}
	}
}

func TestRoleCheck(t *testing.T) {
	f := newFakeController(t, VariantUniFiOS)
	d := newDispatcher(t, map[string]*Client{"main": f.client(t, apiKeySecrets())}, nil)
	for _, act := range []string{ActionSiteList, ActionDeviceList, ActionClientList} {
		for _, role := range []string{"viewer", "operator", "admin"} {
			if _, err := run(d, role, act, "main", ""); err != nil {
				t.Errorf("%s as %s: %v", act, role, err)
			}
		}
		for _, role := range []string{"", "guest", "root"} {
			_, err := run(d, role, act, "main", "")
			if err == nil {
				t.Errorf("%s as %q was allowed", act, role)
			}
		}
	}
	n := len(f.recorded())
	if _, err := run(d, "nobody", ActionSiteList, "main", ""); err == nil || len(f.recorded()) != n {
		t.Error("rejected call reached the controller")
	}
}

func TestUnknownEndpointAndInvalidParams(t *testing.T) {
	f := newFakeController(t, VariantUniFiOS)
	d := newDispatcher(t, map[string]*Client{"main": f.client(t, apiKeySecrets())}, nil)
	_, err := run(d, "viewer", ActionSiteList, "other", "")
	wantCode(t, err, action.CodeNotFound)

	for _, p := range []string{`{"site":"../x"}`, `{"site":"a/b"}`, `{"site":"a?x=1"}`, `{"site":""}`, `{"site":1}`, `{"url":"http://x"}`} {
		_, err := run(d, "viewer", ActionDeviceList, "main", p)
		wantCode(t, err, action.CodeInvalidParams)
	}
	_, err = run(d, "viewer", ActionSiteList, "main", `{"site":"default"}`)
	wantCode(t, err, action.CodeInvalidParams) // site.list takes no parameters
	if n := len(f.recorded()); n != 0 {
		t.Errorf("rejected calls reached the controller (%d)", n)
	}
}

func TestOnlyRestartIsDestructive(t *testing.T) {
	reg := action.NewRegistry()
	if err := registerClients(reg, nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range reg.Names() {
		spec, _ := reg.Lookup(name)
		if name == ActionDeviceRestart {
			if !spec.Destructive || spec.MinRole != action.RoleOperator {
				t.Errorf("%s: destructive=%v minRole=%s", name, spec.Destructive, spec.MinRole)
			}
			continue
		}
		if spec.Destructive || spec.MinRole != action.RoleViewer {
			t.Errorf("%s: destructive=%v minRole=%s", name, spec.Destructive, spec.MinRole)
		}
	}
	if got := len(reg.Names()); got != 4 {
		t.Errorf("registered %d actions, want 4", got)
	}
}

func TestErrorsAndLogsContainNoSecrets(t *testing.T) {
	f := newFakeController(t, VariantUniFiOS)
	f.setOverride(status(500))
	var logs bytes.Buffer
	clients := map[string]*Client{
		"key":   f.client(t, apiKeySecrets()),
		"login": f.client(t, loginSecrets()),
	}
	d := newDispatcher(t, clients, &logs)
	for target := range clients {
		_, err := run(d, "viewer", ActionDeviceList, target, "")
		wantCode(t, err, action.CodeUpstreamError)
		noLeak(t, err)
	}
	// A failing login must not leak the password either.
	f.setOverride(nil)
	bad := newSecrets().set(testCredID, "unifi.login", `{"username":"orvo-ro","password":"pw-WRONG-abc"}`)
	d2 := newDispatcher(t, map[string]*Client{"bad": f.client(t, bad)}, &logs)
	_, err := run(d2, "viewer", ActionSiteList, "bad", "")
	noLeak(t, err, "pw-WRONG-abc")

	out := logs.String()
	if out == "" {
		t.Fatal("expected dispatcher log output")
	}
	for _, s := range []string{testAPIKey, testPassword, "pw-WRONG-abc", "sess-", "csrf-", "https://", "127.0.0.1"} {
		if strings.Contains(out, s) {
			t.Errorf("log output leaks %q:\n%s", s, out)
		}
	}
}
