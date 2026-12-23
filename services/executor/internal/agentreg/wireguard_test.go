package agentreg

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

func wgTestKey(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

func wgPeerMap(extra map[string]any) map[string]any {
	m := map[string]any{
		"publicKey": wgTestKey(2), "endpoint": "1.2.3.4:51820", "allowedIps": []string{"10.0.0.2/32"},
		"latestHandshake": 1700000000, "transferRx": 1, "transferTx": 2, "persistentKeepalive": 25,
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func TestWireGuardActionsRegistered(t *testing.T) {
	reg := action.NewRegistry()
	if err := Register(reg, &Service{Registry: &Registry{}, Hub: NewHub()}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{ActionWireGuardInterfaceList, ActionWireGuardPeerList} {
		spec, ok := reg.Lookup(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		if spec.MinRole != action.RoleViewer || spec.Destructive {
			t.Errorf("%s: role=%v destructive=%v", name, spec.MinRole, spec.Destructive)
		}
	}
}

func TestWireGuardParameterChecks(t *testing.T) {
	e := newEnv(t)
	cases := map[string][2]string{
		"peer: missing":    {ActionWireGuardPeerList, `{}`},
		"peer: unknown":    {ActionWireGuardPeerList, `{"interface":"wg0","x":1}`},
		"peer: slash":      {ActionWireGuardPeerList, `{"interface":"wg/0"}`},
		"peer: long":       {ActionWireGuardPeerList, `{"interface":"0123456789abcdef"}`},
		"peer: dotdot":     {ActionWireGuardPeerList, `{"interface":".."}`},
		"peer: dash":       {ActionWireGuardPeerList, `{"interface":"-wg0"}`},
		"peer: space":      {ActionWireGuardPeerList, `{"interface":"wg 0"}`},
		"peer: all":        {ActionWireGuardPeerList, `{"interface":"all"}`},
		"peer: type":       {ActionWireGuardPeerList, `{"interface":1}`},
		"iface: unknown":   {ActionWireGuardInterfaceList, `{"x":1}`},
		"iface: bad name":  {ActionWireGuardInterfaceList, `{"interface":"wg;id"}`},
		"iface: empty":     {ActionWireGuardInterfaceList, `{"interface":""}`},
		"iface: dot":       {ActionWireGuardInterfaceList, `{"interface":"."}`},
		"iface: key field": {ActionWireGuardInterfaceList, `{"privateKey":"x"}`},
	}
	for name, c := range cases {
		if _, err := e.run("viewer", c[0], e.agent, c[1]); action.CodeOf(err) != action.CodeInvalidParams {
			t.Errorf("%s: code = %s", name, action.CodeOf(err))
		}
	}
}

func TestWireGuardEndToEnd(t *testing.T) {
	e := newEnv(t)
	fakeAgent(t, e.c, e.base, func(j Job) (bool, any) {
		switch j.Action {
		case ActionWireGuardInterfaceList:
			return true, map[string]any{"interfaces": []any{map[string]any{
				"name": "wg0", "publicKey": wgTestKey(1), "listenPort": 51820, "fwmark": 0, "peerCount": 1}}}
		case ActionWireGuardPeerList:
			return true, map[string]any{"interface": "wg0", "peers": []any{wgPeerMap(nil)}}
		}
		return false, nil
	})
	got, err := e.run("viewer", ActionWireGuardInterfaceList, e.agent, `{"interface":"wg0"}`)
	if err != nil {
		t.Fatal(err)
	}
	if l, ok := got.(WireGuardInterfaces); !ok || len(l.Interfaces) != 1 || l.Interfaces[0].Name != "wg0" {
		t.Fatalf("interfaces = %#v", got)
	}
	got, err = e.run("viewer", ActionWireGuardPeerList, e.agent, `{"interface":"wg0"}`)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := got.(WireGuardPeers); !ok || len(p.Peers) != 1 || p.Peers[0].Endpoint != "1.2.3.4:51820" {
		t.Fatalf("peers = %#v", got)
	}
}

func TestValidateWireGuardPeersRejects(t *testing.T) {
	marshal := func(peers any, iface string) json.RawMessage {
		b, _ := json.Marshal(map[string]any{"interface": iface, "peers": peers})
		return b
	}
	good := func(extra map[string]any) json.RawMessage { return marshal([]any{wgPeerMap(extra)}, "wg0") }
	v := validateWireGuardPeers("wg0")
	if _, err := v(good(nil)); err != nil {
		t.Fatalf("valid result rejected: %v", err)
	}
	if _, err := v(marshal([]any{}, "wg0")); err != nil {
		t.Errorf("empty peer list rejected: %v", err)
	}
	bad := map[string]json.RawMessage{
		"private key field":  good(map[string]any{"privateKey": wgTestKey(9)}),
		"preshared key":      good(map[string]any{"presharedKey": wgTestKey(9)}),
		"short key":          good(map[string]any{"publicKey": "abc"}),
		"bad base64":         good(map[string]any{"publicKey": strings.Repeat("!", 44)}),
		"bad endpoint":       good(map[string]any{"endpoint": "example.org:1"}),
		"bad cidr":           good(map[string]any{"allowedIps": []string{"10.0.0.0/99"}}),
		"non canonical cidr": good(map[string]any{"allowedIps": []string{"010.0.0.1/24"}}),
		"null cidrs":         good(map[string]any{"allowedIps": nil}),
		"negative handshake": good(map[string]any{"latestHandshake": -1}),
		"huge counter":       good(map[string]any{"transferRx": uint64(1) << 60}),
		"keepalive":          good(map[string]any{"persistentKeepalive": 70000}),
		"float":              good(map[string]any{"transferTx": 1.5}),
		"wrong interface":    marshal([]any{wgPeerMap(nil)}, "wg1"),
		"too many peers":     marshal(make([]any, maxWGPeers+1), "wg0"),
		"garbage":            json.RawMessage(`"x"`),
		"extra top field":    json.RawMessage(`{"interface":"wg0","peers":[],"privateKey":"x"}`),
		"missing peers":      json.RawMessage(`{"interface":"wg0"}`),
		"trailing":           json.RawMessage(`{"interface":"wg0","peers":[]} {}`),
	}
	for name, data := range bad {
		if _, err := v(data); err != ErrInvalidResult {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestValidateWireGuardInterfacesRejects(t *testing.T) {
	iface := func(extra map[string]any) map[string]any {
		m := map[string]any{"name": "wg0", "publicKey": wgTestKey(1), "listenPort": 51820, "fwmark": 0, "peerCount": 1}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	marshal := func(l ...any) json.RawMessage {
		b, _ := json.Marshal(map[string]any{"interfaces": l})
		return b
	}
	if _, err := validateWireGuardInterfaces("")(marshal(iface(nil), iface(map[string]any{"name": "wg1"}))); err != nil {
		t.Fatalf("valid result rejected: %v", err)
	}
	if _, err := validateWireGuardInterfaces("")(marshal(iface(map[string]any{"publicKey": ""}))); err != nil {
		t.Errorf("interface without key rejected: %v", err)
	}
	cases := map[string]struct {
		want string
		data json.RawMessage
	}{
		"private key":    {"", marshal(iface(map[string]any{"privateKey": wgTestKey(9)}))},
		"empty":          {"", marshal()},
		"duplicate":      {"", marshal(iface(nil), iface(nil))},
		"wrong name":     {"wg1", marshal(iface(nil))},
		"two for one":    {"wg0", marshal(iface(nil), iface(map[string]any{"name": "wg1"}))},
		"bad name":       {"", marshal(iface(map[string]any{"name": "wg/0"}))},
		"bad key":        {"", marshal(iface(map[string]any{"publicKey": "zz"}))},
		"port":           {"", marshal(iface(map[string]any{"listenPort": 65536}))},
		"negative peers": {"", marshal(iface(map[string]any{"peerCount": -1}))},
		"extra top":      {"", json.RawMessage(`{"interfaces":[],"x":1}`)},
		"missing":        {"", json.RawMessage(`{}`)},
	}
	for name, c := range cases {
		if _, err := validateWireGuardInterfaces(c.want)(c.data); err != ErrInvalidResult {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
