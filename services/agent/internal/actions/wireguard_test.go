package actions

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

// wgFake returns a fresh copy of out on every call (the service wipes what it
// is given) and counts calls.
type wgFake struct {
	mu    sync.Mutex
	out   []byte
	calls [][]string
}

func (f *wgFake) Run(_ context.Context, args []string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string(nil), args...))
	return append([]byte(nil), f.out...), nil
}

func (f *wgFake) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func wgKey(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

func wgDump(priv, psk string) []byte {
	return []byte(strings.Join([]string{priv, wgKey(1), "51820", "off"}, "\t") + "\n" +
		strings.Join([]string{wgKey(2), psk, "1.2.3.4:5", "10.0.0.2/32", "1", "2", "3", "25"}, "\t") + "\n")
}

func newWgRegistry(t *testing.T, r *wgFake, allow ...string) *Registry {
	t.Helper()
	reg, err := New(Options{WireGuard: r, WireGuardInterfaces: allow, Runner: &fakeRunner{}, ServiceTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func TestWireGuardActions(t *testing.T) {
	priv, psk := wgKey(0xAA), wgKey(0xBB)
	r := &wgFake{out: wgDump(priv, psk)}
	reg := newWgRegistry(t, r)

	res := reg.Execute(context.Background(), ActionWireGuardInterfaceList, json.RawMessage(`{"interface":"wg0"}`))
	if !res.OK || !strings.Contains(string(res.Data), `"peerCount":1`) {
		t.Fatalf("interface.list: %+v", res)
	}
	res2 := reg.Execute(context.Background(), ActionWireGuardPeerList, json.RawMessage(`{"interface":"wg0"}`))
	if !res2.OK || !strings.Contains(string(res2.Data), `"allowedIps":["10.0.0.2/32"]`) {
		t.Fatalf("peer.list: %+v", res2)
	}
	for _, d := range [][]byte{res.Data, res2.Data} {
		if strings.Contains(string(d), priv) || strings.Contains(string(d), psk) {
			t.Error("result contains key material")
		}
	}
	if got := strings.Join(r.calls[0], " "); got != "show wg0 dump" {
		t.Errorf("args = %q", got)
	}
}

func TestWireGuardRejectsWithoutProcessStart(t *testing.T) {
	r := &wgFake{out: wgDump(wgKey(1), wgKey(2))}
	reg := newWgRegistry(t, r, "wg0")
	cases := []struct{ action, params string }{
		{ActionWireGuardPeerList, `{}`},
		{ActionWireGuardPeerList, ``},
		{ActionWireGuardPeerList, `{"interface":"wg0","extra":1}`},
		{ActionWireGuardPeerList, `{"interface":1}`},
		{ActionWireGuardPeerList, `{"interface":"../etc"}`},
		{ActionWireGuardPeerList, `{"interface":"-wg0"}`},
		{ActionWireGuardPeerList, `{"interface":"wg1"}`},
		{ActionWireGuardPeerList, `{"interface":"wg0"} {}`},
		{ActionWireGuardInterfaceList, `{"interface":""}`},
		{ActionWireGuardInterfaceList, `{"interface":"wg 0"}`},
		{ActionWireGuardInterfaceList, `{"iface":"wg0"}`},
		{ActionWireGuardInterfaceList, `{"interface":"wg0","extra":true}`},
		{ActionWireGuardInterfaceList, `[]`},
	}
	for _, c := range cases {
		if res := reg.Execute(context.Background(), c.action, json.RawMessage(c.params)); res.OK || res.Error == "" {
			t.Errorf("%s %s accepted: %+v", c.action, c.params, res)
		}
	}
	if r.callCount() != 0 {
		t.Errorf("runner called %d times", r.callCount())
	}
}

func TestWireGuardInterfaceListAll(t *testing.T) {
	r := &wgFake{out: wgDump(wgKey(1), wgKey(2))}
	reg := newWgRegistry(t, r, "wg1", "wg0")
	for _, p := range []string{``, `null`, `{}`} {
		res := reg.Execute(context.Background(), ActionWireGuardInterfaceList, json.RawMessage(p))
		if !res.OK || !strings.Contains(string(res.Data), `"name":"wg0"`) || !strings.Contains(string(res.Data), `"name":"wg1"`) {
			t.Errorf("%q: %+v", p, res)
		}
	}
	// No allowlist and no name: nothing to enumerate.
	empty := newWgRegistry(t, &wgFake{})
	if res := empty.Execute(context.Background(), ActionWireGuardInterfaceList, nil); res.OK {
		t.Error("accepted without allowlist and name")
	}
}

func TestWireGuardBrokenDumpIsGeneric(t *testing.T) {
	priv := wgKey(0xCC)
	r := &wgFake{out: []byte(priv + "\tnot-a-key\t1\toff\n")}
	reg := newWgRegistry(t, r)
	res := reg.Execute(context.Background(), ActionWireGuardPeerList, json.RawMessage(`{"interface":"wg0"}`))
	if res.OK || res.Error != "wg failed" && res.Error != "action failed" || strings.Contains(res.Error, priv) {
		t.Errorf("res = %+v", res)
	}
}

func TestNewRejectsInvalidWireGuardAllowlist(t *testing.T) {
	if _, err := New(Options{WireGuardInterfaces: []string{"wg/0"}, Runner: &fakeRunner{}}); err == nil {
		t.Error("accepted")
	}
}
