package proxmox

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
)

func setup(t *testing.T) (*action.Dispatcher, *action.Registry, *fakeProxmox) {
	t.Helper()
	f := newFakeProxmox(t)
	reg := action.NewRegistry()
	if err := registerClients(reg, map[string]*Client{"lab": f.client(t)}); err != nil {
		t.Fatal(err)
	}
	return action.NewDispatcher(reg, confirm.New(), nil), reg, f
}

func run(d *action.Dispatcher, role, act, target, params string) (any, error) {
	env := action.Envelope{User: "u1", Role: role, Action: act, Target: target}
	if params != "" {
		env.Params = json.RawMessage(params)
	}
	return d.Execute(context.Background(), env)
}

func TestClusterStatus(t *testing.T) {
	d, _, _ := setup(t)
	res, err := run(d, "viewer", ActionClusterStatus, "lab", "")
	if err != nil {
		t.Fatal(err)
	}
	want := ClusterStatus{Name: "homelab", Clustered: true, Quorate: true, Nodes: []ClusterNode{
		{Name: "pve1", Online: true, Local: true},
		{Name: "pve2", Online: true},
		{Name: "pve3"},
	}}
	if !reflect.DeepEqual(res, want) {
		t.Fatalf("got %+v\nwant %+v", res, want)
	}
}

func TestClusterStatusStandaloneAndNoQuorum(t *testing.T) {
	d, _, f := setup(t)
	f.setHandler(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"type":"node","name":"solo","online":1,"local":1}]}`))
	})
	res, err := run(d, "viewer", ActionClusterStatus, "lab", "")
	if err != nil {
		t.Fatal(err)
	}
	cs := res.(ClusterStatus)
	if cs.Clustered || cs.Name != "" || len(cs.Nodes) != 1 {
		t.Errorf("standalone: %+v", cs)
	}
	f.setHandler(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"type":"cluster","name":"c","quorate":0},{"type":"node","name":"a","online":0}]}`))
	})
	res, err = run(d, "viewer", ActionClusterStatus, "lab", "")
	if err != nil {
		t.Fatal(err)
	}
	if cs := res.(ClusterStatus); !cs.Clustered || cs.Quorate || cs.Nodes[0].Online {
		t.Errorf("no quorum: %+v", cs)
	}
}

func TestNodeList(t *testing.T) {
	d, _, _ := setup(t)
	res, err := run(d, "viewer", ActionNodeList, "lab", "")
	if err != nil {
		t.Fatal(err)
	}
	nodes := res.(NodeList).Nodes
	if len(nodes) != 3 || nodes[0].Name != "pve1" || nodes[1].Name != "pve2" || nodes[2].Name != "pve3" {
		t.Fatalf("nodes = %+v", nodes)
	}
	want := NodeSummary{Name: "pve1", Status: "online", CPU: 0.1, MaxCPU: 16, Mem: 8589934592, MaxMem: 68719476736, UptimeSeconds: 1728000}
	if nodes[0] != want {
		t.Errorf("pve1 = %+v", nodes[0])
	}
	if nodes[2] != (NodeSummary{Name: "pve3", Status: "offline"}) {
		t.Errorf("offline node = %+v", nodes[2])
	}
}

func vmids(g GuestList) []int64 {
	var out []int64
	for _, x := range g.Guests {
		out = append(out, x.VMID)
	}
	return out
}

func TestGuestListMergesAndSorts(t *testing.T) {
	d, _, f := setup(t)
	res, err := run(d, "viewer", ActionGuestList, "lab", "")
	if err != nil {
		t.Fatal(err)
	}
	list := res.(GuestList)
	if got := vmids(list); !reflect.DeepEqual(got, []int64{100, 101, 200, 9000}) {
		t.Fatalf("vmids = %v", got)
	}
	web := list.Guests[0]
	want := GuestSummary{VMID: 100, Name: "web", Node: "pve1", Type: "qemu", Status: "running", CPU: 0.05, Mem: 2147483648, MaxMem: 4294967296, UptimeSeconds: 7200}
	if web != want {
		t.Errorf("web = %+v", web)
	}
	if list.Guests[2].Type != "lxc" || !list.Guests[3].Template || list.Guests[1].Status != "stopped" {
		t.Errorf("guests = %+v", list.Guests)
	}
	if reqs := f.seen(); len(reqs) != 1 || reqs[0] != "GET /api2/json/cluster/resources?type=vm" {
		t.Errorf("requests = %v", reqs)
	}
}

func TestGuestListFilters(t *testing.T) {
	d, _, _ := setup(t)
	for params, want := range map[string][]int64{
		`{"type":"qemu"}`:               {100, 101, 9000},
		`{"type":"lxc"}`:                {200},
		`{"type":"all"}`:                {100, 101, 200, 9000},
		`{"node":"pve1"}`:               {100, 101},
		`{"type":"qemu","node":"pve2"}`: {9000},
		`{"type":"lxc","node":"pve1"}`:  nil,
	} {
		res, err := run(d, "viewer", ActionGuestList, "lab", params)
		if err != nil {
			t.Fatalf("%s: %v", params, err)
		}
		got := vmids(res.(GuestList))
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: vmids = %v, want %v", params, got, want)
		}
	}
}

func TestGuestStatus(t *testing.T) {
	d, _, f := setup(t)
	res, err := run(d, "viewer", ActionGuestStatus, "lab", `{"node":"pve1","vmid":100,"type":"qemu"}`)
	if err != nil {
		t.Fatal(err)
	}
	want := GuestStatus{VMID: 100, Name: "web", Node: "pve1", Type: "qemu", Status: "running", CPU: 0.05, CPUs: 4, Mem: 2147483648, MaxMem: 4294967296, UptimeSeconds: 7200}
	if res.(GuestStatus) != want {
		t.Errorf("qemu = %+v", res)
	}
	res, err = run(d, "viewer", ActionGuestStatus, "lab", `{"node":"pve2","vmid":200,"type":"lxc"}`)
	if err != nil {
		t.Fatal(err)
	}
	want = GuestStatus{VMID: 200, Name: "dns", Node: "pve2", Type: "lxc", Status: "running", CPU: 0.002, CPUs: 1, Mem: 134217728, MaxMem: 536870912, UptimeSeconds: 3600}
	if res.(GuestStatus) != want {
		t.Errorf("lxc = %+v", res)
	}
	reqs := f.seen()
	if len(reqs) != 2 || reqs[0] != "GET /api2/json/nodes/pve1/qemu/100/status/current" {
		t.Errorf("requests = %v", reqs)
	}
}

func TestGuestStatusUnknownGuestIsNotFound(t *testing.T) {
	d, _, _ := setup(t)
	_, err := run(d, "viewer", ActionGuestStatus, "lab", `{"node":"pve1","vmid":4242,"type":"qemu"}`)
	wantCode(t, err, action.CodeNotFound)
}

func TestSchemaRejections(t *testing.T) {
	d, _, f := setup(t)
	bad := []struct{ act, params string }{
		{ActionGuestStatus, `{"node":"pve1","vmid":0,"type":"qemu"}`},
		{ActionGuestStatus, `{"node":"pve1","vmid":99,"type":"qemu"}`},
		{ActionGuestStatus, `{"node":"pve1","vmid":1000000000,"type":"qemu"}`},
		{ActionGuestStatus, `{"node":"../etc","vmid":100,"type":"qemu"}`},
		{ActionGuestStatus, `{"node":"pve1/qemu","vmid":100,"type":"qemu"}`},
		{ActionGuestStatus, `{"node":"pve1?x=1","vmid":100,"type":"qemu"}`},
		{ActionGuestStatus, `{"node":"pve1","vmid":100,"type":"storage"}`},
		{ActionGuestStatus, `{"node":"pve1","vmid":100}`},
		{ActionGuestStatus, `{"vmid":100,"type":"qemu"}`},
		{ActionGuestStatus, `{"node":"pve1","vmid":"100","type":"qemu"}`},
		{ActionGuestStatus, `{"node":"pve1","vmid":100,"type":"qemu","path":"/x"}`},
		{ActionGuestList, `{"type":"disk"}`},
		{ActionGuestList, `{"node":"a b"}`},
		{ActionGuestList, `{"extra":1}`},
		{ActionClusterStatus, `{"x":1}`},
		{ActionNodeList, `{"x":1}`},
	}
	for _, tc := range bad {
		_, err := run(d, "viewer", tc.act, "lab", tc.params)
		wantCode(t, err, action.CodeInvalidParams)
	}
	if n := len(f.seen()); n != 0 {
		t.Errorf("%d requests reached the fake for invalid params", n)
	}
}

func TestUnknownClusterIsNotFound(t *testing.T) {
	d, reg, _ := setup(t)
	for _, name := range reg.Names() {
		params := ""
		if strings.HasPrefix(name, "proxmox.guest.") && name != ActionGuestList {
			params = `{"node":"pve1","vmid":100,"type":"qemu"}`
		}
		if name == ActionGuestShutdown || name == ActionGuestReboot || name == ActionGuestStop {
			// Destructive actions are stopped by the confirmation check
			// before the handler resolves the cluster.
			_, err := run(d, "operator", name, "nope", params)
			wantCode(t, err, action.CodeConfirmationRequired)
			continue
		}
		_, err := run(d, "operator", name, "nope", params)
		wantCode(t, err, action.CodeNotFound)
	}
}

func TestRegistrationProperties(t *testing.T) {
	_, reg, _ := setup(t)
	want := []string{ActionClusterStatus, ActionGuestList, ActionGuestReboot, ActionGuestShutdown, ActionGuestStart, ActionGuestStatus, ActionGuestStop, ActionNodeList}
	if got := reg.Names(); !reflect.DeepEqual(got, want) {
		t.Fatalf("actions = %v, want %v", got, want)
	}
	for _, name := range want {
		s, _ := reg.Lookup(name)
		if isPowerAction(name) {
			wantDestructive := name != ActionGuestStart
			if s.MinRole != action.RoleOperator || s.Destructive != wantDestructive {
				t.Errorf("%s: role %q destructive %v", name, s.MinRole, s.Destructive)
			}
			continue
		}
		if s.MinRole != action.RoleViewer || s.Destructive {
			t.Errorf("%s: role %q destructive %v", name, s.MinRole, s.Destructive)
		}
	}
}

func TestOnlyGETRequests(t *testing.T) {
	d, reg, f := setup(t)
	for _, name := range reg.Names() {
		if isPowerAction(name) {
			continue // covered by power_test.go
		}
		params := ""
		if name == ActionGuestStatus {
			params = `{"node":"pve1","vmid":100,"type":"qemu"}`
		}
		if _, err := run(d, "viewer", name, "lab", params); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	reqs := f.seen()
	if len(reqs) != 4 {
		t.Fatalf("requests = %v", reqs)
	}
	for _, r := range reqs {
		if !strings.HasPrefix(r, "GET ") {
			t.Errorf("non-GET request: %s", r)
		}
	}
}

func TestRegisterFailsWithoutVaultEntry(t *testing.T) {
	f := newFakeProxmox(t)
	secrets := newFakeSecrets(testSecret)
	secrets.metas = nil
	err := Register(action.NewRegistry(), []Cluster{f.caCluster(t)}, secrets)
	if err == nil {
		t.Fatal("registration without vault entry succeeded")
	}
	noSecret(t, "error", err.Error())
	if err := Register(action.NewRegistry(), []Cluster{f.caCluster(t)}, newFakeSecrets(testSecret)); err != nil {
		t.Fatal(err)
	}
}
