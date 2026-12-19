package proxmox

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
)

func isPowerAction(name string) bool {
	switch name {
	case ActionGuestStart, ActionGuestShutdown, ActionGuestReboot, ActionGuestStop:
		return true
	}
	return false
}

// setupPower returns a dispatcher with an audit log buffer and a client that
// polls quickly.
func setupPower(t *testing.T) (*action.Dispatcher, *fakeProxmox, *bytes.Buffer) {
	t.Helper()
	f := newFakeProxmox(t)
	c := f.client(t)
	c.pollInterval = 5 * time.Millisecond
	c.pollDeadline = 2 * time.Second
	reg := action.NewRegistry()
	if err := registerClients(reg, map[string]*Client{"lab": c}); err != nil {
		t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	d := action.NewDispatcher(reg, confirm.New(), audit.New(slog.New(slog.NewJSONHandler(logs, nil))))
	return d, f, logs
}

func powerClient(t *testing.T, f *fakeProxmox) *Client {
	t.Helper()
	c := f.client(t)
	c.pollInterval = 5 * time.Millisecond
	c.pollDeadline = 2 * time.Second
	return c
}

func issueToken(t *testing.T, d *action.Dispatcher, act, target, params string) string {
	t.Helper()
	body := `{"user":"u1","role":"operator","action":"` + act + `","target":"` + target + `","params":` + params + `}`
	c, err := d.HandleConfirmation(context.Background(), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return c.Token
}

func runWithToken(d *action.Dispatcher, role, act, target, params, token string) (any, error) {
	env := action.Envelope{User: "u1", Role: role, Action: act, Target: target, ConfirmationToken: token, Params: json.RawMessage(params)}
	return d.Execute(context.Background(), env)
}

type guestRef struct {
	node, typ string
	vmid      int64
	status    string // GET path of the status fixture
	stopped   string // fixture file for the stopped state
}

var guests = []guestRef{
	{"pve1", TypeQEMU, 100, qemu100Status, "guest_status_stopped.json"},
	{"pve2", TypeLXC, 200, lxc200Status, "guest_status_lxc_stopped.json"},
}

func TestGuestPowerSuccessPerVerb(t *testing.T) {
	for _, g := range guests {
		for _, verb := range []string{verbStart, verbShutdown, verbReboot, verbStop} {
			f := newFakeProxmox(t)
			if verb == verbStart {
				f.setFixture(g.status, g.stopped)
			}
			c := powerClient(t, f)
			res, err := c.GuestPower(context.Background(), g.node, g.typ, g.vmid, verb)
			if err != nil {
				t.Fatalf("%s %s: %v", g.typ, verb, err)
			}
			want := GuestPowerResult{VMID: g.vmid, Node: g.node, Type: g.typ, Action: verb, Status: PowerCompleted,
				UPID: "UPID:pve1:000A1B2C:0123ABCD:67A1B2C3:qmstart:100:orvo@pve!power:"}
			if res != want {
				t.Errorf("%s %s: got %+v", g.typ, verb, res)
			}
			posts := f.posts()
			wantPost := "POST /api2/json/nodes/" + g.node + "/" + g.typ + "/" + itoa(g.vmid) + "/status/" + verb
			if len(posts) != 1 || posts[0] != wantPost {
				t.Errorf("%s %s: posts = %v, want %s", g.typ, verb, posts, wantPost)
			}
			for i, a := range f.authHeaders() {
				if a != "PVEAPIToken="+testSecret {
					t.Errorf("request %d: unexpected Authorization header", i)
				}
			}
		}
	}
}

func itoa(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestGuestPowerTaskFailure(t *testing.T) {
	f := newFakeProxmox(t)
	f.setFixture(qemu100Status, "guest_status_stopped.json")
	f.setFixture(taskStatusPath, "task_status_failed.json")
	_, err := powerClient(t, f).GuestPower(context.Background(), "pve1", TypeQEMU, 100, verbStart)
	ae := wantCode(t, err, action.CodeUpstreamError)
	if !strings.Contains(ae.Reason, "start failed") || !strings.Contains(ae.Reason, "UPID:") {
		t.Errorf("reason = %q", ae.Reason)
	}
	noSecret(t, "reason", ae.Reason)
	if n := len(f.posts()); n != 1 {
		t.Errorf("posts = %d", n)
	}
}

func TestGuestPowerPollsUntilStopped(t *testing.T) {
	f := newFakeProxmox(t)
	var polls atomic.Int32
	running, ok := fixture(t, "task_status_running.json"), fixture(t, "task_status_ok.json")
	f.setHandler(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			_, _ = w.Write(fixture(t, "power_task_upid.json"))
		case strings.HasSuffix(r.URL.Path, "/status/current"):
			_, _ = w.Write(fixture(t, "guest_status_qemu.json"))
		case polls.Add(1) < 3:
			_, _ = w.Write(running)
		default:
			_, _ = w.Write(ok)
		}
	})
	res, err := powerClient(t, f).GuestPower(context.Background(), "pve1", TypeQEMU, 100, verbReboot)
	if err != nil || res.Status != PowerCompleted {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if polls.Load() != 3 {
		t.Errorf("polls = %d, want 3", polls.Load())
	}
}

func TestGuestPowerTaskTimeoutNoRetry(t *testing.T) {
	f := newFakeProxmox(t)
	f.setFixture(taskStatusPath, "task_status_running.json")
	c := powerClient(t, f)
	c.pollDeadline = 60 * time.Millisecond
	_, err := c.GuestPower(context.Background(), "pve1", TypeQEMU, 100, verbShutdown)
	ae := wantCode(t, err, action.CodeUpstreamTimeout)
	if !strings.Contains(ae.Reason, "UPID:pve1:000A1B2C") {
		t.Errorf("reason does not name the UPID: %q", ae.Reason)
	}
	if n := len(f.posts()); n != 1 {
		t.Errorf("posts = %d, want exactly 1 (no retry)", n)
	}
}

func TestGuestPowerMissingPrivilege(t *testing.T) {
	f := newFakeProxmox(t)
	f.setHandler(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"data":null}`))
			return
		}
		_, _ = w.Write(fixture(t, "guest_status_qemu.json"))
	})
	_, err := powerClient(t, f).GuestPower(context.Background(), "pve1", TypeQEMU, 100, verbStop)
	ae := wantCode(t, err, action.CodeUpstreamError)
	if !strings.Contains(ae.Reason, "VM.PowerMgmt") {
		t.Errorf("reason = %q", ae.Reason)
	}
	noSecret(t, "reason", ae.Reason)
}

func TestGuestPowerAlreadyInTargetState(t *testing.T) {
	cases := []struct {
		g       guestRef
		verb    string
		stopped bool
	}{
		{guests[0], verbStart, false},
		{guests[1], verbStart, false},
		{guests[0], verbShutdown, true},
		{guests[0], verbStop, true},
		{guests[1], verbShutdown, true},
		{guests[1], verbStop, true},
	}
	for _, tc := range cases {
		f := newFakeProxmox(t)
		if tc.stopped {
			f.setFixture(tc.g.status, tc.g.stopped)
		}
		res, err := powerClient(t, f).GuestPower(context.Background(), tc.g.node, tc.g.typ, tc.g.vmid, tc.verb)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.g.typ, tc.verb, err)
		}
		if res.Status != PowerAlready || res.UPID != "" {
			t.Errorf("%s %s: %+v", tc.g.typ, tc.verb, res)
		}
		if n := len(f.posts()); n != 0 {
			t.Errorf("%s %s: %d POSTs for an idempotent call", tc.g.typ, tc.verb, n)
		}
	}
}

func TestGuestPowerRaceAlreadyRunning(t *testing.T) {
	f := newFakeProxmox(t)
	var statusReads atomic.Int32
	f.setHandler(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"data":null,"message":"VM 100 already running"}`))
		case statusReads.Add(1) == 1:
			_, _ = w.Write(fixture(t, "guest_status_stopped.json"))
		default:
			_, _ = w.Write(fixture(t, "guest_status_qemu.json"))
		}
	})
	res, err := powerClient(t, f).GuestPower(context.Background(), "pve1", TypeQEMU, 100, verbStart)
	if err != nil || res.Status != PowerAlready {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

func TestGuestPowerRejectsInvalidInput(t *testing.T) {
	f := newFakeProxmox(t)
	c := powerClient(t, f)
	bad := []struct {
		node, typ string
		vmid      int64
		verb      string
	}{
		{"pve1", TypeQEMU, 99, verbStart},
		{"pve1", TypeQEMU, 1000000000, verbStart},
		{"../etc", TypeQEMU, 100, verbStart},
		{"pve1/x", TypeQEMU, 100, verbStart},
		{"", TypeQEMU, 100, verbStart},
		{"pve1", "storage", 100, verbStart},
		{"pve1", TypeQEMU, 100, "destroy"},
		{"pve1", TypeQEMU, 100, "../status/current"},
	}
	for _, b := range bad {
		_, err := c.GuestPower(context.Background(), b.node, b.typ, b.vmid, b.verb)
		wantCode(t, err, action.CodeInvalidParams)
		_, err = c.post(context.Background(), b.node, b.typ, b.vmid, b.verb)
		wantCode(t, err, action.CodeInvalidParams)
	}
	if n := len(f.seen()); n != 0 {
		t.Errorf("%d requests reached the fake", n)
	}
}

func TestGuestPowerRejectsBadUPID(t *testing.T) {
	for _, body := range []string{`{"data":"../../x"}`, `{"data":"UPID:pve1:zz:zz:zz:qmstart:100:u@pve:"}`, `{"data":{"a":1}}`} {
		f := newFakeProxmox(t)
		f.setHandler(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				_, _ = w.Write([]byte(body))
				return
			}
			_, _ = w.Write(fixture(t, "guest_status_stopped.json"))
		})
		_, err := powerClient(t, f).GuestPower(context.Background(), "pve1", TypeQEMU, 100, verbStart)
		wantCode(t, err, action.CodeUpstreamError)
		for _, r := range f.seen() {
			if strings.Contains(r, "/tasks/") {
				t.Errorf("body %s: unexpected task request %q", body, r)
			}
		}
	}
}

func TestPowerActionsNeedConfirmation(t *testing.T) {
	d, f, _ := setupPower(t)
	params := `{"node":"pve1","vmid":100,"type":"qemu"}`
	for _, act := range []string{ActionGuestShutdown, ActionGuestReboot, ActionGuestStop} {
		_, err := run(d, "operator", act, "lab", params)
		wantCode(t, err, action.CodeConfirmationRequired)

		// Tokens bound to other parameters, another target or another action.
		otherAct := ActionGuestShutdown
		if act == ActionGuestShutdown {
			otherAct = ActionGuestStop
		}
		for _, other := range []struct{ act, target, params string }{
			{act, "lab", `{"node":"pve1","vmid":101,"type":"qemu"}`},
			{act, "lab", `{"node":"pve2","vmid":100,"type":"qemu"}`},
			{act, "lab", `{"node":"pve1","vmid":100,"type":"lxc"}`},
			{act, "other", params},
			{otherAct, "lab", params},
		} {
			tok := issueToken(t, d, other.act, other.target, other.params)
			_, err = runWithToken(d, "operator", act, "lab", params, tok)
			wantCode(t, err, action.CodeConfirmationInvalid)
		}
	}
	if n := len(f.seen()); n != 0 {
		t.Fatalf("%d requests reached Proxmox without a valid token: %v", n, f.seen())
	}

	// A matching token works once.
	tok := issueToken(t, d, ActionGuestStop, "lab", params)
	if _, err := runWithToken(d, "operator", ActionGuestStop, "lab", params, tok); err != nil {
		t.Fatal(err)
	}
	_, err := runWithToken(d, "operator", ActionGuestStop, "lab", params, tok)
	wantCode(t, err, action.CodeConfirmationInvalid)
	if n := len(f.posts()); n != 1 {
		t.Errorf("posts = %d", n)
	}
}

func TestStartNeedsNoTokenAndViewerIsRejected(t *testing.T) {
	d, f, _ := setupPower(t)
	f.setFixture(qemu100Status, "guest_status_stopped.json")
	params := `{"node":"pve1","vmid":100,"type":"qemu"}`
	for _, act := range []string{ActionGuestStart, ActionGuestShutdown, ActionGuestReboot, ActionGuestStop} {
		_, err := run(d, "viewer", act, "lab", params)
		wantCode(t, err, action.CodeForbidden)
	}
	if n := len(f.seen()); n != 0 {
		t.Fatalf("viewer reached Proxmox: %v", f.seen())
	}
	res, err := run(d, "operator", ActionGuestStart, "lab", params)
	if err != nil {
		t.Fatal(err)
	}
	if r := res.(GuestPowerResult); r.Status != PowerCompleted || r.Action != verbStart {
		t.Errorf("res = %+v", r)
	}
}

func TestPowerSchemaRejections(t *testing.T) {
	d, f, _ := setupPower(t)
	for _, params := range []string{
		`{"node":"pve1","vmid":99,"type":"qemu"}`,
		`{"node":"../x","vmid":100,"type":"qemu"}`,
		`{"node":"pve1","vmid":100}`,
		`{"vmid":100,"type":"qemu"}`,
		`{"node":"pve1","vmid":100,"type":"qemu","verb":"destroy"}`,
	} {
		_, err := run(d, "operator", ActionGuestStart, "lab", params)
		wantCode(t, err, action.CodeInvalidParams)
	}
	if n := len(f.seen()); n != 0 {
		t.Errorf("%d requests reached the fake", n)
	}
}

func TestPowerAudit(t *testing.T) {
	d, f, logs := setupPower(t)
	params := `{"node":"pve1","vmid":100,"type":"qemu"}`

	// Success with confirmation.
	tok := issueToken(t, d, ActionGuestReboot, "lab", params)
	if _, err := runWithToken(d, "operator", ActionGuestReboot, "lab", params, tok); err != nil {
		t.Fatal(err)
	}
	// Idempotent call.
	if _, err := run(d, "operator", ActionGuestStart, "lab", params); err != nil {
		t.Fatal(err)
	}
	// Denied (no token) and denied (role).
	_, _ = run(d, "operator", ActionGuestStop, "lab", params)
	_, _ = run(d, "viewer", ActionGuestStart, "lab", params)
	// Task failure.
	f.setFixture(taskStatusPath, "task_status_failed.json")
	tok = issueToken(t, d, ActionGuestStop, "lab", params)
	_, err := runWithToken(d, "operator", ActionGuestStop, "lab", params, tok)
	wantCode(t, err, action.CodeUpstreamError)

	var entries []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if m["event"] == audit.EventAction {
			entries = append(entries, m)
		}
	}
	if len(entries) != 5 {
		t.Fatalf("%d action entries, want 5:\n%s", len(entries), logs)
	}
	type want struct {
		act, outcome string
		destructive  bool
		result       string
	}
	wants := []want{
		{ActionGuestReboot, "ok", true, PowerCompleted},
		{ActionGuestStart, "ok", false, PowerAlready},
		{ActionGuestStop, "denied", true, ""},
		{ActionGuestStart, "denied", false, ""},
		{ActionGuestStop, "error", true, ""},
	}
	for i, w := range wants {
		e := entries[i]
		if e["action"] != w.act || e["outcome"] != w.outcome || e["destructive"] != w.destructive || e["target"] != "lab" {
			t.Errorf("entry %d = %v, want %+v", i, e, w)
		}
		details, _ := e["details"].(map[string]any)
		if w.result != "" {
			if details["result"] != w.result || details["node"] != "pve1" || details["type"] != "qemu" || details["vmid"] != "100" {
				t.Errorf("entry %d details = %v", i, details)
			}
		}
	}
	noSecret(t, "audit log", logs.String())
}

func TestPowerErrorsDoNotLeakSecret(t *testing.T) {
	d, f, logs := setupPower(t)
	f.setHandler(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"` + testSecret + `"}`))
	})
	params := `{"node":"pve1","vmid":100,"type":"qemu"}`
	_, err := run(d, "operator", ActionGuestStart, "lab", params)
	if err == nil {
		t.Fatal("expected an error")
	}
	noSecret(t, "error", err.Error())
	noSecret(t, "audit log", logs.String())
}

// MethodPost may appear exactly once in the package, inside the body of
// Client.post in client.go.
func TestSourceMethodPostOnlyInPost(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	banned := []string{"MethodPut", "MethodDelete", "MethodPatch", "http.Post", ".Post(", ".PostForm(", `"POST"`, `"PUT"`, `"DELETE"`, `"PATCH"`}
	total := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		src := string(data)
		for _, b := range banned {
			if strings.Contains(src, b) {
				t.Errorf("%s contains %s", name, b)
			}
		}
		n := strings.Count(src, "MethodPost")
		total += n
		if n > 0 && name != "client.go" {
			t.Errorf("%s uses MethodPost", name)
		}
		if name == "client.go" {
			start := strings.Index(src, "func (c *Client) post(")
			end := strings.Index(src, "func (c *Client) send(")
			if start < 0 || end < start {
				t.Fatal("post/send not found in client.go")
			}
			if strings.Count(src[start:end], "MethodPost") != 1 {
				t.Error("MethodPost must appear exactly once, inside post")
			}
		}
	}
	if total != 1 {
		t.Errorf("MethodPost found %d times, want 1", total)
	}
}
