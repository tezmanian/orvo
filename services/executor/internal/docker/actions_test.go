package docker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
)

func newDispatcher(t *testing.T, clients map[string]*Client) (*action.Dispatcher, *action.Registry) {
	t.Helper()
	reg := action.NewRegistry()
	if err := registerClients(reg, clients); err != nil {
		t.Fatal(err)
	}
	return action.NewDispatcher(reg, confirm.New(), nil), reg
}

func run(d *action.Dispatcher, role, act, target, params string) (any, error) {
	env := action.Envelope{User: "u1", Role: role, Action: act, Target: target}
	if params != "" {
		env.Params = json.RawMessage(params)
	}
	return d.Execute(context.Background(), env)
}

func wantCode(t *testing.T, err error, code action.Code) *action.Error {
	t.Helper()
	if err == nil || action.CodeOf(err) != code {
		t.Fatalf("err = %v, want code %s", err, code)
	}
	var ae *action.Error
	if !errors.As(err, &ae) {
		t.Fatalf("not an action.Error: %v", err)
	}
	return ae
}

func setup(t *testing.T) (*action.Dispatcher, *fakeDocker) {
	t.Helper()
	f := newFakeDocker(t)
	d, _ := newDispatcher(t, map[string]*Client{"local": f.client(t)})
	return d, f
}

func TestHostInfo(t *testing.T) {
	d, _ := setup(t)
	res, err := run(d, "viewer", ActionHostInfo, "local", "")
	if err != nil {
		t.Fatal(err)
	}
	got := res.(HostInfo)
	want := HostInfo{
		Name: "nas", ServerVersion: "27.0.1", APIVersion: "1.46", OS: "Debian GNU/Linux 12 (bookworm)",
		OSType: "linux", Architecture: "x86_64", KernelVersion: "6.1.0-18-amd64", CPUs: 8, MemoryBytes: 16777216000,
		Containers: ContainerCounts{Total: 3, Running: 2, Paused: 0, Stopped: 1}, Images: 5,
	}
	if got != want {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestContainerList(t *testing.T) {
	d, f := setup(t)
	res, err := run(d, "viewer", ActionContainerList, "local", `{"all":true}`)
	if err != nil {
		t.Fatal(err)
	}
	list := res.(ContainerList)
	if len(list.Containers) != 2 {
		t.Fatalf("containers = %d", len(list.Containers))
	}
	web := list.Containers[0]
	if web.ID != "aaa111" || web.Name != "web" || web.Image != "nginx:1.27" || web.State != "running" ||
		web.Status != "Up 2 hours" || web.Created.Unix() != 1700000000 || web.Labels["app"] != "web" {
		t.Fatalf("unexpected summary %+v", web)
	}
	if len(web.Ports) != 1 || web.Ports[0] != (Port{IP: "0.0.0.0", PrivatePort: 80, PublicPort: 8080, Type: "tcp"}) {
		t.Fatalf("ports = %+v", web.Ports)
	}
	if db := list.Containers[1]; db.Name != "db" || db.Labels == nil || len(db.Ports) != 0 {
		t.Fatalf("unexpected summary %+v", db)
	}
	if _, err := run(d, "viewer", ActionContainerList, "local", ""); err != nil {
		t.Fatal(err)
	}
	_, reqs := f.seen()
	if len(reqs) != 2 || reqs[0] != "GET /v1.41/containers/json?all=1" || reqs[1] != "GET /v1.41/containers/json" {
		t.Fatalf("requests = %v", reqs)
	}
}

func TestContainerInspectMapsWithoutSecrets(t *testing.T) {
	d, f := setup(t)
	res, err := run(d, "viewer", ActionContainerInspect, "local", `{"id":"aaa111"}`)
	if err != nil {
		t.Fatal(err)
	}
	got := res.(ContainerDetail)
	if got.ID != "aaa111" || got.Name != "web" || got.Image != "nginx:1.27" ||
		got.Created.Format("2006-01-02T15:04:05Z") != "2023-11-14T22:13:20Z" {
		t.Fatalf("unexpected detail %+v", got)
	}
	if !got.State.Running || got.State.Health != "healthy" || got.State.StartedAt == nil || got.State.FinishedAt != nil {
		t.Fatalf("state = %+v", got.State)
	}
	if got.RestartPolicy.Name != "unless-stopped" {
		t.Fatalf("restart policy = %+v", got.RestartPolicy)
	}
	wantPorts := []Port{{PrivatePort: 443, Type: "tcp"}, {IP: "0.0.0.0", PrivatePort: 80, PublicPort: 8080, Type: "tcp"}}
	if len(got.Ports) != 2 || got.Ports[0] != wantPorts[0] || got.Ports[1] != wantPorts[1] {
		t.Fatalf("ports = %+v", got.Ports)
	}
	if len(got.Mounts) != 1 || got.Mounts[0].Source != "/srv/web" || got.Mounts[0].ReadWrite {
		t.Fatalf("mounts = %+v", got.Mounts)
	}
	if len(got.Networks) != 1 || got.Networks[0].Name != "bridge" || got.Networks[0].IPAddress != "172.17.0.2" {
		t.Fatalf("networks = %+v", got.Networks)
	}
	out, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"hunter2", "supersecretcmd", "entry-secret", "SECRET_TOKEN", "Env", "Cmd", "Entrypoint"} {
		if strings.Contains(string(out), secret) {
			t.Errorf("DTO leaks %q: %s", secret, out)
		}
	}
	_, reqs := f.seen()
	if len(reqs) != 1 || reqs[0] != "GET /v1.41/containers/aaa111/json" {
		t.Fatalf("requests = %v", reqs)
	}
}

func TestLabelsAreCapped(t *testing.T) {
	in := map[string]string{}
	for i := 0; i < 100; i++ {
		in[strings.Repeat("k", 300)+string(rune('a'+i%26))+strings.Repeat("x", i)] = strings.Repeat("v", 1000)
	}
	out := limitLabels(in)
	if len(out) > maxLabels {
		t.Fatalf("labels = %d", len(out))
	}
	for k, v := range out {
		if len(k) > maxLabelKeyLen || len(v) > maxLabelValLen {
			t.Fatalf("label not capped: %d/%d", len(k), len(v))
		}
	}
}

func TestUnknownContainerIsNotFound(t *testing.T) {
	d, _ := setup(t)
	_, err := run(d, "viewer", ActionContainerInspect, "local", `{"id":"missing"}`)
	ae := wantCode(t, err, action.CodeNotFound)
	if strings.Contains(ae.Message, "secret-detail") || strings.Contains(ae.Reason, "secret-detail") {
		t.Fatalf("upstream body leaked: %+v", ae)
	}
}

func TestUpstream500(t *testing.T) {
	d, f := setup(t)
	f.setHandler(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom-detail"))
	})
	_, err := run(d, "viewer", ActionHostInfo, "local", "")
	ae := wantCode(t, err, action.CodeUpstreamError)
	if action.HTTPStatus(err) != http.StatusBadGateway || strings.Contains(ae.Message+ae.Reason, "boom-detail") {
		t.Fatalf("unexpected error %+v", ae)
	}
}

func TestInvalidJSONFromUpstream(t *testing.T) {
	d, f := setup(t)
	f.setHandler(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("not json")) })
	_, err := run(d, "viewer", ActionHostInfo, "local", "")
	wantCode(t, err, action.CodeUpstreamError)
}

func TestSocketMissing(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	c, err := NewClient(Endpoint{Name: "local", Socket: sock})
	if err != nil {
		t.Fatal(err)
	}
	d, _ := newDispatcher(t, map[string]*Client{"local": c})
	_, err = run(d, "viewer", ActionHostInfo, "local", "")
	ae := wantCode(t, err, action.CodeUpstreamUnavailable)
	if strings.Contains(ae.Message, sock) || !strings.Contains(ae.Reason, sock) {
		t.Fatalf("message must be generic and reason detailed: %+v", ae)
	}
	if pub := action.PublicError(err); pub.Reason != "" || action.HTTPStatus(err) != http.StatusBadGateway {
		t.Fatalf("public error = %+v", pub)
	}
}

func TestSocketPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses socket permissions")
	}
	f := newFakeDocker(t)
	if err := os.Chmod(f.Socket, 0); err != nil {
		t.Fatal(err)
	}
	d, _ := newDispatcher(t, map[string]*Client{"local": f.client(t)})
	_, err := run(d, "viewer", ActionHostInfo, "local", "")
	wantCode(t, err, action.CodeUpstreamUnavailable)
}

func TestHangingServerTimesOut(t *testing.T) {
	f := newFakeDocker(t)
	f.setHandler(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})
	c := f.client(t)
	c.timeout = 100 * time.Millisecond
	d, _ := newDispatcher(t, map[string]*Client{"local": c})
	start := time.Now()
	_, err := run(d, "viewer", ActionHostInfo, "local", "")
	wantCode(t, err, action.CodeUpstreamTimeout)
	if action.HTTPStatus(err) != http.StatusGatewayTimeout || time.Since(start) > 3*time.Second {
		t.Fatalf("status %d after %s", action.HTTPStatus(err), time.Since(start))
	}
}

func TestOversizedResponseIsRejected(t *testing.T) {
	f := newFakeDocker(t)
	f.setHandler(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Name":"` + strings.Repeat("a", 4096) + `"}`))
	})
	c := f.client(t)
	c.maxBody = 1024
	d, _ := newDispatcher(t, map[string]*Client{"local": c})
	_, err := run(d, "viewer", ActionHostInfo, "local", "")
	wantCode(t, err, action.CodeUpstreamError)
}

func TestInvalidContainerIdentifiers(t *testing.T) {
	d, f := setup(t)
	ids := []string{"../etc/passwd", "a/b", "a?all=1", "a#x", "", "-x", ".x", "a b", "a%2fb", strings.Repeat("a", 129), "ä"}
	for _, id := range ids {
		params, _ := json.Marshal(map[string]string{"id": id})
		_, err := run(d, "viewer", ActionContainerInspect, "local", string(params))
		wantCode(t, err, action.CodeInvalidParams)
	}
	if _, err := run(d, "viewer", ActionContainerInspect, "local", `{}`); action.CodeOf(err) != action.CodeInvalidParams {
		t.Fatalf("missing id: %v", err)
	}
	if _, reqs := f.seen(); len(reqs) != 0 {
		t.Fatalf("invalid identifiers reached the daemon: %v", reqs)
	}
}

func TestInspectByName(t *testing.T) {
	d, _ := setup(t)
	if _, err := run(d, "viewer", ActionContainerInspect, "local", `{"id":"web"}`); err != nil {
		t.Fatal(err)
	}
}

func TestUnknownEndpoint(t *testing.T) {
	d, f := setup(t)
	_, err := run(d, "viewer", ActionHostInfo, "other", "")
	wantCode(t, err, action.CodeNotFound)
	if _, reqs := f.seen(); len(reqs) != 0 {
		t.Fatalf("requests = %v", reqs)
	}
}

func TestRoles(t *testing.T) {
	d, _ := setup(t)
	for _, role := range []string{"viewer", "operator", "admin"} {
		if _, err := run(d, role, ActionHostInfo, "local", ""); err != nil {
			t.Errorf("%s: %v", role, err)
		}
	}
	_, err := run(d, "guest", ActionHostInfo, "local", "")
	wantCode(t, err, action.CodeInvalidRequest)
}

func TestHostList(t *testing.T) {
	f := newFakeDocker(t)
	d, _ := newDispatcher(t, map[string]*Client{"nas": f.client(t), "local": f.client(t)})
	got, err := run(d, "viewer", ActionHostList, HostListTarget, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(got)
	if string(raw) != `{"hosts":[{"name":"local"},{"name":"nas"}]}` {
		t.Errorf("json = %s", raw)
	}
	// Other targets are rejected; the placeholder is never a valid endpoint name.
	_, err = run(d, "viewer", ActionHostList, "local", "")
	wantCode(t, err, action.CodeInvalidRequest)
	if endpointNameRE.MatchString(HostListTarget) {
		t.Errorf("%q must not be a valid endpoint name", HostListTarget)
	}
}

func TestHostListWithoutEndpoints(t *testing.T) {
	d, _ := newDispatcher(t, map[string]*Client{})
	got, err := run(d, "viewer", ActionHostList, HostListTarget, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(got)
	if string(raw) != `{"hosts":[]}` {
		t.Errorf("json = %s", raw)
	}
}

func TestActionsAreRegisteredWithRoles(t *testing.T) {
	_, reg := newDispatcher(t, map[string]*Client{})
	want := map[string]struct {
		role        action.Role
		destructive bool
		streaming   bool
	}{
		ActionHostList:         {action.RoleViewer, false, false},
		ActionHostInfo:         {action.RoleViewer, false, false},
		ActionContainerList:    {action.RoleViewer, false, false},
		ActionContainerInspect: {action.RoleViewer, false, false},
		ActionContainerStart:   {action.RoleOperator, false, false},
		ActionContainerStop:    {action.RoleOperator, true, false},
		ActionContainerRestart: {action.RoleOperator, true, false},
		ActionContainerLogs:    {action.RoleViewer, false, true},
	}
	names := reg.Names()
	if len(names) != len(want) {
		t.Fatalf("names = %v", names)
	}
	for _, n := range names {
		w, ok := want[n]
		if !ok {
			t.Fatalf("unexpected action %s", n)
		}
		spec, _ := reg.Lookup(n)
		if spec.MinRole != w.role || spec.Destructive != w.destructive || (spec.StreamHandler != nil) != w.streaming {
			t.Errorf("%s: role %s destructive %v streaming %v", n, spec.MinRole, spec.Destructive, spec.StreamHandler != nil)
		}
	}
}

// allowedRequests pins every method/path combination the client may send.
var allowedRequests = []*regexp.Regexp{
	regexp.MustCompile(`^GET /v1\.41/info$`),
	regexp.MustCompile(`^GET /v1\.41/containers/json(\?all=1)?$`),
	regexp.MustCompile(`^GET /v1\.41/containers/[A-Za-z0-9][A-Za-z0-9_.-]*/json$`),
	regexp.MustCompile(`^GET /v1\.41/containers/[A-Za-z0-9][A-Za-z0-9_.-]*/logs\?[a-z0-9=&]+$`),
	regexp.MustCompile(`^POST /v1\.41/containers/[A-Za-z0-9][A-Za-z0-9_.-]*/start$`),
	regexp.MustCompile(`^POST /v1\.41/containers/[A-Za-z0-9][A-Za-z0-9_.-]*/(stop|restart)\?t=10$`),
}

func TestOnlyAllowedRequestsReachTheDaemon(t *testing.T) {
	d, f := setup(t)
	_, _ = run(d, "admin", ActionHostInfo, "local", "")
	_, _ = run(d, "admin", ActionContainerList, "local", `{"all":true}`)
	_, _ = run(d, "admin", ActionContainerInspect, "local", `{"id":"aaa111"}`)
	_, _ = run(d, "admin", ActionContainerInspect, "local", `{"id":"missing"}`)
	_, _ = run(d, "admin", ActionContainerStart, "local", `{"id":"aaa111"}`)
	for _, act := range []string{ActionContainerStop, ActionContainerRestart} {
		tok := issueToken(t, d, act, `{"id":"aaa111"}`)
		_, _ = runWithToken(d, "admin", act, "local", `{"id":"aaa111"}`, tok)
	}
	_, reqs := f.seen()
	if len(reqs) != 7 {
		t.Fatalf("requests = %v", reqs)
	}
	for _, r := range reqs {
		ok := false
		for _, re := range allowedRequests {
			if re.MatchString(r) {
				ok = true
			}
		}
		if !ok {
			t.Errorf("request %q is not an allowed method/path combination", r)
		}
	}
}

// POST may appear in client.go only, in the single request function post.
func TestSourceMutatesOnlyThroughPost(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	banned := []string{"MethodPut", "MethodDelete", "MethodPatch", "http.Post", ".Post(", ".PostForm(", `"POST"`, `"PUT"`, `"DELETE"`, `"PATCH"`}
	posts := 0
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
		if n := strings.Count(src, "MethodPost"); n > 0 {
			if name != "client.go" || n != 1 {
				t.Errorf("%s uses MethodPost %d times; only client.go may, once", name, n)
			}
			posts += n
		}
	}
	if posts != 1 {
		t.Fatalf("MethodPost found %d times, want 1", posts)
	}
}

func issueToken(t *testing.T, d *action.Dispatcher, act, params string) string {
	t.Helper()
	// The dispatcher has no public token API for tests; use HandleConfirmation.
	body := `{"user":"u1","role":"operator","action":"` + act + `","target":"local","params":` + params + `}`
	c, err := d.HandleConfirmation(context.Background(), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return c.Token
}

func runWithToken(d *action.Dispatcher, role, act, target, params, token string) (any, error) {
	env := action.Envelope{User: "u1", Role: role, Action: act, Target: target, ConfirmationToken: token}
	env.Params = json.RawMessage(params)
	return d.Execute(context.Background(), env)
}

func TestStartStopRestart(t *testing.T) {
	d, f := setup(t)
	res, err := run(d, "operator", ActionContainerStart, "local", `{"id":"aaa111"}`)
	if err != nil {
		t.Fatal(err)
	}
	if got := res.(ContainerActionResult); got != (ContainerActionResult{ID: "aaa111", Action: "start", State: "running"}) {
		t.Fatalf("start = %+v", got)
	}
	cases := []struct {
		act, verb, state, query string
	}{
		{ActionContainerStop, "stop", "stopped", "?t=10"},
		{ActionContainerRestart, "restart", "running", "?t=10"},
	}
	for _, tc := range cases {
		res, err := runWithToken(d, "operator", tc.act, "local", `{"id":"web"}`, issueToken(t, d, tc.act, `{"id":"web"}`))
		if err != nil {
			t.Fatalf("%s: %v", tc.act, err)
		}
		if got := res.(ContainerActionResult); got != (ContainerActionResult{ID: "web", Action: tc.verb, State: tc.state}) {
			t.Fatalf("%s = %+v", tc.act, got)
		}
	}
	_, reqs := f.seen()
	want := []string{
		"POST /v1.41/containers/aaa111/start",
		"POST /v1.41/containers/web/stop?t=10",
		"POST /v1.41/containers/web/restart?t=10",
	}
	if len(reqs) != len(want) {
		t.Fatalf("requests = %v", reqs)
	}
	for i := range want {
		if reqs[i] != want[i] {
			t.Errorf("request %d = %q, want %q", i, reqs[i], want[i])
		}
	}
}

func TestAlreadyInTargetStateIsSuccess(t *testing.T) {
	d, _ := setup(t)
	if _, err := run(d, "operator", ActionContainerStart, "local", `{"id":"stopped"}`); err != nil {
		t.Fatalf("start (304): %v", err)
	}
	tok := issueToken(t, d, ActionContainerStop, `{"id":"stopped"}`)
	if _, err := runWithToken(d, "operator", ActionContainerStop, "local", `{"id":"stopped"}`, tok); err != nil {
		t.Fatalf("stop (304): %v", err)
	}
}

func TestContainerVerbUpstreamErrors(t *testing.T) {
	d, _ := setup(t)
	_, err := run(d, "operator", ActionContainerStart, "local", `{"id":"nope"}`)
	wantCode(t, err, action.CodeNotFound)
	_, err = run(d, "operator", ActionContainerStart, "local", `{"id":"boom"}`)
	ae := wantCode(t, err, action.CodeUpstreamError)
	if strings.Contains(ae.Message, "500") {
		t.Errorf("message leaks status: %q", ae.Message)
	}

	d2, _ := newDispatcher(t, map[string]*Client{"local": unreachableClient(t)})
	_, err = run(d2, "operator", ActionContainerStart, "local", `{"id":"aaa111"}`)
	wantCode(t, err, action.CodeUpstreamUnavailable)
}

func unreachableClient(t *testing.T) *Client {
	t.Helper()
	c, err := NewClient(Endpoint{Name: "local", Socket: filepath.Join(t.TempDir(), "missing.sock")})
	if err != nil {
		t.Fatal(err)
	}
	c.timeout = time.Second
	return c
}

func TestStopRestartNeedConfirmation(t *testing.T) {
	d, f := setup(t)
	for _, act := range []string{ActionContainerStop, ActionContainerRestart} {
		_, err := run(d, "operator", act, "local", `{"id":"aaa111"}`)
		wantCode(t, err, action.CodeConfirmationRequired)

		// Wrong binding: another action's token, then the right one is used.
		other := ActionContainerRestart
		if act == ActionContainerRestart {
			other = ActionContainerStop
		}
		_, err = runWithToken(d, "operator", act, "local", `{"id":"aaa111"}`, issueToken(t, d, other, `{"id":"aaa111"}`))
		wantCode(t, err, action.CodeConfirmationInvalid)

		// Valid token: works once, reuse fails.
		tok := issueToken(t, d, act, `{"id":"aaa111"}`)
		if _, err := runWithToken(d, "operator", act, "local", `{"id":"aaa111"}`, tok); err != nil {
			t.Fatalf("%s with token: %v", act, err)
		}
		_, err = runWithToken(d, "operator", act, "local", `{"id":"aaa111"}`, tok)
		wantCode(t, err, action.CodeConfirmationInvalid)
	}
	// Only the two successful calls reached Docker.
	if _, reqs := f.seen(); len(reqs) != 2 {
		t.Fatalf("requests = %v", reqs)
	}
}

func TestVerbRoles(t *testing.T) {
	d, f := setup(t)
	for _, act := range []string{ActionContainerStart, ActionContainerStop, ActionContainerRestart} {
		_, err := run(d, "viewer", act, "local", `{"id":"aaa111"}`)
		wantCode(t, err, action.CodeForbidden)
	}
	// The role check comes before the token check, so a viewer is never
	// asked for a confirmation.
	if _, reqs := f.seen(); len(reqs) != 0 {
		t.Fatalf("requests = %v", reqs)
	}
	// start needs no token.
	if _, err := run(d, "operator", ActionContainerStart, "local", `{"id":"aaa111"}`); err != nil {
		t.Fatal(err)
	}
}

func TestVerbRejectsBadParams(t *testing.T) {
	d, f := setup(t)
	bad := []string{
		`{"id":"a/../b"}`, `{"id":"a?x=1"}`, `{"id":"a b"}`, `{"id":"../x"}`, `{"id":""}`,
		`{"id":"%2e%2e"}`, `{}`, `{"id":"aaa111","t":0}`, `{"id":"aaa111","timeout":1}`,
	}
	for _, p := range bad {
		for _, act := range []string{ActionContainerStart, ActionContainerStop, ActionContainerRestart} {
			_, err := run(d, "admin", act, "local", p)
			wantCode(t, err, action.CodeInvalidParams)
		}
	}
	if _, reqs := f.seen(); len(reqs) != 0 {
		t.Fatalf("requests = %v", reqs)
	}
}

func TestVerbUnknownEndpoint(t *testing.T) {
	d, _ := setup(t)
	_, err := run(d, "operator", ActionContainerStart, "other", `{"id":"aaa111"}`)
	wantCode(t, err, action.CodeNotFound)
}

func TestVerbTimeoutExceedsStopGrace(t *testing.T) {
	f := newFakeDocker(t)
	f.setHandler(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	})
	c := f.client(t)
	c.timeout = 50 * time.Millisecond // shorter than the handler, but the grace period is added
	if err := c.StopContainer(context.Background(), "aaa111"); err != nil {
		t.Fatalf("stop: %v", err)
	}
	// A plain read still honours the short timeout.
	_, err := c.HostInfo(context.Background())
	wantCode(t, err, action.CodeUpstreamTimeout)
}

func TestTokenIsBoundToContainer(t *testing.T) {
	d, f := setup(t)
	for _, act := range []string{ActionContainerStop, ActionContainerRestart} {
		tok := issueToken(t, d, act, `{"id":"aaa111"}`)
		_, err := runWithToken(d, "operator", act, "local", `{"id":"web"}`, tok)
		wantCode(t, err, action.CodeConfirmationInvalid)
	}
	if _, reqs := f.seen(); len(reqs) != 0 {
		t.Fatalf("requests = %v, want none", reqs)
	}
}
