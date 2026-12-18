package docker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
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

func TestActionsAreReadOnlyAndRegistered(t *testing.T) {
	_, reg := newDispatcher(t, map[string]*Client{})
	names := reg.Names()
	want := []string{ActionContainerInspect, ActionContainerList, ActionHostInfo}
	if len(names) != len(want) {
		t.Fatalf("names = %v", names)
	}
	for i, n := range want {
		if names[i] != n {
			t.Fatalf("names = %v, want %v", names, want)
		}
		spec, _ := reg.Lookup(n)
		if spec.Destructive || spec.MinRole != action.RoleViewer {
			t.Errorf("%s must be a non-destructive viewer action", n)
		}
	}
}

func TestOnlyGetRequestsReachTheDaemon(t *testing.T) {
	d, f := setup(t)
	_, _ = run(d, "admin", ActionHostInfo, "local", "")
	_, _ = run(d, "admin", ActionContainerList, "local", `{"all":true}`)
	_, _ = run(d, "admin", ActionContainerInspect, "local", `{"id":"aaa111"}`)
	_, _ = run(d, "admin", ActionContainerInspect, "local", `{"id":"missing"}`)
	methods, reqs := f.seen()
	if len(methods) != 4 {
		t.Fatalf("requests = %v", reqs)
	}
	for i, m := range methods {
		if m != http.MethodGet {
			t.Errorf("request %q is not a GET", reqs[i])
		}
		if !strings.HasPrefix(reqs[i], "GET /"+apiVersion+"/") {
			t.Errorf("request %q lacks the API version prefix", reqs[i])
		}
	}
}

// The package must not contain any code path that could mutate Docker.
func TestSourceHasNoMutatingCalls(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	banned := []string{"MethodPost", "MethodPut", "MethodDelete", "MethodPatch", "http.Post", ".Post(", ".PostForm(", `"POST"`, `"PUT"`, `"DELETE"`, `"PATCH"`}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range banned {
			if strings.Contains(string(data), b) {
				t.Errorf("%s contains %s", name, b)
			}
		}
	}
}
