package kubernetes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
	"github.com/tezmanian/orvo/services/executor/internal/credstore"
)

// stubCreds is an in-memory credential source.
type stubCreds struct {
	metas   []credstore.Meta
	secrets map[string][]byte
}

func (s *stubCreds) List() []credstore.Meta { return s.metas }

func (s *stubCreds) Decrypt(id string) ([]byte, error) {
	b, ok := s.secrets[id]
	if !ok {
		return nil, credstore.ErrNotFound
	}
	return b, nil
}

func (s *stubCreds) add(id, typ string, secret []byte) {
	s.metas = append(s.metas, credstore.Meta{ID: id, Type: typ, Name: id})
	if s.secrets == nil {
		s.secrets = map[string][]byte{}
	}
	s.secrets[id] = secret
}

type env struct {
	d    *action.Dispatcher
	reg  *action.Registry
	f    *fakeAPI
	logs *bytes.Buffer
}

func setup(t *testing.T) *env {
	t.Helper()
	f := newFakeAPI(t, secretToken, nil)
	creds := &stubCreds{}
	creds.add("good", credstore.TypeKubeconfig, mustJSON(t, kubeconfigDoc(f.srv.URL, f.caPEM(), map[string]any{"token": secretToken})))
	creds.add("wrongtype", credstore.TypeDockerEndpoint, []byte(`{}`))
	creds.add("broken", credstore.TypeKubeconfig, mustJSON(t, kubeconfigDoc("https://x:1", nil, map[string]any{"exec": map[string]any{"command": secretToken}})))
	clusters := []Cluster{
		{Name: "lab", CredentialRef: "good", TimeoutSeconds: 5},
		{Name: "gone", CredentialRef: "missing"},
		{Name: "typed", CredentialRef: "wrongtype"},
		{Name: "bad", CredentialRef: "broken"},
	}
	reg := action.NewRegistry()
	if err := Register(reg, clusters, creds); err != nil {
		t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	return &env{d: action.NewDispatcher(reg, confirm.New(), audit.New(logger)), reg: reg, f: f, logs: logs}
}

func (e *env) run(act, target, params string) (any, error) {
	envl := action.Envelope{User: "u1", Role: "viewer", Action: act, Target: target}
	if params != "" {
		envl.Params = json.RawMessage(params)
	}
	return e.d.Execute(context.Background(), envl)
}

func TestNamespaceList(t *testing.T) {
	e := setup(t)
	res, err := e.run(ActionNamespaceList, "lab", "")
	if err != nil {
		t.Fatal(err)
	}
	got := res.(NamespaceList)
	want := NamespaceList{Namespaces: []NamespaceSummary{
		{Name: "default", Phase: "Active", CreatedAt: "2026-01-02T03:04:05Z"},
		{Name: "kube-system", Phase: "Active", CreatedAt: "2026-01-02T03:04:06Z"},
	}}
	if !equalJSON(t, got, want) {
		t.Fatalf("got %s", mustJSON(t, got))
	}
}

func TestWorkloadList(t *testing.T) {
	e := setup(t)
	cases := []struct {
		kind string
		want []WorkloadSummary
	}{
		{"deployment", []WorkloadSummary{
			{Name: "web", Namespace: "default", Kind: "deployment", Replicas: 3, Ready: 2, CreatedAt: "2026-02-01T00:00:00Z"},
			{Name: "idle", Namespace: "default", Kind: "deployment", Replicas: 1, Ready: 0},
		}},
		{"statefulset", []WorkloadSummary{{Name: "db", Namespace: "default", Kind: "statefulset", Replicas: 1, Ready: 1}}},
		{"daemonset", []WorkloadSummary{{Name: "agent", Namespace: "default", Kind: "daemonset", Replicas: 4, Ready: 3}}},
	}
	for _, tc := range cases {
		res, err := e.run(ActionWorkloadList, "lab", `{"namespace":"default","kind":"`+tc.kind+`"}`)
		if err != nil {
			t.Fatalf("%s: %v", tc.kind, err)
		}
		if !equalJSON(t, res.(WorkloadList), WorkloadList{Workloads: tc.want}) {
			t.Fatalf("%s: got %s", tc.kind, mustJSON(t, res))
		}
	}
	// DTOs carry no environment variables or other raw fields.
	res, _ := e.run(ActionWorkloadList, "lab", `{"namespace":"default","kind":"deployment"}`)
	if strings.Contains(string(mustJSON(t, res)), "hunter2") {
		t.Fatal("raw upstream data leaked into the DTO")
	}
}

func TestPodList(t *testing.T) {
	e := setup(t)
	res, err := e.run(ActionPodList, "lab", `{"namespace":"default"}`)
	if err != nil {
		t.Fatal(err)
	}
	want := PodList{Truncated: true, Pods: []PodSummary{
		{Name: "web-1", Namespace: "default", Phase: "Running", Node: "node-a", Ready: 1, Containers: 2, Restarts: 3, CreatedAt: "2026-02-01T00:00:00Z"},
		{Name: "web-2", Namespace: "default", Phase: "Pending"},
	}}
	if !equalJSON(t, res.(PodList), want) {
		t.Fatalf("got %s", mustJSON(t, res))
	}
}

func equalJSON(t *testing.T, a, b any) bool {
	t.Helper()
	return bytes.Equal(mustJSON(t, a), mustJSON(t, b))
}

func TestInvalidParams(t *testing.T) {
	e := setup(t)
	bad := []struct{ act, params string }{
		{ActionWorkloadList, ``},
		{ActionWorkloadList, `{"namespace":"default"}`},
		{ActionWorkloadList, `{"kind":"deployment"}`},
		{ActionWorkloadList, `{"namespace":"default","kind":"job"}`},
		{ActionWorkloadList, `{"namespace":"default","kind":"Deployment"}`},
		{ActionWorkloadList, `{"namespace":"default","kind":"deployment","extra":"x"}`},
		{ActionWorkloadList, `{"namespace":"Default","kind":"deployment"}`},
		{ActionWorkloadList, `{"namespace":"../secrets","kind":"deployment"}`},
		{ActionPodList, ``},
		{ActionPodList, `{"namespace":""}`},
		{ActionPodList, `{"namespace":"-x"}`},
		{ActionPodList, `{"namespace":"x-"}`},
		{ActionPodList, `{"namespace":"a/b"}`},
		{ActionPodList, `{"namespace":"a?watch=true"}`},
		{ActionPodList, `{"namespace":"default\n"}`},
		{ActionPodList, `{"namespace":"` + strings.Repeat("a", 64) + `"}`},
		{ActionPodList, `{"namespace":5}`},
		{ActionPodList, `{"namespace":"default","labelSelector":"x"}`},
		{ActionNamespaceList, `{"all":true}`},
	}
	for _, b := range bad {
		_, err := e.run(b.act, "lab", b.params)
		if action.CodeOf(err) != action.CodeInvalidParams {
			t.Errorf("%s %s: err = %v, want invalid_params", b.act, b.params, err)
		}
	}
	if got := e.f.requests(); len(got) != 0 {
		t.Fatalf("invalid params reached the cluster: %+v", got)
	}
}

func TestNamespaceNameLimits(t *testing.T) {
	e := setup(t)
	ok := []string{"a", "default", "kube-system", "a1", strings.Repeat("a", 63)}
	for _, ns := range ok {
		_, err := e.run(ActionPodList, "lab", `{"namespace":"`+ns+`"}`)
		// 404 is fine: the fake only knows "default".
		if code := action.CodeOf(err); err != nil && code != action.CodeNotFound {
			t.Errorf("namespace %q: %v", ns, err)
		}
	}
}

func TestRolesAndRegistration(t *testing.T) {
	e := setup(t)
	names := e.reg.Names()
	want := []string{ActionClusterList, ActionNamespaceList, ActionPodList, ActionPodLogs, ActionWorkloadList, ActionWorkloadRestart, ActionWorkloadScale}
	var got []string
	for _, n := range names {
		if strings.HasPrefix(n, "k8s.") {
			got = append(got, n)
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("registered = %v, want %v", got, want)
	}
	for _, n := range got {
		spec, _ := e.reg.Lookup(n)
		switch n {
		case ActionWorkloadRestart, ActionWorkloadScale:
			if spec.MinRole != action.RoleOperator || !spec.Destructive || spec.StreamHandler != nil {
				t.Errorf("%s: role %s destructive %v", n, spec.MinRole, spec.Destructive)
			}
		case ActionPodLogs:
			if spec.MinRole != action.RoleViewer || spec.Destructive || spec.StreamHandler == nil {
				t.Errorf("%s: role %s destructive %v", n, spec.MinRole, spec.Destructive)
			}
		default:
			if spec.MinRole != action.RoleViewer || spec.Destructive || spec.StreamHandler != nil {
				t.Errorf("%s: role %s destructive %v", n, spec.MinRole, spec.Destructive)
			}
		}
	}
	// Unknown roles are denied.
	_, err := e.d.Execute(context.Background(), action.Envelope{User: "u", Role: "nobody", Action: ActionNamespaceList, Target: "lab"})
	if err == nil {
		t.Fatal("unknown role must be denied")
	}
}

func TestClusterList(t *testing.T) {
	e := setup(t)
	res, err := e.run(ActionClusterList, ClusterListTarget, "")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(mustJSON(t, res))
	if raw != `{"clusters":[{"name":"bad"},{"name":"gone"},{"name":"lab"},{"name":"typed"}]}` {
		t.Fatalf("got %s", raw)
	}
	// No credential reference, server URL, CA data or token.
	for _, s := range []string{"credentialRef", "good", "wrongtype", "broken", "missing", e.f.srv.URL, "https://", "certificate", secretToken, "timeout"} {
		if strings.Contains(raw, s) {
			t.Errorf("output contains %q: %s", s, raw)
		}
	}
	// No connection to any cluster.
	if got := e.f.requests(); len(got) != 0 {
		t.Fatalf("cluster list reached the cluster: %+v", got)
	}
	if !strings.Contains(e.logs.String(), `"action":"`+ActionClusterList+`"`) || !strings.Contains(e.logs.String(), `"outcome":"ok"`) {
		t.Fatalf("no audit entry: %s", e.logs.String())
	}
}

func TestClusterListCounts(t *testing.T) {
	cases := []struct {
		name     string
		clusters []Cluster
		want     string
	}{
		{"none", nil, `{"clusters":[]}`},
		{"one", []Cluster{{Name: "a", CredentialRef: "secret-ref"}}, `{"clusters":[{"name":"a"}]}`},
		{"unsorted", []Cluster{{Name: "zeta", CredentialRef: "r1"}, {Name: "alpha", CredentialRef: "r2"}, {Name: "mid", CredentialRef: "r3"}},
			`{"clusters":[{"name":"alpha"},{"name":"mid"},{"name":"zeta"}]}`},
	}
	for _, tc := range cases {
		reg := action.NewRegistry()
		if err := Register(reg, tc.clusters, &stubCreds{}); err != nil {
			t.Fatal(err)
		}
		d := action.NewDispatcher(reg, confirm.New(), audit.New(slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))))
		res, err := d.Execute(context.Background(), action.Envelope{User: "u", Role: "viewer", Action: ActionClusterList, Target: ClusterListTarget})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := string(mustJSON(t, res)); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestClusterListTargetAndRoles(t *testing.T) {
	e := setup(t)
	if clusterNameRE.MatchString(ClusterListTarget) {
		t.Errorf("%q must not be a valid cluster name", ClusterListTarget)
	}
	for _, target := range []string{"lab", "other"} {
		_, err := e.run(ActionClusterList, target, "")
		if action.CodeOf(err) != action.CodeInvalidRequest {
			t.Errorf("target %q: err = %v, want invalid_request", target, err)
		}
	}
	for _, role := range []string{"viewer", "operator", "admin"} {
		_, err := e.runAs(role, ActionClusterList, ClusterListTarget, "", "")
		if err != nil {
			t.Errorf("role %s: %v", role, err)
		}
	}
	_, err := e.runAs("nobody", ActionClusterList, ClusterListTarget, "", "")
	if err == nil {
		t.Fatal("unknown role must be denied")
	}
	if got := e.f.requests(); len(got) != 0 {
		t.Fatalf("reached the cluster: %+v", got)
	}
}

func TestClusterErrors(t *testing.T) {
	e := setup(t)
	cases := []struct {
		target string
		code   action.Code
	}{
		{"nope", action.CodeNotFound},
		{"gone", action.CodeUpstreamUnavailable},
		{"typed", action.CodeUpstreamUnavailable},
		{"bad", action.CodeUpstreamUnavailable},
	}
	for _, tc := range cases {
		_, err := e.run(ActionNamespaceList, tc.target, "")
		if action.CodeOf(err) != tc.code {
			t.Errorf("%s: err = %v, want %s", tc.target, err, tc.code)
		}
		if err != nil {
			pub := action.PublicError(err)
			assertNoSecret(t, pub.Message)
			var ae *action.Error
			if errors.As(err, &ae) {
				assertNoSecret(t, ae.Reason)
			}
		}
	}
}

func TestSecretsNotInLogs(t *testing.T) {
	e := setup(t)
	_, _ = e.run(ActionNamespaceList, "lab", "")
	_, _ = e.run(ActionNamespaceList, "bad", "")
	_, _ = e.run(ActionPodList, "lab", `{"namespace":"secret-ns"}`) // 403 with a body echoing the token
	_, _ = e.run(ActionPodList, "lab", `{"namespace":"missing"}`)
	if e.logs.Len() == 0 {
		t.Fatal("expected audit/log output")
	}
	assertNoSecret(t, e.logs.String())
}

func TestUpstreamFailureThroughDispatcher(t *testing.T) {
	e := setup(t)
	e.f.setOverride(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	})
	// The cluster timeout is 5 s; use a cancelled context to keep the test fast.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err := e.d.Execute(ctx, action.Envelope{User: "u1", Role: "viewer", Action: ActionNamespaceList, Target: "lab"})
	if action.CodeOf(err) != action.CodeUpstreamTimeout {
		t.Fatalf("err = %v, want upstream_timeout", err)
	}
}
