package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// answerPatches makes the fake API answer PATCH requests like a real server:
// the workload object for restart, a Scale object (echoing spec.replicas) for
// the scale subresource.
func answerPatches(f *fakeAPI) {
	f.setOverride(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/scale") {
			var in struct {
				Spec struct {
					Replicas int64 `json:"replicas"`
				} `json:"spec"`
			}
			_ = json.Unmarshal(body, &in)
			_, _ = fmt.Fprintf(w, `{"kind":"Scale","spec":{"replicas":%d},"status":{"replicas":1}}`, in.Spec.Replicas)
			return
		}
		_, _ = w.Write([]byte(`{"kind":"Deployment","metadata":{"name":"web"},"spec":{"template":{"spec":{"containers":[{"env":[{"name":"PASSWORD","value":"hunter2"}]}]}}}}`))
	})
}

func lastRequest(t *testing.T, f *fakeAPI) recorded {
	t.Helper()
	reqs := f.requests()
	if len(reqs) == 0 {
		t.Fatal("no request reached the server")
	}
	return reqs[len(reqs)-1]
}

func TestRestartWorkloadRequest(t *testing.T) {
	fixed := time.Date(2026, 12, 19, 10, 11, 12, 0, time.UTC)
	cases := []struct{ kind, res string }{
		{KindDeployment, "deployments"},
		{KindStatefulSet, "statefulsets"},
		{KindDaemonSet, "daemonsets"},
	}
	for _, tc := range cases {
		c, f := tokenClient(t, WithClock(func() time.Time { return fixed }))
		answerPatches(f)
		got, err := c.RestartWorkload(context.Background(), "default", tc.kind, "web")
		if err != nil {
			t.Fatalf("%s: %v", tc.kind, err)
		}
		want := RestartResult{Kind: tc.kind, Namespace: "default", Name: "web", RestartedAt: "2026-12-19T10:11:12Z"}
		if got != want {
			t.Fatalf("%s: result = %+v", tc.kind, got)
		}
		reqs := f.requests()
		if len(reqs) != 1 {
			t.Fatalf("%s: requests = %+v", tc.kind, reqs)
		}
		r := reqs[0]
		if r.Method != http.MethodPatch || r.Path != "/apis/apps/v1/namespaces/default/"+tc.res+"/web" || r.Query != "" {
			t.Fatalf("%s: request = %+v", tc.kind, r)
		}
		if r.CType != "application/strategic-merge-patch+json" {
			t.Fatalf("%s: content type = %q", tc.kind, r.CType)
		}
		wantBody := `{"spec":{"template":{"metadata":{"annotations":{"kubectl.kubernetes.io/restartedAt":"2026-12-19T10:11:12Z"}}}}}`
		if r.Body != wantBody {
			t.Fatalf("%s: body = %s", tc.kind, r.Body)
		}
		if r.Auth != "Bearer "+secretToken {
			t.Fatalf("%s: auth header = %q", tc.kind, r.Auth)
		}
		if strings.Contains(string(mustJSON(t, got)), "hunter2") {
			t.Fatal("raw upstream data leaked into the DTO")
		}
	}
}

func TestScaleWorkloadRequest(t *testing.T) {
	for _, tc := range []struct {
		kind, res string
		replicas  int64
	}{
		{KindDeployment, "deployments", 5},
		{KindStatefulSet, "statefulsets", 0},
		{KindDeployment, "deployments", maxScaleReplicas},
	} {
		c, f := tokenClient(t)
		answerPatches(f)
		got, err := c.ScaleWorkload(context.Background(), "default", tc.kind, "web", tc.replicas)
		if err != nil {
			t.Fatalf("%s/%d: %v", tc.kind, tc.replicas, err)
		}
		if want := (ScaleResult{Kind: tc.kind, Namespace: "default", Name: "web", Replicas: tc.replicas}); got != want {
			t.Fatalf("result = %+v", got)
		}
		reqs := f.requests()
		if len(reqs) != 1 {
			t.Fatalf("requests = %+v", reqs)
		}
		r := reqs[0]
		if r.Method != http.MethodPatch || r.Path != "/apis/apps/v1/namespaces/default/"+tc.res+"/web/scale" || r.Query != "" {
			t.Fatalf("request = %+v", r)
		}
		if r.CType != "application/merge-patch+json" {
			t.Fatalf("content type = %q", r.CType)
		}
		if want := fmt.Sprintf(`{"spec":{"replicas":%d}}`, tc.replicas); r.Body != want {
			t.Fatalf("body = %s, want %s", r.Body, want)
		}
	}
}

func TestMutationParamsAreValidatedBeforeSending(t *testing.T) {
	c, f := tokenClient(t)
	ctx := context.Background()
	scale := []struct {
		ns, kind, name string
		replicas       int64
	}{
		{"default", KindDaemonSet, "agent", 1},
		{"default", "job", "web", 1},
		{"default", KindDeployment, "web", -1},
		{"default", KindDeployment, "web", maxScaleReplicas + 1},
		{"../x", KindDeployment, "web", 1},
		{"default", KindDeployment, "../web", 1},
		{"default", KindDeployment, "web/scale", 1},
		{"default", KindDeployment, "", 1},
	}
	for _, s := range scale {
		_, err := c.ScaleWorkload(ctx, s.ns, s.kind, s.name, s.replicas)
		wantCode(t, err, action.CodeInvalidParams)
	}
	restart := []struct{ ns, kind, name string }{
		{"default", "job", "web"},
		{"Default", KindDeployment, "web"},
		{"default", KindDeployment, "web/scale"},
		{"default", KindDeployment, "a..b"},
		{"default", KindDeployment, ""},
	}
	for _, s := range restart {
		_, err := c.RestartWorkload(ctx, s.ns, s.kind, s.name)
		wantCode(t, err, action.CodeInvalidParams)
	}
	if got := f.requests(); len(got) != 0 {
		t.Fatalf("server saw requests: %+v", got)
	}
}

func TestPatchRefusesOtherContentTypesAndPaths(t *testing.T) {
	c, f := tokenClient(t)
	ctx := context.Background()
	var out any
	err := c.patch(ctx, "/apis/apps/v1/namespaces/default/deployments/web", "application/json-patch+json", []byte(`[]`), &out)
	wantCode(t, err, action.CodeInvalidRequest)
	err = c.patch(ctx, "/api/v1/namespaces/default/pods/web-1", contentTypeMerge, []byte(`{}`), &out)
	wantCode(t, err, action.CodeInvalidRequest)
	err = c.patch(ctx, "/api/v1/namespaces/default/secrets/x", contentTypeMerge, []byte(`{}`), &out)
	wantCode(t, err, action.CodeInvalidRequest)
	if got := f.requests(); len(got) != 0 {
		t.Fatalf("server saw requests: %+v", got)
	}
}

func TestMutationUpstreamErrors(t *testing.T) {
	cases := []struct {
		status int
		code   action.Code
	}{
		{http.StatusNotFound, action.CodeNotFound},
		{http.StatusForbidden, action.CodeUpstreamError},
		{http.StatusUnauthorized, action.CodeUpstreamError},
		{http.StatusConflict, action.CodeUpstreamError},
		{http.StatusInternalServerError, action.CodeUpstreamError},
	}
	for _, tc := range cases {
		c, f := tokenClient(t)
		f.setOverride(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(`{"message":"detail ` + secretToken + `"}`))
		})
		_, err := c.RestartWorkload(context.Background(), "default", KindDeployment, "web")
		ae := wantCode(t, err, tc.code)
		assertNoSecret(t, ae.Error()+ae.Message+ae.Reason)
		_, err = c.ScaleWorkload(context.Background(), "default", KindDeployment, "web", 2)
		ae = wantCode(t, err, tc.code)
		assertNoSecret(t, ae.Error()+ae.Message+ae.Reason)
		// A failed PATCH is never retried: one request per call.
		if got := f.requests(); len(got) != 2 {
			t.Fatalf("status %d: requests = %d, want 2", tc.status, len(got))
		}
	}
}

func TestMutationInvalidResponse(t *testing.T) {
	c, f := tokenClient(t)
	f.setOverride(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`not json`)) })
	_, err := c.ScaleWorkload(context.Background(), "default", KindDeployment, "web", 2)
	wantCode(t, err, action.CodeUpstreamError)
}

// issue requests a confirmation token for the given call.
func (e *env) issue(t *testing.T, role, act, target, params string) string {
	t.Helper()
	body := `{"user":"u1","role":"` + role + `","action":"` + act + `","target":"` + target + `","params":` + params + `}`
	c, err := e.d.HandleConfirmation(context.Background(), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return c.Token
}

func (e *env) runAs(role, act, target, params, token string) (any, error) {
	envl := action.Envelope{User: "u1", Role: role, Action: act, Target: target, ConfirmationToken: token}
	if params != "" {
		envl.Params = json.RawMessage(params)
	}
	return e.d.Execute(context.Background(), envl)
}

func TestMutationRegistration(t *testing.T) {
	e := setup(t)
	for _, name := range []string{ActionWorkloadRestart, ActionWorkloadScale} {
		spec, ok := e.reg.Lookup(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		if !spec.Destructive || spec.MinRole != action.RoleOperator || spec.Handler == nil || spec.StreamHandler != nil {
			t.Fatalf("%s: spec = %+v", name, spec)
		}
	}
	spec, ok := e.reg.Lookup(ActionPodLogs)
	if !ok || spec.StreamHandler == nil || spec.Handler != nil || spec.Destructive || spec.MinRole != action.RoleViewer {
		t.Fatalf("logs spec = %+v", spec)
	}
}

func TestRestartThroughDispatcher(t *testing.T) {
	e := setup(t)
	answerPatches(e.f)
	const params = `{"namespace":"default","kind":"deployment","name":"web"}`

	// Missing token.
	_, err := e.runAs("operator", ActionWorkloadRestart, "lab", params, "")
	wantCode(t, err, action.CodeConfirmationRequired)
	// A token for other parameters or another action is refused.
	other := e.issue(t, "operator", ActionWorkloadRestart, "lab", `{"namespace":"default","kind":"deployment","name":"other"}`)
	_, err = e.runAs("operator", ActionWorkloadRestart, "lab", params, other)
	wantCode(t, err, action.CodeConfirmationInvalid)
	scaleTok := e.issue(t, "operator", ActionWorkloadScale, "lab", `{"namespace":"default","kind":"deployment","name":"web","replicas":1}`)
	_, err = e.runAs("operator", ActionWorkloadRestart, "lab", params, scaleTok)
	wantCode(t, err, action.CodeConfirmationInvalid)
	_, err = e.runAs("operator", ActionWorkloadRestart, "lab", params, "garbage")
	wantCode(t, err, action.CodeConfirmationInvalid)
	// Wrong role.
	_, err = e.runAs("viewer", ActionWorkloadRestart, "lab", params, e.issue(t, "operator", ActionWorkloadRestart, "lab", params))
	wantCode(t, err, action.CodeForbidden)
	// Invalid parameters.
	for _, p := range []string{
		``, `{}`,
		`{"namespace":"../x","kind":"deployment","name":"web"}`,
		`{"namespace":"default","kind":"job","name":"web"}`,
		`{"namespace":"default","kind":"deployment","name":"Web"}`,
		`{"namespace":"default","kind":"deployment"}`,
		`{"namespace":"default","kind":"deployment","name":"web","body":"{}"}`,
		`{"namespace":"default","kind":"deployment","name":"web","annotation":"x"}`,
	} {
		_, err = e.runAs("operator", ActionWorkloadRestart, "lab", p, "x")
		wantCode(t, err, action.CodeInvalidParams)
	}
	if got := e.f.requests(); len(got) != 0 {
		t.Fatalf("rejected calls reached the cluster: %+v", got)
	}

	// Valid call, once.
	tok := e.issue(t, "operator", ActionWorkloadRestart, "lab", params)
	res, err := e.runAs("operator", ActionWorkloadRestart, "lab", params, tok)
	if err != nil {
		t.Fatal(err)
	}
	got := res.(RestartResult)
	if got.Kind != KindDeployment || got.Namespace != "default" || got.Name != "web" {
		t.Fatalf("result = %+v", got)
	}
	at, perr := time.Parse(time.RFC3339, got.RestartedAt)
	if perr != nil || time.Since(at) > time.Minute || time.Until(at) > time.Minute {
		t.Fatalf("restartedAt = %q", got.RestartedAt)
	}
	r := lastRequest(t, e.f)
	if r.Method != http.MethodPatch || r.Path != "/apis/apps/v1/namespaces/default/deployments/web" || r.CType != "application/strategic-merge-patch+json" {
		t.Fatalf("request = %+v", r)
	}
	if want := `{"spec":{"template":{"metadata":{"annotations":{"kubectl.kubernetes.io/restartedAt":"` + got.RestartedAt + `"}}}}}`; r.Body != want {
		t.Fatalf("body = %s, want %s", r.Body, want)
	}
	if n := len(e.f.requests()); n != 1 {
		t.Fatalf("requests = %d, want 1", n)
	}
	// The token works once.
	_, err = e.runAs("operator", ActionWorkloadRestart, "lab", params, tok)
	wantCode(t, err, action.CodeConfirmationInvalid)
	assertAudited(t, e, ActionWorkloadRestart)
}

func TestScaleThroughDispatcher(t *testing.T) {
	e := setup(t)
	answerPatches(e.f)
	const params = `{"namespace":"default","kind":"statefulset","name":"db","replicas":3}`

	_, err := e.runAs("operator", ActionWorkloadScale, "lab", params, "")
	wantCode(t, err, action.CodeConfirmationRequired)
	// The token is bound to the replica count.
	other := e.issue(t, "operator", ActionWorkloadScale, "lab", `{"namespace":"default","kind":"statefulset","name":"db","replicas":4}`)
	_, err = e.runAs("operator", ActionWorkloadScale, "lab", params, other)
	wantCode(t, err, action.CodeConfirmationInvalid)
	_, err = e.runAs("viewer", ActionWorkloadScale, "lab", params, e.issue(t, "operator", ActionWorkloadScale, "lab", params))
	wantCode(t, err, action.CodeForbidden)
	for _, p := range []string{
		`{"namespace":"default","kind":"statefulset","name":"db","replicas":-1}`,
		`{"namespace":"default","kind":"statefulset","name":"db","replicas":51}`,
		`{"namespace":"default","kind":"statefulset","name":"db","replicas":1000000}`,
		`{"namespace":"default","kind":"statefulset","name":"db","replicas":"3"}`,
		`{"namespace":"default","kind":"statefulset","name":"db","replicas":1.5}`,
		`{"namespace":"default","kind":"statefulset","name":"db"}`,
		`{"namespace":"default","kind":"daemonset","name":"agent","replicas":1}`,
		`{"namespace":"default","kind":"job","name":"db","replicas":1}`,
		`{"namespace":"x y","kind":"statefulset","name":"db","replicas":1}`,
		`{"namespace":"default","kind":"statefulset","name":"../db","replicas":1}`,
		`{"namespace":"default","kind":"statefulset","name":"db","replicas":1,"body":"{}"}`,
	} {
		_, err = e.runAs("operator", ActionWorkloadScale, "lab", p, "x")
		wantCode(t, err, action.CodeInvalidParams)
	}
	if got := e.f.requests(); len(got) != 0 {
		t.Fatalf("rejected calls reached the cluster: %+v", got)
	}

	tok := e.issue(t, "operator", ActionWorkloadScale, "lab", params)
	res, err := e.runAs("operator", ActionWorkloadScale, "lab", params, tok)
	if err != nil {
		t.Fatal(err)
	}
	if want := (ScaleResult{Kind: KindStatefulSet, Namespace: "default", Name: "db", Replicas: 3}); res.(ScaleResult) != want {
		t.Fatalf("result = %+v", res)
	}
	r := lastRequest(t, e.f)
	if r.Method != http.MethodPatch || r.Path != "/apis/apps/v1/namespaces/default/statefulsets/db/scale" ||
		r.CType != "application/merge-patch+json" || r.Body != `{"spec":{"replicas":3}}` {
		t.Fatalf("request = %+v", r)
	}
	if n := len(e.f.requests()); n != 1 {
		t.Fatalf("requests = %d, want 1", n)
	}
	assertAudited(t, e, ActionWorkloadScale)
}

func TestMutationUnknownCluster(t *testing.T) {
	e := setup(t)
	const params = `{"namespace":"default","kind":"deployment","name":"web"}`
	tok := e.issue(t, "operator", ActionWorkloadRestart, "nope", params)
	_, err := e.runAs("operator", ActionWorkloadRestart, "nope", params, tok)
	wantCode(t, err, action.CodeNotFound)
}

// assertAudited checks that a destructive "ok" audit entry exists for act.
func assertAudited(t *testing.T, e *env, act string) {
	t.Helper()
	for _, line := range strings.Split(e.logs.String(), "\n") {
		if strings.Contains(line, `"action":"`+act+`"`) && strings.Contains(line, `"outcome":"ok"`) &&
			strings.Contains(line, `"destructive":true`) && strings.Contains(line, `"event":"action"`) {
			return
		}
	}
	t.Fatalf("no audit entry for %s in %s", act, e.logs.String())
}
