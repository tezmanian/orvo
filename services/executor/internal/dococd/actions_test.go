package dococd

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

func setup(t *testing.T, repos ...string) (*action.Dispatcher, *action.Registry, *fakeDoco) {
	t.Helper()
	f := newFakeDoco(t)
	ep := f.caEndpoint(t)
	ep.Repositories = repos
	c, err := NewClient(ep, newFakeSecrets(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	reg := action.NewRegistry()
	if err := registerClients(reg, map[string]*Client{"main": c}); err != nil {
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

func TestRegisteredActions(t *testing.T) {
	_, reg, _ := setup(t)
	reads := []string{
		"dococd.api.health", "dococd.job.list", "dococd.project.get", "dococd.project.list",
		"dococd.run.get", "dococd.run.list", "dococd.syncwindow.list",
	}
	writes := map[string]bool{ // name -> destructive
		"dococd.job.run": true, "dococd.poll.trigger": false, "dococd.project.recreate": true,
		"dococd.project.restart": true, "dococd.project.start": false, "dococd.project.stop": true,
	}
	got := reg.Names()
	if len(got) != len(reads)+len(writes) {
		t.Fatalf("actions = %v", got)
	}
	for _, n := range reads {
		s, ok := reg.Lookup(n)
		if !ok || s.MinRole != action.RoleViewer || s.Destructive {
			t.Errorf("%s: ok=%v role=%v destructive=%v", n, ok, s.MinRole, s.Destructive)
		}
	}
	for n, destructive := range writes {
		s, ok := reg.Lookup(n)
		if !ok || s.MinRole != action.RoleOperator || s.Destructive != destructive {
			t.Errorf("%s: ok=%v role=%v destructive=%v", n, ok, s.MinRole, s.Destructive)
		}
	}
}

func TestHealthAction(t *testing.T) {
	d, _, _ := setup(t)
	res, err := run(d, "viewer", ActionHealth, "main", "")
	if err != nil {
		t.Fatal(err)
	}
	if res.(Health) != (Health{Status: "healthy"}) {
		t.Errorf("health = %+v", res)
	}
}

func TestUnknownTargetAndRole(t *testing.T) {
	d, _, f := setup(t)
	if _, err := run(d, "viewer", ActionHealth, "nope", ""); action.CodeOf(err) != action.CodeNotFound {
		t.Errorf("unknown target: %v", err)
	}
	if _, err := run(d, "nobody", ActionHealth, "main", ""); err == nil {
		t.Error("unknown role accepted")
	}
	if len(f.seen()) != 0 {
		t.Errorf("requests = %v", f.seen())
	}
}

func noLeak(t *testing.T, res any) {
	t.Helper()
	if b, _ := json.Marshal(res); strings.Contains(string(b), "must-not-leak") {
		t.Errorf("upstream field passed on: %s", b)
	}
}

func TestRunListSortedAndMapped(t *testing.T) {
	d, _, f := setup(t)
	res, err := run(d, "viewer", ActionRunList, "main", "")
	if err != nil {
		t.Fatal(err)
	}
	runs := res.(RunList).Runs
	var ids []string
	for _, r := range runs {
		ids = append(ids, r.ID)
	}
	if !reflect.DeepEqual(ids, []string{runID2, runID3, runID1}) {
		t.Fatalf("ids = %v", ids)
	}
	if runs[1].CreatedAt != "2026-01-02T11:00:00Z" || runs[1].StartedAt != "2026-01-02T11:00:00Z" || runs[1].FinishedAt != "" {
		t.Errorf("time normalisation: %+v", runs[1])
	}
	if d := runs[2].Deployments; len(d) != 1 || d[0] != (RunDeployment{Stack: "web", Context: "prod"}) {
		t.Errorf("deployments = %+v", d)
	}
	if runs[0].Deployments == nil {
		t.Error("deployments must be an empty list, not null")
	}
	noLeak(t, res)
	if seen := f.seen(); len(seen) != 1 || !strings.Contains(seen[0], "limit=50") {
		t.Errorf("default limit not applied: %v", seen)
	}
}

func TestRunListLimitAndFilters(t *testing.T) {
	d, _, f := setup(t)
	res, err := run(d, "viewer", ActionRunList, "main", `{"limit":2,"status":"failed","trigger":"poll"}`)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(res.(RunList).Runs); n != 2 {
		t.Errorf("limit cap: %d runs", n)
	}
	if seen := f.seen(); len(seen) != 1 || !strings.Contains(seen[0], "status=failed") || !strings.Contains(seen[0], "trigger=poll") {
		t.Errorf("request = %v", seen)
	}
}

func TestRepositoryFilter(t *testing.T) {
	d, _, f := setup(t, "example/web")
	res, err := run(d, "viewer", ActionRunList, "main", "")
	if err != nil {
		t.Fatal(err)
	}
	if runs := res.(RunList).Runs; len(runs) != 2 || runs[0].Repository != "example/web" || runs[1].Repository != "example/web" {
		t.Errorf("runs = %+v", runs)
	}
	res, err = run(d, "viewer", ActionJobList, "main", "")
	if err != nil {
		t.Fatal(err)
	}
	if j := res.(JobList).Jobs; len(j) != 1 || j[0].Name != "web-backup" {
		t.Errorf("jobs = %+v", j)
	}
	// doco-cd projects carry no repository: with a repository list the
	// project actions fail closed, before any request.
	before := len(f.seen())
	if _, err := run(d, "viewer", ActionProjectList, "main", ""); action.CodeOf(err) != action.CodeForbidden {
		t.Errorf("project.list with repository list: %v", err)
	}
	if _, err := run(d, "viewer", ActionProjectGet, "main", `{"name":"web"}`); action.CodeOf(err) != action.CodeForbidden {
		t.Errorf("project.get with repository list: %v", err)
	}
	if n := len(f.seen()); n != before {
		t.Errorf("project actions reached upstream: %v", f.seen())
	}
	// A run of another repository is hidden as "not found".
	f2 := newFakeDoco(t)
	ep := f2.caEndpoint(t)
	ep.Repositories = []string{"example/other"}
	c, err := NewClient(ep, newFakeSecrets(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetRun(context.Background(), runID1); action.CodeOf(err) != action.CodeNotFound {
		t.Errorf("run of foreign repository: %v", err)
	}
}

func TestRunGet(t *testing.T) {
	d, _, f := setup(t)
	res, err := run(d, "viewer", ActionRunGet, "main", `{"id":"`+runID1+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	want := Run{ID: runID1, Trigger: "webhook", Status: "succeeded", Repository: "example/web", Target: "main",
		Revision: "abc1234", Deployments: []RunDeployment{{Stack: "web", Context: "prod"}},
		CreatedAt: "2026-01-02T10:00:00Z", StartedAt: "2026-01-02T10:00:01Z",
		FinishedAt: "2026-01-02T10:01:00Z", UpdatedAt: "2026-01-02T10:01:00Z"}
	if !reflect.DeepEqual(res.(Run), want) {
		t.Errorf("run = %+v", res)
	}
	noLeak(t, res)
	if _, err := run(d, "viewer", ActionRunGet, "main", `{"id":"44444444-4444-4444-8444-444444444444"}`); action.CodeOf(err) != action.CodeNotFound {
		t.Errorf("unknown run: %v", err)
	}
	// An upstream answer for a different run is rejected.
	f.setHandler(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(fixture(t, "run.json")) })
	if _, err := run(d, "viewer", ActionRunGet, "main", `{"id":"`+runID2+`"}`); action.CodeOf(err) != action.CodeUpstreamError {
		t.Errorf("mismatched run id: %v", err)
	}
}

func TestProjectActions(t *testing.T) {
	d, _, f := setup(t)
	res, err := run(d, "viewer", ActionProjectList, "main", `{"context":"prod"}`)
	if err != nil {
		t.Fatal(err)
	}
	want := []Project{{Name: "db", Status: "running(1)"}, {Name: "other", Status: "exited(1)"}, {Name: "web", Status: "running(2)"}}
	if got := res.(ProjectList).Projects; !reflect.DeepEqual(got, want) {
		t.Errorf("projects = %+v", got)
	}
	noLeak(t, res)
	if seen := f.seen(); len(seen) != 1 || !strings.HasSuffix(seen[0], "/v1/api/projects?context=prod") {
		t.Errorf("request = %v", seen)
	}
	res, err = run(d, "viewer", ActionProjectGet, "main", `{"name":"web"}`)
	if err != nil {
		t.Fatal(err)
	}
	p := res.(ProjectDetail)
	if p.Name != "web" || len(p.Containers) != 2 || p.Containers[0].Name != "web-app-1" ||
		p.Containers[0].Health != "healthy" || p.Containers[1].Service != "worker" {
		t.Errorf("project = %+v", p)
	}
	noLeak(t, res)
	if _, err := run(d, "viewer", ActionProjectGet, "main", `{"name":"missing"}`); action.CodeOf(err) != action.CodeNotFound {
		t.Errorf("unknown project: %v", err)
	}
	// Containers of another project are an upstream error.
	f.setHandler(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(fixture(t, "project.json")) })
	if _, err := run(d, "viewer", ActionProjectGet, "main", `{"name":"db"}`); action.CodeOf(err) != action.CodeUpstreamError {
		t.Errorf("foreign containers: %v", err)
	}
}

func TestJobAndSyncWindowActions(t *testing.T) {
	d, _, _ := setup(t)
	res, err := run(d, "viewer", ActionJobList, "main", "")
	if err != nil {
		t.Fatal(err)
	}
	jobs := res.(JobList).Jobs
	if len(jobs) != 2 || jobs[0].Name != "db-vacuum" || jobs[1].NextRunAt != "2026-01-02T10:05:00Z" || !jobs[1].Enabled {
		t.Errorf("jobs = %+v", jobs)
	}
	noLeak(t, res)
	res, err = run(d, "viewer", ActionSyncWindowList, "main", "")
	if err != nil {
		t.Fatal(err)
	}
	l := res.(SyncWindowList)
	sw := l.SyncWindows
	if l.Time != "2026-01-03T09:00:00Z" || len(sw) != 2 || sw[0].Name != "freeze" || !sw[0].Active || !sw[0].ManualSync ||
		sw[1].Name != "night" || sw[1].NextStart != "2026-01-04T01:00:00Z" || sw[1].Timezone != "Europe/Berlin" {
		t.Errorf("sync windows = %+v", l)
	}
}

func TestUpstreamShapeErrors(t *testing.T) {
	d, _, f := setup(t)
	for _, body := range []string{`not json`, `[{"job_id":"x"}]`, `{"content":{"unexpected":"object"}}`} {
		f.setHandler(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
		for _, act := range []string{ActionHealth, ActionRunList, ActionProjectList, ActionJobList} {
			if _, err := run(d, "viewer", act, "main", ""); action.CodeOf(err) != action.CodeUpstreamError {
				t.Errorf("%s with %s: %v", act, body, err)
			}
		}
	}
	f.setHandler(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`not json`)) })
	if _, err := run(d, "viewer", ActionSyncWindowList, "main", ""); action.CodeOf(err) != action.CodeUpstreamError {
		t.Errorf("sync windows: %v", err)
	}
	f.setHandler(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"content":[{"job_id":"../evil","status":"x"}]}`))
	})
	if _, err := run(d, "viewer", ActionRunList, "main", ""); action.CodeOf(err) != action.CodeUpstreamError {
		t.Errorf("invalid run id from upstream: %v", err)
	}
	// An empty content is an empty list.
	f.setHandler(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"job_id":"x"}`)) })
	res, err := run(d, "viewer", ActionRunList, "main", "")
	if err != nil || res.(RunList).Runs == nil || len(res.(RunList).Runs) != 0 {
		t.Errorf("empty content: %+v, %v", res, err)
	}
}

// TestInvalidParamsNeverReachUpstream checks the action schema layer: the
// fake API must not see a single request.
func TestInvalidParamsNeverReachUpstream(t *testing.T) {
	d, _, f := setup(t)
	cases := map[string][]string{
		ActionRunList: {
			`{"limit":0}`, `{"limit":201}`, `{"limit":"5"}`, `{"status":"bogus"}`, `{"status":"success"}`,
			`{"trigger":"bogus"}`, `{"trigger":"manual"}`, `{"project":"web"}`, `{"context":"prod"}`, `{"unknown":1}`,
		},
		ActionRunGet:      {``, `{}`, `{"id":"../x"}`, `{"id":"a b"}`, `{"id":"x","extra":1}`},
		ActionProjectGet:  {``, `{"name":"../x"}`, `{"name":"A b"}`, `{"name":"web","context":"x/y"}`},
		ActionProjectList: {`{"context":"a?b"}`, `{"x":"y"}`},
		ActionHealth:      {`{"x":"y"}`},
		ActionJobList:     {`{"x":"y"}`},
	}
	for act, list := range cases {
		for _, p := range list {
			if _, err := run(d, "viewer", act, "main", p); err == nil {
				t.Errorf("%s %s: accepted", act, p)
			}
		}
	}
	if n := len(f.seen()); n != 0 {
		t.Errorf("fake API saw %d requests: %v", n, f.seen())
	}
}

// TestContextOutsideAllowlistRejected: a syntactically valid context that is
// not configured is rejected before any request.
func TestContextOutsideAllowlistRejected(t *testing.T) {
	d, _, f := setup(t)
	if _, err := run(d, "viewer", ActionProjectList, "main", `{"context":"unlisted"}`); action.CodeOf(err) != action.CodeInvalidParams {
		t.Errorf("project.list: %v", err)
	}
	if _, err := run(d, "viewer", ActionProjectGet, "main", `{"name":"web","context":"unlisted"}`); action.CodeOf(err) != action.CodeInvalidParams {
		t.Errorf("project.get: %v", err)
	}
	if n := len(f.seen()); n != 0 {
		t.Errorf("fake API saw %d requests", n)
	}
}

func TestNoGenericActionNames(t *testing.T) {
	_, reg, _ := setup(t)
	for _, n := range reg.Names() {
		for _, seg := range strings.Split(n, ".") {
			switch seg {
			case "exec", "command", "shell", "http", "proxy", "request":
				t.Errorf("action %s has a generic segment %q", n, seg)
			}
		}
	}
}
