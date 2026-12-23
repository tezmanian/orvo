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
	want := []string{
		"dococd.api.health", "dococd.job.list", "dococd.project.get", "dococd.project.list",
		"dococd.run.get", "dococd.run.list", "dococd.syncwindow.list",
	}
	got := reg.Names()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("actions = %v\nwant     %v", got, want)
	}
	for _, n := range got {
		s, _ := reg.Lookup(n)
		if s.MinRole != action.RoleViewer || s.Destructive {
			t.Errorf("%s: role=%v destructive=%v", n, s.MinRole, s.Destructive)
		}
	}
}

func TestHealthAction(t *testing.T) {
	d, _, _ := setup(t)
	res, err := run(d, "viewer", ActionHealth, "main", "")
	if err != nil {
		t.Fatal(err)
	}
	if res.(Health) != (Health{Status: "healthy", Version: "0.99.0"}) {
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
	if !reflect.DeepEqual(ids, []string{"run-1002", "run-1003", "run-1001"}) {
		t.Fatalf("ids = %v", ids)
	}
	if runs[1].StartedAt != "2026-01-02T11:00:00Z" || runs[1].FinishedAt != "" {
		t.Errorf("time normalisation: %+v", runs[1])
	}
	if b, _ := json.Marshal(res); strings.Contains(string(b), "must-not-leak") {
		t.Error("unknown upstream field passed on")
	}
	if seen := f.seen(); len(seen) != 1 || !strings.Contains(seen[0], "limit=20") {
		t.Errorf("default limit not applied: %v", seen)
	}
}

func TestRunListLimitAndFilters(t *testing.T) {
	d, _, f := setup(t)
	res, err := run(d, "viewer", ActionRunList, "main", `{"limit":2,"status":"failed","trigger":"poll","project":"db","context":"prod"}`)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(res.(RunList).Runs); n != 2 {
		t.Errorf("limit cap: %d runs", n)
	}
	if seen := f.seen(); len(seen) != 1 || !strings.Contains(seen[0], "status=failed") || !strings.Contains(seen[0], "context=prod") {
		t.Errorf("request = %v", seen)
	}
}

func TestRepositoryFilter(t *testing.T) {
	d, _, _ := setup(t, "example/web")
	res, err := run(d, "viewer", ActionRunList, "main", "")
	if err != nil {
		t.Fatal(err)
	}
	if runs := res.(RunList).Runs; len(runs) != 2 || runs[0].Repository != "example/web" {
		t.Errorf("runs = %+v", runs)
	}
	res, err = run(d, "viewer", ActionProjectList, "main", "")
	if err != nil {
		t.Fatal(err)
	}
	if p := res.(ProjectList).Projects; len(p) != 1 || p[0].Name != "web" {
		t.Errorf("projects = %+v", p)
	}
	// A run of another repository is hidden as "not found".
	f2 := newFakeDoco(t)
	ep := f2.caEndpoint(t)
	ep.Repositories = []string{"example/other"}
	c, err := NewClient(ep, newFakeSecrets(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetRun(context.Background(), "run-1001"); action.CodeOf(err) != action.CodeNotFound {
		t.Errorf("run of foreign repository: %v", err)
	}
	if _, err := c.GetProject(context.Background(), "web", ""); action.CodeOf(err) != action.CodeNotFound {
		t.Errorf("project of foreign repository: %v", err)
	}
}

func TestRunGet(t *testing.T) {
	d, _, _ := setup(t)
	res, err := run(d, "viewer", ActionRunGet, "main", `{"id":"run-1001"}`)
	if err != nil {
		t.Fatal(err)
	}
	want := Run{ID: "run-1001", Project: "web", Repository: "example/web", Status: "success", Trigger: "webhook",
		Commit: "abc1234", StartedAt: "2026-01-02T10:00:00Z", FinishedAt: "2026-01-02T10:01:00Z"}
	if res.(Run) != want {
		t.Errorf("run = %+v", res)
	}
	if _, err := run(d, "viewer", ActionRunGet, "main", `{"id":"run-9999"}`); action.CodeOf(err) != action.CodeNotFound {
		t.Errorf("unknown run: %v", err)
	}
}

func TestProjectActions(t *testing.T) {
	d, _, _ := setup(t)
	res, err := run(d, "viewer", ActionProjectList, "main", `{"context":"prod"}`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range res.(ProjectList).Projects {
		names = append(names, p.Name)
	}
	if !reflect.DeepEqual(names, []string{"db", "other", "web"}) {
		t.Errorf("names = %v", names)
	}
	res, err = run(d, "viewer", ActionProjectGet, "main", `{"name":"web"}`)
	if err != nil {
		t.Fatal(err)
	}
	if p := res.(Project); p.Name != "web" || p.Context != "prod" || p.Commit != "abc1234" {
		t.Errorf("project = %+v", p)
	}
	if _, err := run(d, "viewer", ActionProjectGet, "main", `{"name":"missing"}`); action.CodeOf(err) != action.CodeNotFound {
		t.Errorf("unknown project: %v", err)
	}
}

func TestJobAndSyncWindowActions(t *testing.T) {
	d, _, _ := setup(t)
	res, err := run(d, "viewer", ActionJobList, "main", "")
	if err != nil {
		t.Fatal(err)
	}
	jobs := res.(JobList).Jobs
	if len(jobs) != 2 || jobs[0].ID != "poll-db" || jobs[1].NextRunAt != "2026-01-02T10:05:00Z" {
		t.Errorf("jobs = %+v", jobs)
	}
	res, err = run(d, "viewer", ActionSyncWindowList, "main", "")
	if err != nil {
		t.Fatal(err)
	}
	sw := res.(SyncWindowList).SyncWindows
	if len(sw) != 2 || sw[0].Name != "freeze" || !sw[0].Active || sw[1].Name != "night" || sw[1].Project != "web" {
		t.Errorf("sync windows = %+v", sw)
	}
}

func TestUpstreamShapeErrors(t *testing.T) {
	d, _, f := setup(t)
	f.setHandler(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`not json`)) })
	for _, act := range []string{ActionHealth, ActionRunList, ActionProjectList, ActionJobList, ActionSyncWindowList} {
		if _, err := run(d, "viewer", act, "main", ""); action.CodeOf(err) != action.CodeUpstreamError {
			t.Errorf("%s: %v", act, err)
		}
	}
	f.setHandler(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"id":"../evil","status":"x"}]`))
	})
	if _, err := run(d, "viewer", ActionRunList, "main", ""); action.CodeOf(err) != action.CodeUpstreamError {
		t.Errorf("invalid run id from upstream: %v", err)
	}
}

// TestInvalidParamsNeverReachUpstream checks the action schema layer: the
// fake API must not see a single request.
func TestInvalidParamsNeverReachUpstream(t *testing.T) {
	d, _, f := setup(t)
	cases := map[string][]string{
		ActionRunList: {
			`{"limit":0}`, `{"limit":101}`, `{"limit":"5"}`, `{"status":"bogus"}`, `{"trigger":"bogus"}`,
			`{"project":"../x"}`, `{"project":"A"}`, `{"context":"a/b"}`, `{"unknown":1}`,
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
	for _, act := range []string{ActionRunList, ActionProjectList} {
		if _, err := run(d, "viewer", act, "main", `{"context":"unlisted"}`); action.CodeOf(err) != action.CodeInvalidParams {
			t.Errorf("%s: %v", act, err)
		}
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
