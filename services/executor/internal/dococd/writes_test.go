package dococd

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/audit"
	"github.com/tezmanian/orvo/services/executor/internal/confirm"
)

const (
	pollURL = "https://git.example.com/example/web.git"
	pollRef = "main"
)

// wfix is a dispatcher with the doco-cd actions, a fake doco-cd and a JSON
// audit log.
type wfix struct {
	d    *action.Dispatcher
	f    *fakeDoco
	c    *Client
	logs *bytes.Buffer
}

func newWFix(t *testing.T, mutate func(*Endpoint)) *wfix {
	t.Helper()
	f := newFakeDoco(t)
	ep := f.caEndpoint(t)
	ep.PollRepositories = []PollRepository{
		{Name: "example/web", URL: pollURL, Reference: pollRef},
		{Name: "example/db", URL: "ssh://git.example.com/example/db.git"},
	}
	if mutate != nil {
		mutate(&ep)
	}
	c, err := NewClient(ep, newFakeSecrets(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	c.timeout = 2 * time.Second
	c.pollInterval = 5 * time.Millisecond
	c.pollDeadline = 150 * time.Millisecond
	reg := action.NewRegistry()
	if err := registerClients(reg, map[string]*Client{"main": c}); err != nil {
		t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	logger := audit.New(slog.New(slog.NewJSONHandler(logs, nil)))
	return &wfix{d: action.NewDispatcher(reg, confirm.New(), logger), f: f, c: c, logs: logs}
}

func (w *wfix) exec(act, target, params, token string) (any, error) {
	env := action.Envelope{User: "u1", Role: "operator", Action: act, Target: target, ConfirmationToken: token}
	if params != "" {
		env.Params = json.RawMessage(params)
	}
	return w.d.Execute(context.Background(), env)
}

func (w *wfix) token(t *testing.T, act, target, params string) string {
	t.Helper()
	req := `{"user":"u1","role":"operator","action":"` + act + `","target":"` + target + `"`
	if params != "" {
		req += `,"params":` + params
	}
	req += `}`
	c, err := w.d.HandleConfirmation(context.Background(), strings.NewReader(req))
	if err != nil {
		t.Fatalf("confirmation for %s: %v", act, err)
	}
	return c.Token
}

// posts returns the recorded POST requests.
func (w *wfix) posts() []string {
	var out []string
	for _, r := range w.f.seen() {
		if strings.HasPrefix(r, "POST ") {
			out = append(out, r)
		}
	}
	return out
}

func status(t *testing.T, res any) string {
	t.Helper()
	r, ok := res.(WriteResult)
	if !ok {
		t.Fatalf("result = %#v", res)
	}
	return r.Status
}

const (
	pStop     = `{"name":"web","context":"prod"}`
	pRecreate = `{"name":"web","context":"prod","service":"app"}`
	pJob      = `{"name":"web-backup","context":"prod"}`
)

var destructiveCases = []struct{ act, params string }{
	{ActionProjectStop, pStop},
	{ActionProjectRestart, pStop},
	{ActionProjectRecreate, pRecreate},
	{ActionJobRun, pJob},
}

func TestDestructiveActionsNeedValidToken(t *testing.T) {
	for _, tc := range destructiveCases {
		t.Run(tc.act, func(t *testing.T) {
			w := newWFix(t, nil)
			if _, err := w.exec(tc.act, "main", tc.params, ""); action.CodeOf(err) != action.CodeConfirmationRequired {
				t.Errorf("no token: %v", err)
			}
			if _, err := w.exec(tc.act, "main", tc.params, "not-a-token"); action.CodeOf(err) != action.CodeConfirmationInvalid {
				t.Errorf("wrong token: %v", err)
			}
			if n := len(w.f.seen()); n != 0 {
				t.Fatalf("fake API got requests without a valid token: %v", w.f.seen())
			}
			tok := w.token(t, tc.act, "main", tc.params)
			if _, err := w.exec(tc.act, "main", tc.params, tok); err != nil {
				t.Fatalf("valid token: %v", err)
			}
			posts := len(w.posts())
			if posts != 1 {
				t.Errorf("posts = %v", w.posts())
			}
			// single use
			if _, err := w.exec(tc.act, "main", tc.params, tok); action.CodeOf(err) != action.CodeConfirmationInvalid {
				t.Errorf("reused token: %v", err)
			}
			if len(w.posts()) != posts {
				t.Errorf("reused token sent a request: %v", w.posts())
			}
		})
	}
}

func TestNonDestructiveActionsNeedNoToken(t *testing.T) {
	w := newWFix(t, nil)
	if _, err := w.exec(ActionProjectStart, "main", pStop, ""); err != nil {
		t.Errorf("start: %v", err)
	}
	if _, err := w.exec(ActionPollTrigger, "main", `{"name":"example/web"}`, ""); err != nil {
		t.Errorf("poll: %v", err)
	}
	for _, act := range []string{ActionProjectStart, ActionPollTrigger} {
		if _, err := w.d.HandleConfirmation(context.Background(), strings.NewReader(
			`{"user":"u1","role":"operator","action":"`+act+`","target":"main"}`)); action.CodeOf(err) != action.CodeInvalidRequest {
			t.Errorf("%s offers confirmation: %v", act, err)
		}
	}
}

func TestViewerCannotWrite(t *testing.T) {
	w := newWFix(t, nil)
	env := action.Envelope{User: "u1", Role: "viewer", Action: ActionProjectStart, Target: "main", Params: json.RawMessage(pStop)}
	if _, err := w.d.Execute(context.Background(), env); action.CodeOf(err) != action.CodeForbidden {
		t.Errorf("viewer start: %v", err)
	}
	if len(w.f.seen()) != 0 {
		t.Errorf("requests = %v", w.f.seen())
	}
}

// TestTokenBoundToEndpointContextProjectService changes one field at a time:
// every change must invalidate the token and nothing reaches the fake API.
func TestTokenBoundToEndpointContextProjectService(t *testing.T) {
	w := newWFix(t, nil)
	cases := []struct {
		name, act, target, issued, used string
	}{
		{"context", ActionProjectRecreate, "main", pRecreate, `{"name":"web","context":"lab","service":"app"}`},
		{"project", ActionProjectRecreate, "main", pRecreate, `{"name":"db","context":"prod","service":"app"}`},
		{"service", ActionProjectRecreate, "main", pRecreate, `{"name":"web","context":"prod","service":"worker"}`},
		{"service removed", ActionProjectRecreate, "main", pRecreate, `{"name":"web","context":"prod"}`},
		{"stop context", ActionProjectStop, "main", pStop, `{"name":"web","context":"lab"}`},
		{"restart project", ActionProjectRestart, "main", pStop, `{"name":"other","context":"prod"}`},
		{"job name", ActionJobRun, "main", pJob, `{"name":"db-vacuum","context":"prod"}`},
		{"job wait", ActionJobRun, "main", pJob, `{"name":"web-backup","context":"prod","wait":true}`},
		{"job timeout", ActionJobRun, "main", `{"name":"web-backup","wait":true,"timeout":10}`, `{"name":"web-backup","wait":true,"timeout":11}`},
		{"endpoint", ActionProjectStop, "other", pStop, pStop},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issueTarget := "main"
			tok := w.token(t, tc.act, issueTarget, tc.issued)
			if _, err := w.exec(tc.act, tc.target, tc.used, tok); action.CodeOf(err) != action.CodeConfirmationInvalid {
				t.Errorf("changed %s: %v", tc.name, err)
			}
			if len(w.f.seen()) != 0 {
				t.Errorf("requests = %v", w.f.seen())
			}
		})
	}
	// the token for the unchanged call works
	tok := w.token(t, ActionProjectRecreate, "main", pRecreate)
	if _, err := w.exec(ActionProjectRecreate, "main", pRecreate, tok); err != nil {
		t.Fatal(err)
	}
}

func TestProjectActionsRequests(t *testing.T) {
	w := newWFix(t, nil)
	res, err := w.exec(ActionProjectStart, "main", `{"name":"web","context":"prod","timeout":5}`, "")
	if err != nil || status(t, res) != StatusDone {
		t.Fatalf("start: %v %v", res, err)
	}
	tok := w.token(t, ActionProjectRecreate, "main", pRecreate)
	if _, err := w.exec(ActionProjectRecreate, "main", pRecreate, tok); err != nil {
		t.Fatal(err)
	}
	tok = w.token(t, ActionProjectStop, "main", `{"name":"web"}`)
	if _, err := w.exec(ActionProjectStop, "main", `{"name":"web"}`, tok); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"POST /v1/api/project/web/start?context=prod&timeout=5",
		"POST /v1/api/project/web/recreate?context=prod&service=app&timeout=30",
		"POST /v1/api/project/web/stop?timeout=30",
	}
	got := w.posts()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("posts = %v\nwant    %v", got, want)
	}
	for _, k := range w.f.apiKeys() {
		if k != testSecret {
			t.Errorf("x-api-key = %q", k)
		}
	}
	for _, ct := range w.f.postContentTypes() {
		if ct != "" {
			t.Errorf("project POST sent Content-Type %q", ct)
		}
	}
	for _, b := range w.f.postBodies() {
		if b != "" {
			t.Errorf("project POST sent a body %q", b)
		}
	}
}

func TestProjectInputNeverReachesUpstream(t *testing.T) {
	w := newWFix(t, nil)
	ctx := context.Background()
	bad := []struct {
		name string
		fn   func() error
	}{
		{"name", func() error { _, err := w.c.StartProject(ctx, "../x", "", 0); return err }},
		{"upper name", func() error { _, err := w.c.StartProject(ctx, "Web", "", 0); return err }},
		{"empty name", func() error { _, err := w.c.StopProject(ctx, "", "", 0); return err }},
		{"context", func() error { _, err := w.c.RestartProject(ctx, "web", "nope", 0); return err }},
		{"context syntax", func() error { _, err := w.c.RestartProject(ctx, "web", "a b", 0); return err }},
		{"service", func() error { _, err := w.c.RecreateProject(ctx, "web", "", "a b", 0); return err }},
		{"service query", func() error { _, err := w.c.RecreateProject(ctx, "web", "", "a&x=1", 0); return err }},
		{"timeout high", func() error { _, err := w.c.StartProject(ctx, "web", "", 121); return err }},
		{"timeout negative", func() error { _, err := w.c.StartProject(ctx, "web", "", -1); return err }},
	}
	for _, tc := range bad {
		if err := tc.fn(); action.CodeOf(err) != action.CodeInvalidParams {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	// service only exists for recreate
	if _, err := w.c.projectWrite(ctx, routeProjectStop, "web", "", "app", 0); action.CodeOf(err) != action.CodeInvalidParams {
		t.Errorf("service on stop: %v", err)
	}
	// schema level
	for _, p := range []string{`{"name":"web","timeout":121}`, `{"name":"web","timeout":0}`, `{"name":"web","extra":1}`, `{"name":"web","url":"x"}`} {
		if _, err := w.exec(ActionProjectStart, "main", p, ""); action.CodeOf(err) != action.CodeInvalidParams {
			t.Errorf("%s: %v", p, err)
		}
	}
	if _, err := w.exec(ActionProjectStart, "main", `{"name":"web","service":"app"}`, ""); action.CodeOf(err) != action.CodeInvalidParams {
		t.Errorf("service on start: %v", err)
	}
	if len(w.f.seen()) != 0 {
		t.Errorf("requests = %v", w.f.seen())
	}
}

func TestProjectWritesFailClosedWithRepositoryList(t *testing.T) {
	w := newWFix(t, func(ep *Endpoint) { ep.Repositories = []string{"example/web"} })
	if _, err := w.exec(ActionProjectStart, "main", pStop, ""); action.CodeOf(err) != action.CodeForbidden {
		t.Errorf("start: %v", err)
	}
	tok := w.token(t, ActionProjectStop, "main", pStop)
	if _, err := w.exec(ActionProjectStop, "main", pStop, tok); action.CodeOf(err) != action.CodeForbidden {
		t.Errorf("stop: %v", err)
	}
	if len(w.f.seen()) != 0 {
		t.Errorf("requests = %v", w.f.seen())
	}
}

func TestPollTriggerBodyComesFromConfig(t *testing.T) {
	w := newWFix(t, nil)
	res, err := w.exec(ActionPollTrigger, "main", `{"name":"example/web"}`, "")
	if err != nil {
		t.Fatal(err)
	}
	r := res.(WriteResult)
	if r.Status != StatusAccepted || r.JobID != runID1 || r.Repository != "example/web" {
		t.Errorf("result = %+v", r)
	}
	if got := w.posts(); len(got) != 1 || got[0] != "POST /v1/api/poll/run?wait=false" {
		t.Fatalf("posts = %v", got)
	}
	wantBody := `[{"url":"` + pollURL + `","reference":"main","run_once":true}]`
	if b := w.f.postBodies(); len(b) != 1 || b[0] != wantBody {
		t.Errorf("body = %v\nwant   %s", b, wantBody)
	}
	if ct := w.f.postContentTypes(); len(ct) != 1 || ct[0] != "application/json" {
		t.Errorf("content types = %v", ct)
	}
	// no reference configured: the field is omitted
	if _, err := w.exec(ActionPollTrigger, "main", `{"name":"example/db"}`, ""); err != nil {
		t.Fatal(err)
	}
	if b := w.f.postBodies(); len(b) != 2 || b[1] != `[{"url":"ssh://git.example.com/example/db.git","run_once":true}]` {
		t.Errorf("body = %v", b)
	}
}

func TestPollTriggerOnlyConfiguredRepositories(t *testing.T) {
	w := newWFix(t, nil)
	for _, p := range []string{
		`{"name":"example/other"}`,
		`{"name":"https://evil.example/x.git"}`,
		`{"name":"example/web","url":"https://evil/x"}`,
		`{"name":"example/web","deployments":[{"a":"b"}]}`,
		`{"name":"example/web","target":"x"}`,
		`{"name":"../x"}`,
		`{}`,
	} {
		if _, err := w.exec(ActionPollTrigger, "main", p, ""); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
	// the client rejects too, independent of the schema
	if _, err := w.c.TriggerPoll(context.Background(), "example/other"); action.CodeOf(err) != action.CodeForbidden {
		t.Errorf("client unlisted: %v", err)
	}
	if _, err := w.c.TriggerPoll(context.Background(), pollURL); action.CodeOf(err) != action.CodeInvalidParams {
		t.Errorf("client URL: %v", err)
	}
	if len(w.f.seen()) != 0 {
		t.Errorf("requests = %v", w.f.seen())
	}
	// an endpoint without pollRepositories cannot poll at all
	w2 := newWFix(t, func(ep *Endpoint) { ep.PollRepositories = nil })
	if _, err := w2.exec(ActionPollTrigger, "main", `{"name":"example/web"}`, ""); action.CodeOf(err) != action.CodeForbidden {
		t.Errorf("empty list: %v", err)
	}
	if len(w2.f.seen()) != 0 {
		t.Errorf("requests = %v", w2.f.seen())
	}
}

func TestPollAllowedWithRepositoryListButProjectsAreNot(t *testing.T) {
	w := newWFix(t, func(ep *Endpoint) { ep.Repositories = []string{"example/web"} })
	if _, err := w.exec(ActionPollTrigger, "main", `{"name":"example/web"}`, ""); err != nil {
		t.Errorf("poll: %v", err)
	}
}

func TestJobRunOnlyListedJobs(t *testing.T) {
	w := newWFix(t, nil)
	tok := w.token(t, ActionJobRun, "main", pJob)
	res, err := w.exec(ActionJobRun, "main", pJob, tok)
	if err != nil {
		t.Fatal(err)
	}
	r := res.(WriteResult)
	// the fake accepts with job_id runID1; its run fixture is succeeded
	if r.Status != "succeeded" || r.JobID != runID1 || r.Name != "web-backup" {
		t.Errorf("result = %+v", r)
	}
	want := []string{
		"GET /v1/api/jobs",
		"POST /v1/api/job/web-backup/run?context=prod&stack=web&wait=false",
		"GET /v1/api/run/" + runID1,
	}
	if got := w.f.seen(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests = %v\nwant     %v", got, want)
	}
}

func TestJobRunUnknownOrHiddenJobsSendNoPost(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Endpoint)
		params string
	}{
		{"unknown job", nil, `{"name":"nope"}`},
		{"wrong context", nil, `{"name":"web-backup","context":"lab"}`},
		{"wrong stack", nil, `{"name":"web-backup","stack":"db"}`},
		{"repository hidden", func(ep *Endpoint) { ep.Repositories = []string{"example/web"} }, `{"name":"db-vacuum","context":"prod"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWFix(t, tc.mutate)
			tok := w.token(t, ActionJobRun, "main", tc.params)
			if _, err := w.exec(ActionJobRun, "main", tc.params, tok); action.CodeOf(err) != action.CodeNotFound {
				t.Fatalf("err = %v", err)
			}
			if len(w.posts()) != 0 {
				t.Errorf("posts = %v", w.posts())
			}
		})
	}
	// a listed job of a visible repository still runs on a restricted endpoint
	w := newWFix(t, func(ep *Endpoint) { ep.Repositories = []string{"example/web"} })
	tok := w.token(t, ActionJobRun, "main", pJob)
	if _, err := w.exec(ActionJobRun, "main", pJob, tok); err != nil {
		t.Errorf("visible job: %v", err)
	}
}

func TestJobRunInvalidInputs(t *testing.T) {
	w := newWFix(t, nil)
	ctx := context.Background()
	for _, req := range []JobRunRequest{
		{Name: "../x"},
		{Name: ""},
		{Name: "web-backup", Context: "nope"},
		{Name: "web-backup", Stack: "A B"},
		{Name: "web-backup", TimeoutSeconds: 10},
		{Name: "web-backup", Wait: true, TimeoutSeconds: 121},
		{Name: "web-backup", Wait: true, TimeoutSeconds: -1},
	} {
		if _, err := w.c.RunJob(ctx, req); action.CodeOf(err) != action.CodeInvalidParams {
			t.Errorf("%+v: %v", req, err)
		}
	}
	if len(w.f.seen()) != 0 {
		t.Errorf("requests = %v", w.f.seen())
	}
	// the action schema caps timeout as well
	tok := w.token(t, ActionJobRun, "main", `{"name":"web-backup","wait":true}`)
	if _, err := w.exec(ActionJobRun, "main", `{"name":"web-backup","wait":true,"timeout":121}`, tok); action.CodeOf(err) != action.CodeInvalidParams {
		t.Errorf("schema cap: %v", err)
	}
}

// jobFlow serves jobs.json, accepts job runs with runID1 and answers run
// lookups with the given status code and body.
func jobFlow(t *testing.T, runStatus int, runBody string, runGets *atomic.Int32) http.HandlerFunc {
	jobs := fixture(t, "jobs.json")
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"content":"accepted","job_id":"` + runID1 + `"}`))
		case r.URL.Path == "/v1/api/jobs":
			_, _ = w.Write(jobs)
		case strings.HasPrefix(r.URL.Path, "/v1/api/run/"):
			runGets.Add(1)
			w.WriteHeader(runStatus)
			_, _ = w.Write([]byte(runBody))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

func runJSON(status string) string {
	return `{"content":{"job_id":"` + runID1 + `","trigger":"scheduled_job","status":"` + status + `","repository":"example/web"}}`
}

func TestJobRunWaitFalsePollsUntilDeadline(t *testing.T) {
	w := newWFix(t, nil)
	var gets atomic.Int32
	w.f.setHandler(jobFlow(t, http.StatusOK, runJSON("running"), &gets))
	start := time.Now()
	res, err := w.c.RunJob(context.Background(), JobRunRequest{Name: "web-backup", Context: "prod"})
	if err != nil {
		t.Fatalf("deadline reached must not be an error: %v", err)
	}
	if res.Status != StatusRunning || res.JobID != runID1 {
		t.Errorf("result = %+v", res)
	}
	if el := time.Since(start); el < w.c.pollDeadline || el > w.c.pollDeadline+time.Second {
		t.Errorf("polling took %v, deadline %v", el, w.c.pollDeadline)
	}
	if gets.Load() < 3 {
		t.Errorf("run polled %d times", gets.Load())
	}
	// the production values: deadline below the longest synchronous call
	if runPollDeadline >= maxWriteTimeoutSeconds*time.Second || runPollInterval >= runPollDeadline {
		t.Errorf("poll constants: interval %v deadline %v", runPollInterval, runPollDeadline)
	}
}

func TestJobRunWaitFalseNeverSeenIsAccepted(t *testing.T) {
	w := newWFix(t, nil)
	var gets atomic.Int32
	w.f.setHandler(jobFlow(t, http.StatusNotFound, `{"error":"x"}`, &gets))
	res, err := w.c.RunJob(context.Background(), JobRunRequest{Name: "web-backup", Context: "prod"})
	if err != nil || res.Status != StatusAccepted || res.JobID != runID1 {
		t.Errorf("result = %+v, %v", res, err)
	}
}

func TestJobRunWaitFalseStopsOnFinalStatus(t *testing.T) {
	for _, st := range []string{"succeeded", "failed", "skipped"} {
		w := newWFix(t, nil)
		var gets atomic.Int32
		w.f.setHandler(jobFlow(t, http.StatusOK, runJSON(st), &gets))
		res, err := w.c.RunJob(context.Background(), JobRunRequest{Name: "web-backup", Context: "prod"})
		if err != nil || res.Status != st || gets.Load() != 1 {
			t.Errorf("%s: %+v, %v, polls %d", st, res, err, gets.Load())
		}
	}
}

func TestJobRunPollingHonoursContextCancel(t *testing.T) {
	w := newWFix(t, nil)
	w.c.pollDeadline = 10 * time.Second
	var gets atomic.Int32
	w.f.setHandler(jobFlow(t, http.StatusOK, runJSON("running"), &gets))
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(60 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := w.c.RunJob(ctx, JobRunRequest{Name: "web-backup", Context: "prod"})
	if err == nil {
		t.Fatal("canceled context returned no error")
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("cancel took %v", time.Since(start))
	}
}

func TestJobRunWaitTrue(t *testing.T) {
	w := newWFix(t, nil)
	jobs := fixture(t, "jobs.json")
	w.f.setHandler(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_, _ = rw.Write([]byte(`{"content":"done"}`))
			return
		}
		_, _ = rw.Write(jobs)
	})
	res, err := w.c.RunJob(context.Background(), JobRunRequest{Name: "web-backup", Context: "prod", Wait: true, TimeoutSeconds: 7})
	if err != nil || res.Status != StatusDone {
		t.Fatalf("result = %+v, %v", res, err)
	}
	got := w.posts()
	if len(got) != 1 || got[0] != "POST /v1/api/job/web-backup/run?context=prod&stack=web&wait=true" {
		t.Errorf("posts = %v", got)
	}
}

func TestWaitTrueTimeoutBecomesUpstreamTimeout(t *testing.T) {
	// doco-cd's own timeout answer
	for _, st := range []int{http.StatusGatewayTimeout, http.StatusRequestTimeout} {
		w := newWFix(t, nil)
		w.f.setHandler(func(rw http.ResponseWriter, r *http.Request) { rw.WriteHeader(st) })
		if _, err := w.c.StopProject(context.Background(), "web", "", 5); action.CodeOf(err) != action.CodeUpstreamTimeout {
			t.Errorf("status %d: %v", st, err)
		}
	}
	// no answer within timeout + reserve
	w := newWFix(t, nil)
	w.c.writeReserve = 50 * time.Millisecond
	w.f.setHandler(func(rw http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})
	start := time.Now()
	_, err := w.c.RestartProject(context.Background(), "web", "", 1)
	if action.CodeOf(err) != action.CodeUpstreamTimeout {
		t.Fatalf("err = %v", err)
	}
	if el := time.Since(start); el < time.Second || el > 3*time.Second {
		t.Errorf("gave up after %v, want about timeout+reserve", el)
	}
}

func TestWriteTimeoutDefaultsAndCap(t *testing.T) {
	if n, err := writeTimeout(0); err != nil || n != 30 {
		t.Errorf("default = %d, %v", n, err)
	}
	if n, err := writeTimeout(120); err != nil || n != 120 {
		t.Errorf("max = %d, %v", n, err)
	}
	for _, bad := range []int{-1, 121, 1000} {
		if _, err := writeTimeout(bad); action.CodeOf(err) != action.CodeInvalidParams {
			t.Errorf("%d: %v", bad, err)
		}
	}
	if writeTimeoutReserve <= 0 {
		t.Error("no reserve")
	}
}

// auditLines parses the JSON audit log.
func auditLines(t *testing.T, logs *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line %q: %v", l, err)
		}
		out = append(out, m)
	}
	return out
}

func TestEveryWriteIsAudited(t *testing.T) {
	w := newWFix(t, nil)
	type call struct {
		act, params string
		destructive bool
		details     map[string]string
	}
	calls := []call{
		{ActionProjectStart, pStop, false, map[string]string{"name": "web", "context": "prod"}},
		{ActionPollTrigger, `{"name":"example/web"}`, false, map[string]string{"name": "example/web"}},
		{ActionProjectStop, pStop, true, map[string]string{"name": "web", "context": "prod"}},
		{ActionProjectRestart, pStop, true, map[string]string{"name": "web", "context": "prod"}},
		{ActionProjectRecreate, pRecreate, true, map[string]string{"name": "web", "context": "prod", "service": "app"}},
		{ActionJobRun, pJob, true, map[string]string{"name": "web-backup", "context": "prod", "wait": "false"}},
	}
	for _, c := range calls {
		tok := ""
		if c.destructive {
			tok = w.token(t, c.act, "main", c.params)
		}
		if _, err := w.exec(c.act, "main", c.params, tok); err != nil {
			t.Fatalf("%s: %v", c.act, err)
		}
	}
	lines := auditLines(t, w.logs)
	for _, c := range calls {
		found := false
		for _, l := range lines {
			if l["event"] != audit.EventAction || l["action"] != c.act {
				continue
			}
			found = true
			if l["target"] != "main" || l["outcome"] != audit.OutcomeOK || l["destructive"] != c.destructive || l["user"] != "u1" {
				t.Errorf("%s: entry = %v", c.act, l)
			}
			details, _ := l["details"].(map[string]any)
			for k, v := range c.details {
				if details[k] != v {
					t.Errorf("%s: details[%s] = %v, want %s (all %v)", c.act, k, details[k], v, details)
				}
			}
		}
		if !found {
			t.Errorf("no audit entry for %s", c.act)
		}
	}
	all := w.logs.String()
	for _, secret := range []string{testSecret, pollURL, `"params"`, "upstream-detail"} {
		if strings.Contains(all, secret) {
			t.Errorf("audit log contains %q", secret)
		}
	}
	// a rejected write is audited too, and carries no details
	w.logs.Reset()
	_, _ = w.exec(ActionProjectStop, "main", pStop, "")
	lines = auditLines(t, w.logs)
	if len(lines) != 1 || lines[0]["outcome"] != audit.OutcomeDenied || lines[0]["destructive"] != true {
		t.Errorf("denied entry = %v", lines)
	}
}

// errText is everything a caller or log could see of an error.
func errText(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if ae, ok := err.(*action.Error); ok {
		s += " " + ae.Message + " " + ae.Reason
	}
	return s
}

func TestWriteErrorsNeverLeakKeyOrUpstreamBody(t *testing.T) {
	statuses := []int{401, 403, 404, 409, 500, 502, 503, 504}
	jobs := fixture(t, "jobs.json")
	for _, st := range statuses {
		w := newWFix(t, nil)
		w.f.setHandler(func(rw http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/api/jobs" {
				_, _ = rw.Write(jobs)
				return
			}
			rw.WriteHeader(st)
			_, _ = rw.Write([]byte(`{"error":"upstream-detail ` + r.Header.Get("x-api-key") + `"}`))
		})
		ctx := context.Background()
		errs := []error{}
		_, err := w.c.StartProject(ctx, "web", "prod", 0)
		errs = append(errs, err)
		_, err = w.c.RecreateProject(ctx, "web", "", "app", 0)
		errs = append(errs, err)
		_, err = w.c.TriggerPoll(ctx, "example/web")
		errs = append(errs, err)
		_, err = w.c.RunJob(ctx, JobRunRequest{Name: "web-backup", Context: "prod"})
		errs = append(errs, err)
		for _, err := range errs {
			if err == nil {
				t.Errorf("status %d: no error", st)
				continue
			}
			if txt := errText(err); strings.Contains(txt, testSecret) || strings.Contains(txt, "upstream-detail") {
				t.Errorf("status %d leaks: %s", st, txt)
			}
		}
	}
}

func TestWriteTransportErrorNeverLeaksKey(t *testing.T) {
	w := newWFix(t, nil)
	w.f.srv.Close() // connection refused; the url.Error would embed the URL
	ctx := context.Background()
	for _, fn := range []func() error{
		func() error { _, err := w.c.StopProject(ctx, "web", "", 0); return err },
		func() error { _, err := w.c.TriggerPoll(ctx, "example/web"); return err },
		func() error { _, err := w.c.RunJob(ctx, JobRunRequest{Name: "web-backup"}); return err },
	} {
		err := fn()
		if action.CodeOf(err) != action.CodeUpstreamUnavailable {
			t.Errorf("err = %v", err)
		}
		if txt := errText(err); strings.Contains(txt, testSecret) || strings.Contains(txt, "127.0.0.1") || strings.Contains(txt, "https://") {
			t.Errorf("transport error leaks: %s", txt)
		}
	}
}

func TestWriteKeyIsSentOnEveryPost(t *testing.T) {
	w := newWFix(t, nil)
	_, _ = w.exec(ActionProjectStart, "main", pStop, "")
	_, _ = w.exec(ActionPollTrigger, "main", `{"name":"example/web"}`, "")
	if keys := w.f.apiKeys(); len(keys) != 2 {
		t.Fatalf("keys = %v", keys)
	}
	if strings.Contains(w.logs.String(), testSecret) {
		t.Error("log contains the key")
	}
}

func TestPostRoutesAreAllowlisted(t *testing.T) {
	if p, err := buildPath(routeJobRun, map[string]string{"job": "web-backup"}); err != nil || p != "/v1/api/job/web-backup/run" {
		t.Errorf("job path = %q, %v", p, err)
	}
	if p, err := buildPath(routeProjectRecreate, map[string]string{"name": "web"}); err != nil || p != "/v1/api/project/web/recreate" {
		t.Errorf("recreate path = %q, %v", p, err)
	}
	for _, r := range []route{
		{http.MethodDelete, "/v1/api/project/{name}"},
		{http.MethodDelete, "/v1/api/project/{name}/start"},
		{http.MethodPost, "/v1/api/project/{name}"},
		{http.MethodPost, "/v1/api/storage/compact"},
		{http.MethodPost, "/v1/api/stack/{name}/delete"},
		{http.MethodGet, "/v1/api/job/{job}/run"},
		{http.MethodPost, "/v1/api/poll/run/extra"},
	} {
		if _, err := buildPath(r, map[string]string{"name": "web", "job": "j"}); err == nil {
			t.Errorf("%s %s accepted", r.method, r.path)
		}
	}
	for _, bad := range []string{"", "../x", "a/b", "a?b", "a b", "x\n"} {
		if _, err := buildPath(routeJobRun, map[string]string{"job": bad}); err == nil {
			t.Errorf("job name %q accepted", bad)
		}
	}
	// get and post refuse routes of the other method
	c := newFakeDoco(t).client(t)
	if _, err := c.get(context.Background(), routeJobRun, map[string]string{"job": "j"}, nil); err == nil {
		t.Error("get sent a POST route")
	}
	if _, _, err := c.post(context.Background(), routeRuns, nil, nil, nil, time.Second); err == nil {
		t.Error("post sent a GET route")
	}
	if _, _, err := c.post(context.Background(), routePollRun, nil, nil, make([]byte, maxRequestBytes+1), time.Second); err == nil {
		t.Error("oversized body accepted")
	}
}

func TestPollRepositoriesConfig(t *testing.T) {
	base := func(poll string) string {
		return `{"endpoints":[{"name":"main","url":"https://doco.lan:8443","credentialId":"dc-1","caCert":"/ca.pem","pollRepositories":` + poll + `}]}`
	}
	ok := []string{
		`[]`,
		`[{"name":"example/web","url":"https://git.example.com/example/web.git"}]`,
		`[{"name":"example/web","url":"https://git.example.com/example/web.git","reference":"main"}]`,
		`[{"name":"example/web","url":"https://git.example.com/example/web.git","reference":"refs/heads/main"}]`,
		`[{"name":"db","url":"ssh://git.example.com/example/db.git"}]`,
	}
	for _, p := range ok {
		_, err := ParseConfig([]byte(base(p)), "/")
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
	}
	bad := map[string]string{
		"userinfo":       `[{"name":"a","url":"https://user:pw@git.example.com/x.git"}]`,
		"ssh userinfo":   `[{"name":"a","url":"ssh://git@git.example.com/x.git"}]`,
		"query":          `[{"name":"a","url":"https://git.example.com/x.git?token=1"}]`,
		"fragment":       `[{"name":"a","url":"https://git.example.com/x.git#frag"}]`,
		"http":           `[{"name":"a","url":"http://git.example.com/x.git"}]`,
		"file":           `[{"name":"a","url":"file:///etc/passwd"}]`,
		"scp style":      `[{"name":"a","url":"git@git.example.com:x/y.git"}]`,
		"no path":        `[{"name":"a","url":"https://git.example.com"}]`,
		"dot dot":        `[{"name":"a","url":"https://git.example.com/../x.git"}]`,
		"space":          `[{"name":"a","url":"https://git.example.com/x y.git"}]`,
		"bad reference":  `[{"name":"a","url":"https://git.example.com/x.git","reference":"../x"}]`,
		"ref with space": `[{"name":"a","url":"https://git.example.com/x.git","reference":"a b"}]`,
		"bad name":       `[{"name":"a b","url":"https://git.example.com/x.git"}]`,
		"duplicate name": `[{"name":"a","url":"https://git.example.com/x.git"},{"name":"a","url":"https://git.example.com/y.git"}]`,
		"unknown field":  `[{"name":"a","url":"https://git.example.com/x.git","deployments":[]}]`,
		"missing url":    `[{"name":"a"}]`,
	}
	for name, p := range bad {
		if _, err := ParseConfig([]byte(base(p)), "/"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
