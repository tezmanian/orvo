package dococd

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// Limits of the write actions. They are documented in ARCHITECTURE.md ("doco-cd
// integration"); the longest possible call is maxWriteTimeoutSeconds plus
// writeTimeoutReserve, which a caller (broker, plugin) must outlast.
const (
	// defaultWriteTimeoutSeconds is used when timeout is not given.
	defaultWriteTimeoutSeconds = 30
	// maxWriteTimeoutSeconds is the cap of the timeout parameter.
	maxWriteTimeoutSeconds = 120
	// writeTimeoutReserve is added to the doco-cd timeout for the HTTP
	// timeout, so doco-cd's own timeout answer arrives before ours fires.
	writeTimeoutReserve = 10 * time.Second
	// runPollInterval and runPollDeadline drive the polling of
	// GET /v1/api/run/{id} after job.run with wait=false. The deadline is far
	// below the longest synchronous call; when it passes, the result is
	// accepted or running, not an error.
	runPollInterval = 1 * time.Second
	runPollDeadline = 20 * time.Second
	// maxRequestBytes caps a request body (only poll sends one).
	maxRequestBytes = 8 << 10
)

var (
	jobNameRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)
	serviceNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
)

// Result states of a write action.
const (
	StatusDone     = "done"     // doco-cd finished the call (HTTP 200)
	StatusAccepted = "accepted" // doco-cd queued a job and the deadline passed before it started
	StatusRunning  = "running"  // the job was seen running when the polling deadline passed
)

// WriteResult is the result of a write action. Status is done, accepted,
// running or, after polling, the final run status (succeeded, failed,
// skipped). JobID is the doco-cd job id when there is one.
type WriteResult struct {
	Status     string `json:"status"`
	Name       string `json:"name,omitempty"`
	Context    string `json:"context,omitempty"`
	Service    string `json:"service,omitempty"`
	Repository string `json:"repository,omitempty"`
	JobID      string `json:"jobId,omitempty"`
}

// envelopeJobID returns the job_id of a doco-cd response, or "" if it is
// missing or malformed.
func envelopeJobID(body []byte) string {
	var env struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(body, &env); err != nil || !runIDRE.MatchString(env.JobID) {
		return ""
	}
	return env.JobID
}

// writeTimeout validates the timeout parameter (0 means the default) and
// returns the doco-cd timeout.
func writeTimeout(seconds int) (int, error) {
	if seconds == 0 {
		return defaultWriteTimeoutSeconds, nil
	}
	if seconds < 1 || seconds > maxWriteTimeoutSeconds {
		return 0, invalidParams("timeout out of range")
	}
	return seconds, nil
}

func resultStatus(status int) string {
	if status == http.StatusAccepted {
		return StatusAccepted
	}
	return StatusDone
}

// StartProject starts a project (POST /v1/api/project/{name}/start).
func (c *Client) StartProject(ctx context.Context, name, dockerContext string, timeoutSeconds int) (WriteResult, error) {
	return c.projectWrite(ctx, routeProjectStart, name, dockerContext, "", timeoutSeconds)
}

// StopProject stops a project (POST /v1/api/project/{name}/stop).
func (c *Client) StopProject(ctx context.Context, name, dockerContext string, timeoutSeconds int) (WriteResult, error) {
	return c.projectWrite(ctx, routeProjectStop, name, dockerContext, "", timeoutSeconds)
}

// RestartProject restarts a project (POST /v1/api/project/{name}/restart).
func (c *Client) RestartProject(ctx context.Context, name, dockerContext string, timeoutSeconds int) (WriteResult, error) {
	return c.projectWrite(ctx, routeProjectRestart, name, dockerContext, "", timeoutSeconds)
}

// RecreateProject recreates a project, or one service of it when service is
// set (POST /v1/api/project/{name}/recreate).
func (c *Client) RecreateProject(ctx context.Context, name, dockerContext, service string, timeoutSeconds int) (WriteResult, error) {
	return c.projectWrite(ctx, routeProjectRecreate, name, dockerContext, service, timeoutSeconds)
}

// projectWrite runs one of the project routes. doco-cd answers these calls
// synchronously; timeout is passed on as the doco-cd timeout and the HTTP
// timeout is timeout plus writeTimeoutReserve. Like the read actions, it
// fails closed on an endpoint with a repository list.
func (c *Client) projectWrite(ctx context.Context, r route, name, dockerContext, service string, timeoutSeconds int) (WriteResult, error) {
	if len(c.ep.Repositories) > 0 {
		return WriteResult{}, errProjectsRestricted
	}
	if !projectNameRE.MatchString(name) {
		return WriteResult{}, invalidParams("invalid project name")
	}
	if err := c.checkContext(dockerContext); err != nil {
		return WriteResult{}, err
	}
	if service != "" && (r != routeProjectRecreate || !serviceNameRE.MatchString(service)) {
		return WriteResult{}, invalidParams("invalid service")
	}
	secs, err := writeTimeout(timeoutSeconds)
	if err != nil {
		return WriteResult{}, err
	}
	query := url.Values{"timeout": {strconv.Itoa(secs)}}
	if dockerContext != "" {
		query.Set("context", dockerContext)
	}
	if service != "" {
		query.Set("service", service)
	}
	timeout := time.Duration(secs)*time.Second + c.writeReserve
	status, body, err := c.post(ctx, r, map[string]string{"name": name}, query, nil, timeout)
	if err != nil {
		return WriteResult{}, err
	}
	return WriteResult{
		Status:  resultStatus(status),
		Name:    name,
		Context: dockerContext,
		Service: service,
		JobID:   envelopeJobID(body),
	}, nil
}

// pollBody is the only request body the client ever sends. It is built from
// the endpoint configuration; a caller cannot add inline deployments, a
// target or anything else.
type pollBody struct {
	URL       string `json:"url"`
	Reference string `json:"reference,omitempty"`
	RunOnce   bool   `json:"run_once"`
}

// TriggerPoll asks doco-cd to poll one repository from the endpoint's
// pollRepositories list (POST /v1/api/poll/run?wait=false). The caller passes
// a name only; URL and reference come from the configuration.
func (c *Client) TriggerPoll(ctx context.Context, name string) (WriteResult, error) {
	if !repositoryRE.MatchString(name) {
		return WriteResult{}, invalidParams("invalid repository name")
	}
	var repo *PollRepository
	for i := range c.ep.PollRepositories {
		if c.ep.PollRepositories[i].Name == name {
			repo = &c.ep.PollRepositories[i]
			break
		}
	}
	if repo == nil {
		return WriteResult{}, &action.Error{
			Code:    action.CodeForbidden,
			Message: "repository is not configured for polling",
			Reason:  "repository not in pollRepositories",
		}
	}
	body, err := json.Marshal([]pollBody{{URL: repo.URL, Reference: repo.Reference, RunOnce: true}})
	if err != nil {
		return WriteResult{}, &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "encode poll body failed"}
	}
	status, resp, err := c.post(ctx, routePollRun, nil, url.Values{"wait": {"false"}}, body, c.timeout)
	if err != nil {
		return WriteResult{}, err
	}
	return WriteResult{Status: resultStatus(status), Repository: name, JobID: envelopeJobID(resp)}, nil
}

// JobRunRequest selects a job. Name is required; Context and Stack narrow the
// match. With Wait the call blocks until doco-cd finishes (at most
// TimeoutSeconds); without it the call returns after doco-cd accepted the job
// and the run is polled until the polling deadline.
type JobRunRequest struct {
	Name           string
	Context        string
	Stack          string
	Wait           bool
	TimeoutSeconds int
}

// RunJob runs a job doco-cd lists (POST /v1/api/job/{name}/run). The job must
// be returned by ListJobs (including the endpoint's repository filter) with a
// matching name, context and stack; otherwise it is not_found and nothing is
// posted. Path and query values come from the listing, not from the caller.
func (c *Client) RunJob(ctx context.Context, req JobRunRequest) (WriteResult, error) {
	if !jobNameRE.MatchString(req.Name) {
		return WriteResult{}, invalidParams("invalid job name")
	}
	if err := c.checkContext(req.Context); err != nil {
		return WriteResult{}, err
	}
	if req.Stack != "" && !projectNameRE.MatchString(req.Stack) {
		return WriteResult{}, invalidParams("invalid stack")
	}
	if !req.Wait && req.TimeoutSeconds != 0 {
		return WriteResult{}, invalidParams("timeout needs wait")
	}
	secs, err := writeTimeout(req.TimeoutSeconds)
	if err != nil {
		return WriteResult{}, err
	}
	list, err := c.ListJobs(ctx)
	if err != nil {
		return WriteResult{}, err
	}
	var match []Job
	for _, j := range list.Jobs {
		if j.Name == req.Name && (req.Context == "" || j.Context == req.Context) && (req.Stack == "" || j.Stack == req.Stack) {
			match = append(match, j)
		}
	}
	switch len(match) {
	case 0:
		return WriteResult{}, &action.Error{Code: action.CodeNotFound, Message: "not found", Reason: "job not in the job list"}
	case 1:
	default:
		return WriteResult{}, invalidParams("job name is ambiguous; give context and stack")
	}
	job := match[0]
	if (job.Context != "" && !contextNameRE.MatchString(job.Context)) || (job.Stack != "" && !projectNameRE.MatchString(job.Stack)) {
		return WriteResult{}, upstreamError("doco-cd returned an error", "job has an unusable context or stack")
	}

	query := url.Values{"wait": {strconv.FormatBool(req.Wait)}}
	if job.Context != "" {
		query.Set("context", job.Context)
	}
	if job.Stack != "" {
		query.Set("stack", job.Stack)
	}
	timeout := c.timeout
	if req.Wait {
		timeout = time.Duration(secs)*time.Second + c.writeReserve
	}
	status, body, err := c.post(ctx, routeJobRun, map[string]string{"job": job.Name}, query, nil, timeout)
	if err != nil {
		return WriteResult{}, err
	}
	res := WriteResult{Status: resultStatus(status), Name: job.Name, Context: job.Context, JobID: envelopeJobID(body)}
	if status == http.StatusAccepted && res.JobID != "" {
		final, err := c.waitForRun(ctx, res.JobID)
		if err != nil {
			return WriteResult{}, err
		}
		res.Status = final
	}
	return res, nil
}

// waitForRun polls GET /v1/api/run/{id} every pollInterval until the run is
// finished or pollDeadline has passed. Reaching the deadline is not an error:
// the result is running (the run was seen running) or accepted. A failing poll
// does not fail the call either, because the job was started. Only the
// caller's context ending is an error.
func (c *Client) waitForRun(ctx context.Context, jobID string) (string, error) {
	pctx, cancel := context.WithTimeout(ctx, c.pollDeadline)
	defer cancel()
	last := StatusAccepted
	for {
		if run, err := c.GetRun(pctx, jobID); err == nil {
			switch run.Status {
			case "succeeded", "failed", "skipped":
				return run.Status, nil
			case "running":
				last = StatusRunning
			}
		}
		if err := ctx.Err(); err != nil {
			return "", ctxError(err)
		}
		timer := time.NewTimer(c.pollInterval)
		select {
		case <-pctx.Done():
			timer.Stop()
			if err := ctx.Err(); err != nil {
				return "", ctxError(err)
			}
			return last, nil
		case <-timer.C:
		}
	}
}

// ctxError maps the end of the caller's context to an action error.
func ctxError(err error) *action.Error {
	if errors.Is(err, context.DeadlineExceeded) {
		return &action.Error{Code: action.CodeUpstreamTimeout, Message: "doco-cd timed out", Reason: "request timed out"}
	}
	return &action.Error{Code: action.CodeInternal, Message: "request canceled", Reason: "context canceled"}
}
