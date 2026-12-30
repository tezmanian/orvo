package dococd

import (
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Validation patterns for values that end up in request paths or queries.
var (
	projectNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,99}$`)
	runIDRE       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
)

// Filter enums of dococd.run.list, as defined by the doco-cd REST API.
var (
	runStatuses = []string{"accepted", "running", "succeeded", "failed", "skipped"}
	runTriggers = []string{"webhook", "poll", "scheduled_job", "mirror_compaction"}
)

// List limits. defaultRunLimit and maxRunLimit match doco-cd's own limits.
const (
	defaultRunLimit = 50
	maxRunLimit     = 200
	maxListItems    = 500
	maxFieldLen     = 200
)

// --- Output DTOs (stable, returned to callers) ---

// Health is the result of dococd.api.health.
type Health struct {
	Status string `json:"status"`
}

// RunList is the result of dococd.run.list.
type RunList struct {
	Runs []Run `json:"runs"`
}

// Run is one doco-cd deployment run.
type Run struct {
	ID          string          `json:"id"`
	Trigger     string          `json:"trigger,omitempty"`
	Status      string          `json:"status"`
	Repository  string          `json:"repository,omitempty"`
	Target      string          `json:"target,omitempty"`
	Revision    string          `json:"revision,omitempty"`
	Deployments []RunDeployment `json:"deployments"`
	CreatedAt   string          `json:"createdAt,omitempty"`
	StartedAt   string          `json:"startedAt,omitempty"`
	FinishedAt  string          `json:"finishedAt,omitempty"`
	UpdatedAt   string          `json:"updatedAt,omitempty"`
}

// RunDeployment is one stack deployment observed during a run.
type RunDeployment struct {
	Stack   string `json:"stack,omitempty"`
	Context string `json:"context,omitempty"`
}

// ProjectList is the result of dococd.project.list.
type ProjectList struct {
	Projects []Project `json:"projects"`
}

// Project is one Compose project.
type Project struct {
	Name   string `json:"name"`
	Status string `json:"status,omitempty"`
}

// ProjectDetail is the result of dococd.project.get: the project's containers.
type ProjectDetail struct {
	Name       string      `json:"name"`
	Containers []Container `json:"containers"`
}

// Container is one container of a Compose project. Labels and environment are
// deliberately not passed on.
type Container struct {
	Name     string `json:"name"`
	Service  string `json:"service,omitempty"`
	Image    string `json:"image,omitempty"`
	State    string `json:"state,omitempty"`
	Status   string `json:"status,omitempty"`
	Health   string `json:"health,omitempty"`
	ExitCode int    `json:"exitCode"`
}

// JobList is the result of dococd.job.list.
type JobList struct {
	Jobs []Job `json:"jobs"`
}

// Job is one scheduled job.
type Job struct {
	Name       string `json:"name"`
	Context    string `json:"context,omitempty"`
	Stack      string `json:"stack,omitempty"`
	Schedule   string `json:"schedule,omitempty"`
	Status     string `json:"status,omitempty"`
	Repository string `json:"repository,omitempty"`
	Enabled    bool   `json:"enabled"`
	LastRunAt  string `json:"lastRunAt,omitempty"`
	NextRunAt  string `json:"nextRunAt,omitempty"`
}

// SyncWindowList is the result of dococd.syncwindow.list.
type SyncWindowList struct {
	Time        string       `json:"time,omitempty"`
	SyncWindows []SyncWindow `json:"syncWindows"`
}

// SyncWindow is one sync window (deployment time window).
type SyncWindow struct {
	Name        string `json:"name"`
	Kind        string `json:"kind,omitempty"`
	Schedule    string `json:"schedule,omitempty"`
	Duration    string `json:"duration,omitempty"`
	Timezone    string `json:"timezone,omitempty"`
	ManualSync  bool   `json:"manualSync"`
	Active      bool   `json:"active"`
	ActiveSince string `json:"activeSince,omitempty"`
	ActiveUntil string `json:"activeUntil,omitempty"`
	NextStart   string `json:"nextStart,omitempty"`
}

// --- Upstream structs (unknown fields are ignored) ---

// apiEnvelope is doco-cd's response envelope: {"content": ..., "job_id": ...}.
type apiEnvelope struct {
	Content json.RawMessage `json:"content"`
}

type apiRunTarget struct {
	Stack   string `json:"stack"`
	Context string `json:"context"`
}

type apiRun struct {
	JobID       string         `json:"job_id"`
	Trigger     string         `json:"trigger"`
	Status      string         `json:"status"`
	Repository  string         `json:"repository"`
	Target      string         `json:"target"`
	Revision    string         `json:"revision"`
	Deployments []apiRunTarget `json:"deployments"`
	CreatedAt   string         `json:"created_at"`
	StartedAt   string         `json:"started_at"`
	FinishedAt  string         `json:"finished_at"`
	UpdatedAt   string         `json:"updated_at"`
}

// apiProject uses the Docker Compose field names doco-cd passes through.
type apiProject struct {
	Name   string `json:"Name"`
	Status string `json:"Status"`
}

type apiContainer struct {
	Name     string `json:"Name"`
	Project  string `json:"Project"`
	Service  string `json:"Service"`
	Image    string `json:"Image"`
	State    string `json:"State"`
	Status   string `json:"Status"`
	Health   string `json:"Health"`
	ExitCode int    `json:"ExitCode"`
}

type apiJob struct {
	Name       string `json:"name"`
	Context    string `json:"context"`
	Stack      string `json:"stack"`
	Schedule   string `json:"schedule"`
	Status     string `json:"status"`
	Repository string `json:"repository"`
	Enabled    bool   `json:"enabled"`
	LastRunAt  string `json:"last_run_at"`
	NextRunAt  string `json:"next_run_at"`
}

type apiSyncWindow struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Schedule    string `json:"schedule"`
	Duration    string `json:"duration"`
	Timezone    string `json:"timezone"`
	ManualSync  bool   `json:"manual_sync"`
	Active      bool   `json:"active"`
	ActiveSince string `json:"active_since"`
	ActiveUntil string `json:"active_until"`
	NextStart   string `json:"next_start"`
}

type apiSyncReport struct {
	Time    string          `json:"time"`
	Windows []apiSyncWindow `json:"windows"`
}

// decodeContent unwraps doco-cd's envelope and decodes its content into out.
// A missing or null content leaves out unchanged (an empty list).
func decodeContent(body []byte, out any) error {
	var env apiEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return errors.New("unexpected response shape")
	}
	if len(env.Content) == 0 || string(env.Content) == "null" {
		return nil
	}
	if err := json.Unmarshal(env.Content, out); err != nil {
		return errors.New("unexpected content shape")
	}
	return nil
}

// clean removes control characters and shortens s to maxFieldLen runes.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > maxFieldLen {
		s = string(r[:maxFieldLen])
	}
	return s
}

// cleanTime normalises an RFC 3339 timestamp to UTC; anything else is dropped.
func cleanTime(s string) string {
	if s == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func mapHealth(content string) (Health, error) {
	st := clean(content)
	if st == "" {
		return Health{}, errors.New("health status missing")
	}
	return Health{Status: st}, nil
}

func mapRun(in apiRun) (Run, error) {
	if !runIDRE.MatchString(in.JobID) {
		return Run{}, errors.New("run has an invalid id")
	}
	deps := []RunDeployment{}
	for _, d := range in.Deployments {
		deps = append(deps, RunDeployment{Stack: clean(d.Stack), Context: clean(d.Context)})
		if len(deps) == maxListItems {
			break
		}
	}
	return Run{
		ID:          in.JobID,
		Trigger:     clean(in.Trigger),
		Status:      clean(in.Status),
		Repository:  clean(in.Repository),
		Target:      clean(in.Target),
		Revision:    clean(in.Revision),
		Deployments: deps,
		CreatedAt:   cleanTime(in.CreatedAt),
		StartedAt:   cleanTime(in.StartedAt),
		FinishedAt:  cleanTime(in.FinishedAt),
		UpdatedAt:   cleanTime(in.UpdatedAt),
	}, nil
}

// mapRuns maps, filters by repositories (all when empty), sorts newest first
// and caps the list at limit.
func mapRuns(in []apiRun, repos []string, limit int) (RunList, error) {
	out := RunList{Runs: []Run{}}
	for _, r := range in {
		m, err := mapRun(r)
		if err != nil {
			return RunList{}, err
		}
		if !repoAllowed(repos, m.Repository) {
			continue
		}
		out.Runs = append(out.Runs, m)
	}
	sort.SliceStable(out.Runs, func(i, j int) bool {
		a, b := out.Runs[i], out.Runs[j]
		if a.CreatedAt != b.CreatedAt {
			return a.CreatedAt > b.CreatedAt
		}
		return a.ID < b.ID
	})
	if len(out.Runs) > limit {
		out.Runs = out.Runs[:limit]
	}
	return out, nil
}

func mapProjects(in []apiProject) (ProjectList, error) {
	out := ProjectList{Projects: []Project{}}
	for _, p := range in {
		if !projectNameRE.MatchString(p.Name) {
			return ProjectList{}, errors.New("project has an invalid name")
		}
		out.Projects = append(out.Projects, Project{Name: p.Name, Status: clean(p.Status)})
	}
	sort.SliceStable(out.Projects, func(i, j int) bool { return out.Projects[i].Name < out.Projects[j].Name })
	if len(out.Projects) > maxListItems {
		out.Projects = out.Projects[:maxListItems]
	}
	return out, nil
}

// mapProjectDetail maps the containers of project name. Containers that name
// another project are rejected as an upstream error.
func mapProjectDetail(name string, in []apiContainer) (ProjectDetail, error) {
	out := ProjectDetail{Name: name, Containers: []Container{}}
	for _, c := range in {
		if c.Project != "" && c.Project != name {
			return ProjectDetail{}, errors.New("container of another project")
		}
		cn := clean(c.Name)
		if cn == "" {
			return ProjectDetail{}, errors.New("container has no name")
		}
		out.Containers = append(out.Containers, Container{
			Name:     cn,
			Service:  clean(c.Service),
			Image:    clean(c.Image),
			State:    clean(c.State),
			Status:   clean(c.Status),
			Health:   clean(c.Health),
			ExitCode: c.ExitCode,
		})
	}
	sort.SliceStable(out.Containers, func(i, j int) bool { return out.Containers[i].Name < out.Containers[j].Name })
	if len(out.Containers) > maxListItems {
		out.Containers = out.Containers[:maxListItems]
	}
	return out, nil
}

// mapJobs maps, filters by repositories (all when empty) and sorts by context
// and name.
func mapJobs(in []apiJob, repos []string) (JobList, error) {
	out := JobList{Jobs: []Job{}}
	for _, j := range in {
		name := clean(j.Name)
		if name == "" {
			return JobList{}, errors.New("job has no name")
		}
		m := Job{
			Name:       name,
			Context:    clean(j.Context),
			Stack:      clean(j.Stack),
			Schedule:   clean(j.Schedule),
			Status:     clean(j.Status),
			Repository: clean(j.Repository),
			Enabled:    j.Enabled,
			LastRunAt:  cleanTime(j.LastRunAt),
			NextRunAt:  cleanTime(j.NextRunAt),
		}
		if !repoAllowed(repos, m.Repository) {
			continue
		}
		out.Jobs = append(out.Jobs, m)
	}
	sort.SliceStable(out.Jobs, func(i, j int) bool {
		a, b := out.Jobs[i], out.Jobs[j]
		if a.Context != b.Context {
			return a.Context < b.Context
		}
		return a.Name < b.Name
	})
	if len(out.Jobs) > maxListItems {
		out.Jobs = out.Jobs[:maxListItems]
	}
	return out, nil
}

func mapSyncWindows(in apiSyncReport) (SyncWindowList, error) {
	out := SyncWindowList{Time: cleanTime(in.Time), SyncWindows: []SyncWindow{}}
	for _, w := range in.Windows {
		name := clean(w.Name)
		if name == "" {
			return SyncWindowList{}, errors.New("sync window has no name")
		}
		out.SyncWindows = append(out.SyncWindows, SyncWindow{
			Name:        name,
			Kind:        clean(w.Kind),
			Schedule:    clean(w.Schedule),
			Duration:    clean(w.Duration),
			Timezone:    clean(w.Timezone),
			ManualSync:  w.ManualSync,
			Active:      w.Active,
			ActiveSince: cleanTime(w.ActiveSince),
			ActiveUntil: cleanTime(w.ActiveUntil),
			NextStart:   cleanTime(w.NextStart),
		})
	}
	sort.SliceStable(out.SyncWindows, func(i, j int) bool { return out.SyncWindows[i].Name < out.SyncWindows[j].Name })
	if len(out.SyncWindows) > maxListItems {
		out.SyncWindows = out.SyncWindows[:maxListItems]
	}
	return out, nil
}

// repoAllowed reports whether repo passes the endpoint's repository list. An
// empty list allows everything.
func repoAllowed(repos []string, repo string) bool {
	if len(repos) == 0 {
		return true
	}
	for _, r := range repos {
		if r == repo {
			return true
		}
	}
	return false
}
