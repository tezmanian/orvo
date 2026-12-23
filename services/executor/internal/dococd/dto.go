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

// Filter enums of dococd.run.list.
var (
	runStatuses = []string{"pending", "running", "success", "failed", "cancelled"}
	runTriggers = []string{"webhook", "poll", "manual", "schedule"}
)

// List limits.
const (
	defaultRunLimit = 20
	maxRunLimit     = 100
	maxListItems    = 500
	maxFieldLen     = 200
)

// --- Output DTOs (stable, returned to callers) ---

// Health is the result of dococd.api.health.
type Health struct {
	Status  string `json:"status"`
	Version string `json:"version,omitempty"`
}

// RunList is the result of dococd.run.list.
type RunList struct {
	Runs []Run `json:"runs"`
}

// Run is one doco-cd deployment run.
type Run struct {
	ID         string `json:"id"`
	Project    string `json:"project"`
	Repository string `json:"repository,omitempty"`
	Status     string `json:"status"`
	Trigger    string `json:"trigger,omitempty"`
	Commit     string `json:"commit,omitempty"`
	StartedAt  string `json:"startedAt,omitempty"`
	FinishedAt string `json:"finishedAt,omitempty"`
}

// ProjectList is the result of dococd.project.list.
type ProjectList struct {
	Projects []Project `json:"projects"`
}

// Project is one deployed compose project.
type Project struct {
	Name       string `json:"name"`
	Repository string `json:"repository,omitempty"`
	Context    string `json:"context,omitempty"`
	Status     string `json:"status,omitempty"`
	Commit     string `json:"commit,omitempty"`
	UpdatedAt  string `json:"updatedAt,omitempty"`
}

// JobList is the result of dococd.job.list.
type JobList struct {
	Jobs []Job `json:"jobs"`
}

// Job is one scheduled (poll) job.
type Job struct {
	ID         string `json:"id"`
	Project    string `json:"project,omitempty"`
	Repository string `json:"repository,omitempty"`
	Schedule   string `json:"schedule,omitempty"`
	Status     string `json:"status,omitempty"`
	LastRunAt  string `json:"lastRunAt,omitempty"`
	NextRunAt  string `json:"nextRunAt,omitempty"`
}

// SyncWindowList is the result of dococd.syncwindow.list.
type SyncWindowList struct {
	SyncWindows []SyncWindow `json:"syncWindows"`
}

// SyncWindow is one sync window (deployment time window).
type SyncWindow struct {
	Name     string `json:"name"`
	Project  string `json:"project,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Schedule string `json:"schedule,omitempty"`
	Duration string `json:"duration,omitempty"`
	Active   bool   `json:"active"`
}

// --- Upstream structs (unknown fields are ignored) ---

type apiHealth struct {
	Status  string `json:"status"`
	Version string `json:"version"`
}

type apiRun struct {
	ID         string `json:"id"`
	Project    string `json:"project"`
	Repository string `json:"repository"`
	Status     string `json:"status"`
	Trigger    string `json:"trigger"`
	Commit     string `json:"commit"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at"`
}

type apiProject struct {
	Name       string `json:"name"`
	Repository string `json:"repository"`
	Context    string `json:"docker_context"`
	Status     string `json:"status"`
	Commit     string `json:"commit"`
	UpdatedAt  string `json:"updated_at"`
}

type apiJob struct {
	ID         string `json:"id"`
	Project    string `json:"project"`
	Repository string `json:"repository"`
	Schedule   string `json:"schedule"`
	Status     string `json:"status"`
	LastRunAt  string `json:"last_run_at"`
	NextRunAt  string `json:"next_run_at"`
}

type apiSyncWindow struct {
	Name     string `json:"name"`
	Project  string `json:"project"`
	Kind     string `json:"kind"`
	Schedule string `json:"schedule"`
	Duration string `json:"duration"`
	Active   bool   `json:"active"`
}

// decodeList decodes a list that doco-cd sends either as a bare JSON array or
// wrapped in an object under key.
func decodeList[T any](body []byte, key string) ([]T, error) {
	trimmed := strings.TrimSpace(string(body))
	var out []T
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, errors.New("unexpected list shape")
		}
		return out, nil
	}
	var wrap map[string]json.RawMessage
	if err := json.Unmarshal(body, &wrap); err != nil {
		return nil, errors.New("unexpected list shape")
	}
	raw, ok := wrap[key]
	if !ok || string(raw) == "null" {
		return nil, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, errors.New("unexpected list shape")
	}
	return out, nil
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

func mapHealth(in apiHealth) (Health, error) {
	st := clean(in.Status)
	if st == "" {
		return Health{}, errors.New("health status missing")
	}
	return Health{Status: st, Version: clean(in.Version)}, nil
}

func mapRun(in apiRun) (Run, error) {
	if !runIDRE.MatchString(in.ID) {
		return Run{}, errors.New("run has an invalid id")
	}
	return Run{
		ID:         in.ID,
		Project:    clean(in.Project),
		Repository: clean(in.Repository),
		Status:     clean(in.Status),
		Trigger:    clean(in.Trigger),
		Commit:     clean(in.Commit),
		StartedAt:  cleanTime(in.StartedAt),
		FinishedAt: cleanTime(in.FinishedAt),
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
		if a.StartedAt != b.StartedAt {
			return a.StartedAt > b.StartedAt
		}
		return a.ID < b.ID
	})
	if len(out.Runs) > limit {
		out.Runs = out.Runs[:limit]
	}
	return out, nil
}

func mapProject(in apiProject) (Project, error) {
	if !projectNameRE.MatchString(in.Name) {
		return Project{}, errors.New("project has an invalid name")
	}
	return Project{
		Name:       in.Name,
		Repository: clean(in.Repository),
		Context:    clean(in.Context),
		Status:     clean(in.Status),
		Commit:     clean(in.Commit),
		UpdatedAt:  cleanTime(in.UpdatedAt),
	}, nil
}

func mapProjects(in []apiProject, repos []string) (ProjectList, error) {
	out := ProjectList{Projects: []Project{}}
	for _, p := range in {
		m, err := mapProject(p)
		if err != nil {
			return ProjectList{}, err
		}
		if !repoAllowed(repos, m.Repository) {
			continue
		}
		out.Projects = append(out.Projects, m)
	}
	sort.SliceStable(out.Projects, func(i, j int) bool { return out.Projects[i].Name < out.Projects[j].Name })
	if len(out.Projects) > maxListItems {
		out.Projects = out.Projects[:maxListItems]
	}
	return out, nil
}

func mapJobs(in []apiJob) (JobList, error) {
	out := JobList{Jobs: []Job{}}
	for _, j := range in {
		id := clean(j.ID)
		if id == "" {
			return JobList{}, errors.New("job has no id")
		}
		out.Jobs = append(out.Jobs, Job{
			ID:         id,
			Project:    clean(j.Project),
			Repository: clean(j.Repository),
			Schedule:   clean(j.Schedule),
			Status:     clean(j.Status),
			LastRunAt:  cleanTime(j.LastRunAt),
			NextRunAt:  cleanTime(j.NextRunAt),
		})
	}
	sort.SliceStable(out.Jobs, func(i, j int) bool { return out.Jobs[i].ID < out.Jobs[j].ID })
	if len(out.Jobs) > maxListItems {
		out.Jobs = out.Jobs[:maxListItems]
	}
	return out, nil
}

func mapSyncWindows(in []apiSyncWindow) (SyncWindowList, error) {
	out := SyncWindowList{SyncWindows: []SyncWindow{}}
	for _, w := range in {
		name := clean(w.Name)
		if name == "" {
			return SyncWindowList{}, errors.New("sync window has no name")
		}
		out.SyncWindows = append(out.SyncWindows, SyncWindow{
			Name:     name,
			Project:  clean(w.Project),
			Kind:     clean(w.Kind),
			Schedule: clean(w.Schedule),
			Duration: clean(w.Duration),
			Active:   w.Active,
		})
	}
	sort.SliceStable(out.SyncWindows, func(i, j int) bool {
		a, b := out.SyncWindows[i], out.SyncWindows[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Project < b.Project
	})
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
