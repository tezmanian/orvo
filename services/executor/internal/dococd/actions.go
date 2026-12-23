package dococd

import (
	"context"
	"fmt"
	"strconv"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// Read-only action names (viewer, not destructive). The target of every
// action is the endpoint name from dococd.json.
const (
	ActionHealth         = "dococd.api.health"
	ActionRunList        = "dococd.run.list"
	ActionRunGet         = "dococd.run.get"
	ActionProjectList    = "dococd.project.list"
	ActionProjectGet     = "dococd.project.get"
	ActionJobList        = "dococd.job.list"
	ActionSyncWindowList = "dococd.syncwindow.list"
)

// Register builds a client per endpoint and registers the read-only doco-cd
// actions. An endpoint whose vault entry is missing or malformed is an error.
func Register(reg *action.Registry, endpoints []Endpoint, secrets SecretSource) error {
	clients := make(map[string]*Client, len(endpoints))
	for _, ep := range endpoints {
		c, err := NewClient(ep, secrets)
		if err != nil {
			return fmt.Errorf("dococd endpoint %q: %w", ep.Name, err)
		}
		clients[ep.Name] = c
	}
	return registerClients(reg, clients)
}

func contextField() action.Field {
	return action.Field{Name: "context", Type: action.String, MinLen: 1, MaxLen: 63, Pattern: contextNameRE}
}

func projectField(required bool) action.Field {
	return action.Field{Name: "project", Type: action.String, Required: required, MinLen: 1, MaxLen: 100, Pattern: projectNameRE}
}

func registerClients(reg *action.Registry, clients map[string]*Client) error {
	lookup := func(call action.Call) (*Client, error) {
		c, ok := clients[call.Target]
		if !ok {
			return nil, &action.Error{Code: action.CodeNotFound, Message: "unknown doco-cd endpoint", Reason: "endpoint not configured"}
		}
		return c, nil
	}
	// simple builds a parameterless viewer action.
	simple := func(name string, fn func(context.Context, *Client) (any, error)) action.Spec {
		return action.Spec{
			Name:    name,
			MinRole: action.RoleViewer,
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				return fn(ctx, c)
			},
		}
	}
	specs := []action.Spec{
		simple(ActionHealth, func(ctx context.Context, c *Client) (any, error) { return c.Health(ctx) }),
		{
			Name:    ActionRunList,
			MinRole: action.RoleViewer,
			Schema: action.Schema{
				{Name: "limit", Type: action.Int, Min: 1, Max: maxRunLimit},
				{Name: "status", Type: action.Enum, Enum: runStatuses},
				{Name: "trigger", Type: action.Enum, Enum: runTriggers},
				projectField(false),
				contextField(),
			},
			// Four keys is the maximum; trigger is left out of the audit.
			AuditKeys: []string{"limit", "status", "project", "context"},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				q := RunQuery{
					Limit:   int(call.Params.Int("limit")),
					Status:  call.Params.String("status"),
					Trigger: call.Params.String("trigger"),
					Project: call.Params.String("project"),
					Context: call.Params.String("context"),
				}
				if q.Limit != 0 {
					action.AddAuditDetail(ctx, "limit", strconv.Itoa(q.Limit))
				}
				action.AddAuditDetail(ctx, "status", q.Status)
				action.AddAuditDetail(ctx, "project", q.Project)
				action.AddAuditDetail(ctx, "context", q.Context)
				return c.ListRuns(ctx, q)
			},
		},
		{
			Name:    ActionRunGet,
			MinRole: action.RoleViewer,
			Schema: action.Schema{
				{Name: "id", Type: action.String, Required: true, MinLen: 1, MaxLen: 64, Pattern: runIDRE},
			},
			AuditKeys: []string{"id"},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				id := call.Params.String("id")
				action.AddAuditDetail(ctx, "id", id)
				return c.GetRun(ctx, id)
			},
		},
		{
			Name:      ActionProjectList,
			MinRole:   action.RoleViewer,
			Schema:    action.Schema{contextField()},
			AuditKeys: []string{"context"},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				dc := call.Params.String("context")
				action.AddAuditDetail(ctx, "context", dc)
				return c.ListProjects(ctx, dc)
			},
		},
		{
			Name:    ActionProjectGet,
			MinRole: action.RoleViewer,
			Schema: action.Schema{
				{Name: "name", Type: action.String, Required: true, MinLen: 1, MaxLen: 100, Pattern: projectNameRE},
				contextField(),
			},
			AuditKeys: []string{"name", "context"},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				name, dc := call.Params.String("name"), call.Params.String("context")
				action.AddAuditDetail(ctx, "name", name)
				action.AddAuditDetail(ctx, "context", dc)
				return c.GetProject(ctx, name, dc)
			},
		},
		simple(ActionJobList, func(ctx context.Context, c *Client) (any, error) { return c.ListJobs(ctx) }),
		simple(ActionSyncWindowList, func(ctx context.Context, c *Client) (any, error) { return c.ListSyncWindows(ctx) }),
	}
	for _, s := range specs {
		if err := reg.Register(s); err != nil {
			return err
		}
	}
	return nil
}
