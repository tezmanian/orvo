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

// Write action names (operator). start and poll.trigger are not destructive;
// stop, restart, recreate and job.run are destructive and need a confirmation
// token bound to endpoint, context, project, service and the other params.
// Every call writes an audit entry in the dispatcher.
const (
	ActionProjectStart    = "dococd.project.start"
	ActionProjectStop     = "dococd.project.stop"
	ActionProjectRestart  = "dococd.project.restart"
	ActionProjectRecreate = "dococd.project.recreate"
	ActionPollTrigger     = "dococd.poll.trigger"
	ActionJobRun          = "dococd.job.run"
)

// Register builds a client per endpoint and registers the doco-cd read and write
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
	// projectSpec builds a project write action. destructive actions need a
	// confirmation token; the service parameter exists only when withService.
	projectSpec := func(name string, destructive, withService bool, fn func(context.Context, *Client, string, string, string, int) (any, error)) action.Spec {
		schema := action.Schema{
			{Name: "name", Type: action.String, Required: true, MinLen: 1, MaxLen: 100, Pattern: projectNameRE},
			contextField(),
		}
		keys := []string{"name", "context"}
		if withService {
			schema = append(schema, action.Field{Name: "service", Type: action.String, MinLen: 1, MaxLen: 63, Pattern: serviceNameRE})
			keys = append(keys, "service")
		}
		schema = append(schema, timeoutField())
		return action.Spec{
			Name:        name,
			MinRole:     action.RoleOperator,
			Destructive: destructive,
			Schema:      schema,
			AuditKeys:   keys,
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				n, dc, svc := call.Params.String("name"), call.Params.String("context"), call.Params.String("service")
				action.AddAuditDetail(ctx, "name", n)
				action.AddAuditDetail(ctx, "context", dc)
				action.AddAuditDetail(ctx, "service", svc)
				return fn(ctx, c, n, dc, svc, int(call.Params.Int("timeout")))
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
			},
			AuditKeys: []string{"limit", "status", "trigger"},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				q := RunQuery{
					Limit:   int(call.Params.Int("limit")),
					Status:  call.Params.String("status"),
					Trigger: call.Params.String("trigger"),
				}
				if q.Limit != 0 {
					action.AddAuditDetail(ctx, "limit", strconv.Itoa(q.Limit))
				}
				action.AddAuditDetail(ctx, "status", q.Status)
				action.AddAuditDetail(ctx, "trigger", q.Trigger)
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
		projectSpec(ActionProjectStart, false, false, func(ctx context.Context, c *Client, name, dc, _ string, secs int) (any, error) {
			return c.StartProject(ctx, name, dc, secs)
		}),
		projectSpec(ActionProjectStop, true, false, func(ctx context.Context, c *Client, name, dc, _ string, secs int) (any, error) {
			return c.StopProject(ctx, name, dc, secs)
		}),
		projectSpec(ActionProjectRestart, true, false, func(ctx context.Context, c *Client, name, dc, _ string, secs int) (any, error) {
			return c.RestartProject(ctx, name, dc, secs)
		}),
		projectSpec(ActionProjectRecreate, true, true, func(ctx context.Context, c *Client, name, dc, service string, secs int) (any, error) {
			return c.RecreateProject(ctx, name, dc, service, secs)
		}),
		{
			Name:    ActionPollTrigger,
			MinRole: action.RoleOperator,
			Schema: action.Schema{
				{Name: "name", Type: action.String, Required: true, MinLen: 1, MaxLen: 200, Pattern: repositoryRE},
			},
			AuditKeys: []string{"name"},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				name := call.Params.String("name")
				action.AddAuditDetail(ctx, "name", name)
				return c.TriggerPoll(ctx, name)
			},
		},
		{
			Name:        ActionJobRun,
			MinRole:     action.RoleOperator,
			Destructive: true,
			Schema: action.Schema{
				{Name: "name", Type: action.String, Required: true, MinLen: 1, MaxLen: 100, Pattern: jobNameRE},
				contextField(),
				{Name: "stack", Type: action.String, MinLen: 1, MaxLen: 100, Pattern: projectNameRE},
				{Name: "wait", Type: action.Bool},
				timeoutField(),
			},
			AuditKeys: []string{"name", "context", "stack", "wait"},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				req := JobRunRequest{
					Name:           call.Params.String("name"),
					Context:        call.Params.String("context"),
					Stack:          call.Params.String("stack"),
					Wait:           call.Params.Bool("wait"),
					TimeoutSeconds: int(call.Params.Int("timeout")),
				}
				action.AddAuditDetail(ctx, "name", req.Name)
				action.AddAuditDetail(ctx, "context", req.Context)
				action.AddAuditDetail(ctx, "stack", req.Stack)
				action.AddAuditDetail(ctx, "wait", strconv.FormatBool(req.Wait))
				return c.RunJob(ctx, req)
			},
		},
	}
	for _, s := range specs {
		if err := reg.Register(s); err != nil {
			return err
		}
	}
	return nil
}

// timeoutField is the timeout parameter of the write actions (seconds, 1..120;
// the default applies when it is absent).
func timeoutField() action.Field {
	return action.Field{Name: "timeout", Type: action.Int, Min: 1, Max: maxWriteTimeoutSeconds}
}
