package docker

import (
	"context"
	"fmt"
	"regexp"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// Action names.
const (
	ActionHostInfo         = "docker.host.info"
	ActionContainerList    = "docker.container.list"
	ActionContainerInspect = "docker.container.inspect"
	ActionContainerStart   = "docker.container.start"
	ActionContainerStop    = "docker.container.stop"
	ActionContainerRestart = "docker.container.restart"
	ActionContainerLogs    = "docker.container.logs"
)

// containerIDRE restricts container identifiers (ID or name) so they cannot
// carry path separators or query syntax.
var containerIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// Register builds a client per endpoint and registers the Docker
// actions. The target of every action is the endpoint name.
func Register(reg *action.Registry, endpoints []Endpoint) error {
	clients := make(map[string]*Client, len(endpoints))
	for _, ep := range endpoints {
		c, err := NewClient(ep)
		if err != nil {
			return fmt.Errorf("docker endpoint %q: %w", ep.Name, err)
		}
		clients[ep.Name] = c
	}
	return registerClients(reg, clients)
}

func registerClients(reg *action.Registry, clients map[string]*Client) error {
	lookup := func(call action.Call) (*Client, error) {
		c, ok := clients[call.Target]
		if !ok {
			return nil, &action.Error{Code: action.CodeNotFound, Message: "unknown docker endpoint", Reason: "endpoint not configured"}
		}
		return c, nil
	}
	specs := []action.Spec{
		{
			Name:    ActionHostInfo,
			MinRole: action.RoleViewer,
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				return c.HostInfo(ctx)
			},
		},
		{
			Name:    ActionContainerList,
			MinRole: action.RoleViewer,
			Schema:  action.Schema{{Name: "all", Type: action.Bool}},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				return c.ListContainers(ctx, call.Params.Bool("all"))
			},
		},
		{
			Name:    ActionContainerInspect,
			MinRole: action.RoleViewer,
			Schema: action.Schema{{
				Name: "id", Type: action.String, Required: true,
				MinLen: 1, MaxLen: 128, Pattern: containerIDRE,
			}},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				return c.InspectContainer(ctx, call.Params.String("id"))
			},
		},
	}
	idField := action.Field{
		Name: "id", Type: action.String, Required: true,
		MinLen: 1, MaxLen: 128, Pattern: containerIDRE,
	}
	containerVerb := func(name, verbName string, destructive bool, state string, do func(*Client, context.Context, string) error) action.Spec {
		return action.Spec{
			Name:        name,
			MinRole:     action.RoleOperator,
			Destructive: destructive,
			Schema:      action.Schema{idField},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				id := call.Params.String("id")
				if err := do(c, ctx, id); err != nil {
					return nil, err
				}
				return ContainerActionResult{ID: id, Action: verbName, State: state}, nil
			},
		}
	}
	specs = append(specs,
		containerVerb(ActionContainerStart, "start", false, "running", (*Client).StartContainer),
		containerVerb(ActionContainerStop, "stop", true, "stopped", (*Client).StopContainer),
		containerVerb(ActionContainerRestart, "restart", true, "running", (*Client).RestartContainer),
		action.Spec{
			Name:    ActionContainerLogs,
			MinRole: action.RoleViewer,
			Schema: action.Schema{
				idField,
				{Name: "follow", Type: action.Bool},
				{Name: "tail", Type: action.Int, Min: 0, Max: maxLogTail},
				{Name: "since", Type: action.Int, Min: 0, Max: maxLogSince},
			},
			StreamHandler: func(ctx context.Context, call action.Call, w action.StreamWriter) (string, error) {
				c, err := lookup(call)
				if err != nil {
					return "", err
				}
				opts := LogOptions{
					Follow: call.Params.Bool("follow"),
					Tail:   defaultLogTail,
					Since:  call.Params.Int("since"),
				}
				if _, ok := call.Params["tail"]; ok {
					opts.Tail = call.Params.Int("tail")
				}
				return c.StreamLogs(ctx, call.Params.String("id"), opts, w)
			},
		},
	)
	for _, s := range specs {
		if err := reg.Register(s); err != nil {
			return err
		}
	}
	return nil
}
