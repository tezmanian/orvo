package docker

import (
	"context"
	"fmt"
	"regexp"
	"sort"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// Action names.
const (
	ActionHostList         = "docker.host.list"
	ActionHostInfo         = "docker.host.info"
	ActionContainerList    = "docker.container.list"
	ActionContainerInspect = "docker.container.inspect"
	ActionContainerStart   = "docker.container.start"
	ActionContainerStop    = "docker.container.stop"
	ActionContainerRestart = "docker.container.restart"
	ActionContainerLogs    = "docker.container.logs"
)

// HostListTarget is the fixed placeholder target of docker.host.list. The
// envelope requires a target, but the action is not bound to an endpoint. It
// starts with an underscore, so it can never be a valid endpoint name.
const HostListTarget = "_hosts"

// HostList is the result of docker.host.list: endpoint names only, never
// sockets, addresses or certificate paths.
type HostList struct {
	Hosts []HostEntry `json:"hosts"`
}

// HostEntry is one configured Docker endpoint.
type HostEntry struct {
	Name string `json:"name"`
}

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
			Name:    ActionHostList,
			MinRole: action.RoleViewer,
			Handler: func(_ context.Context, call action.Call) (any, error) {
				if call.Target != HostListTarget {
					return nil, &action.Error{Code: action.CodeInvalidRequest, Message: "invalid target", Reason: "docker.host.list needs the placeholder target"}
				}
				names := make([]string, 0, len(clients))
				for name := range clients {
					names = append(names, name)
				}
				sort.Strings(names)
				list := HostList{Hosts: make([]HostEntry, 0, len(names))}
				for _, name := range names {
					list.Hosts = append(list.Hosts, HostEntry{Name: name})
				}
				return list, nil
			},
		},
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
