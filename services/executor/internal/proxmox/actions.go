package proxmox

import (
	"context"
	"fmt"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// Action names. All are read-only (viewer, not destructive).
const (
	ActionClusterStatus = "proxmox.cluster.status"
	ActionNodeList      = "proxmox.node.list"
	ActionGuestList     = "proxmox.guest.list"
	ActionGuestStatus   = "proxmox.guest.status"
)

// Register builds a client per cluster and registers the read-only Proxmox
// actions. The target of every action is the cluster name. A cluster whose
// vault entry is missing or malformed is an error.
func Register(reg *action.Registry, clusters []Cluster, secrets SecretSource) error {
	clients := make(map[string]*Client, len(clusters))
	for _, cl := range clusters {
		c, err := NewClient(cl, secrets)
		if err != nil {
			return fmt.Errorf("proxmox cluster %q: %w", cl.Name, err)
		}
		clients[cl.Name] = c
	}
	return registerClients(reg, clients)
}

func registerClients(reg *action.Registry, clients map[string]*Client) error {
	lookup := func(call action.Call) (*Client, error) {
		c, ok := clients[call.Target]
		if !ok {
			return nil, &action.Error{Code: action.CodeNotFound, Message: "unknown proxmox cluster", Reason: "cluster not configured"}
		}
		return c, nil
	}
	specs := []action.Spec{
		{
			Name:    ActionClusterStatus,
			MinRole: action.RoleViewer,
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				return c.ClusterStatus(ctx)
			},
		},
		{
			Name:    ActionNodeList,
			MinRole: action.RoleViewer,
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				return c.ListNodes(ctx)
			},
		},
		{
			Name:    ActionGuestList,
			MinRole: action.RoleViewer,
			Schema: action.Schema{
				{Name: "type", Type: action.Enum, Enum: []string{TypeQEMU, TypeLXC, "all"}},
				{Name: "node", Type: action.String, MinLen: 1, MaxLen: 63, Pattern: nodeNameRE},
			},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				all, err := c.ListGuests(ctx)
				if err != nil {
					return nil, err
				}
				typ, node := call.Params.String("type"), call.Params.String("node")
				out := GuestList{Guests: make([]GuestSummary, 0, len(all.Guests))}
				for _, g := range all.Guests {
					if typ != "" && typ != "all" && g.Type != typ {
						continue
					}
					if node != "" && g.Node != node {
						continue
					}
					out.Guests = append(out.Guests, g)
				}
				return out, nil
			},
		},
		{
			Name:    ActionGuestStatus,
			MinRole: action.RoleViewer,
			Schema: action.Schema{
				{Name: "node", Type: action.String, Required: true, MinLen: 1, MaxLen: 63, Pattern: nodeNameRE},
				{Name: "vmid", Type: action.Int, Required: true, Min: minVMID, Max: maxVMID},
				{Name: "type", Type: action.Enum, Required: true, Enum: []string{TypeQEMU, TypeLXC}},
			},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				return c.GuestStatus(ctx, call.Params.String("node"), call.Params.String("type"), call.Params.Int("vmid"))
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
