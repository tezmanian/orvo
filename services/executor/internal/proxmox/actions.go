package proxmox

import (
	"context"
	"fmt"
	"strconv"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// Read-only action names (viewer, not destructive).
const (
	ActionClusterStatus = "proxmox.cluster.status"
	ActionNodeList      = "proxmox.node.list"
	ActionGuestList     = "proxmox.guest.list"
	ActionGuestStatus   = "proxmox.guest.status"
)

// Power action names (operator). Start is not destructive; shutdown, reboot
// and stop are.
const (
	ActionGuestStart    = "proxmox.guest.start"
	ActionGuestShutdown = "proxmox.guest.shutdown"
	ActionGuestReboot   = "proxmox.guest.reboot"
	ActionGuestStop     = "proxmox.guest.stop"
)

// powerAuditKeys are the non-secret audit details of a power action.
var powerAuditKeys = []string{"node", "type", "vmid", "result"}

func powerSpec(name, verb string, destructive bool, lookup func(action.Call) (*Client, error)) action.Spec {
	return action.Spec{
		Name:        name,
		MinRole:     action.RoleOperator,
		Destructive: destructive,
		Schema: action.Schema{
			{Name: "node", Type: action.String, Required: true, MinLen: 1, MaxLen: 63, Pattern: nodeNameRE},
			{Name: "vmid", Type: action.Int, Required: true, Min: minVMID, Max: maxVMID},
			{Name: "type", Type: action.Enum, Required: true, Enum: []string{TypeQEMU, TypeLXC}},
		},
		AuditKeys: powerAuditKeys,
		Handler: func(ctx context.Context, call action.Call) (any, error) {
			c, err := lookup(call)
			if err != nil {
				return nil, err
			}
			node, typ, vmid := call.Params.String("node"), call.Params.String("type"), call.Params.Int("vmid")
			action.AddAuditDetail(ctx, "node", node)
			action.AddAuditDetail(ctx, "type", typ)
			action.AddAuditDetail(ctx, "vmid", strconv.FormatInt(vmid, 10))
			res, err := c.GuestPower(ctx, node, typ, vmid, verb)
			if err != nil {
				return nil, err
			}
			action.AddAuditDetail(ctx, "result", res.Status)
			return res, nil
		},
	}
}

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
		powerSpec(ActionGuestStart, verbStart, false, lookup),
		powerSpec(ActionGuestShutdown, verbShutdown, true, lookup),
		powerSpec(ActionGuestReboot, verbReboot, true, lookup),
		powerSpec(ActionGuestStop, verbStop, true, lookup),
	}
	for _, s := range specs {
		if err := reg.Register(s); err != nil {
			return err
		}
	}
	return nil
}
