package unifi

import (
	"context"
	"fmt"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// Action names. All of them are read-only.
const (
	ActionSiteList   = "unifi.site.list"
	ActionDeviceList = "unifi.device.list"
	ActionClientList = "unifi.client.list"
)

// Register builds a client per endpoint and registers the read actions. The
// target of every action is the endpoint name. Secrets are read from the
// credential store when a request needs them, not here.
func Register(reg *action.Registry, endpoints []Endpoint, secrets Secrets) error {
	clients := make(map[string]*Client, len(endpoints))
	for _, ep := range endpoints {
		c, err := NewClient(ep, secrets)
		if err != nil {
			return fmt.Errorf("unifi endpoint %q: %w", ep.Name, err)
		}
		clients[ep.Name] = c
	}
	return registerClients(reg, clients)
}

func registerClients(reg *action.Registry, clients map[string]*Client) error {
	lookup := func(call action.Call) (*Client, error) {
		c, ok := clients[call.Target]
		if !ok {
			return nil, &action.Error{Code: action.CodeNotFound, Message: "unknown unifi endpoint", Reason: "endpoint not configured"}
		}
		return c, nil
	}
	siteField := action.Field{Name: "site", Type: action.String, MinLen: 1, MaxLen: 64, Pattern: siteRE}
	specs := []action.Spec{
		{
			Name:    ActionSiteList,
			MinRole: action.RoleViewer,
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				return c.ListSites(ctx)
			},
		},
		{
			Name:    ActionDeviceList,
			MinRole: action.RoleViewer,
			Schema:  action.Schema{siteField},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				return c.ListDevices(ctx, call.Params.String("site"))
			},
		},
		{
			Name:    ActionClientList,
			MinRole: action.RoleViewer,
			Schema:  action.Schema{siteField},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := lookup(call)
				if err != nil {
					return nil, err
				}
				return c.ListClients(ctx, call.Params.String("site"))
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
