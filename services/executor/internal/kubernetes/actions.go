package kubernetes

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/credstore"
)

// Action names.
const (
	ActionClusterList     = "k8s.cluster.list"
	ActionNamespaceList   = "k8s.namespace.list"
	ActionWorkloadList    = "k8s.workload.list"
	ActionPodList         = "k8s.pod.list"
	ActionPodLogs         = "k8s.pod.logs"
	ActionWorkloadRestart = "k8s.workload.restart"
	ActionWorkloadScale   = "k8s.workload.scale"
)

// ClusterListTarget is the fixed placeholder target of k8s.cluster.list. The
// envelope requires a target, but the action is not bound to a cluster. It
// starts with an underscore, so it can never be a valid cluster name.
const ClusterListTarget = "_clusters"

// Workload kinds accepted by the workload actions.
const (
	KindDeployment  = "deployment"
	KindStatefulSet = "statefulset"
	KindDaemonSet   = "daemonset"
)

// namespaceRE is a DNS-1123 label (Kubernetes namespace names).
var namespaceRE = regexp.MustCompile(`^` + nsPattern + `$`)

// nameRE is a DNS-1123 subdomain (pod and workload names).
var nameRE = regexp.MustCompile(`^` + namePattern + `$`)

// workloadResources maps a kind to its API resource name.
var workloadResources = map[string]string{
	KindDeployment:  "deployments",
	KindStatefulSet: "statefulsets",
	KindDaemonSet:   "daemonsets",
}

// Credentials is the part of the credential store the integration needs.
type Credentials interface {
	List() []credstore.Meta
	Decrypt(id string) ([]byte, error)
}

// Register registers the Kubernetes actions. The target of every action is the
// cluster name; the kubeconfig is loaded from the credential store per call.
func Register(reg *action.Registry, clusters []Cluster, creds Credentials) error {
	byName := make(map[string]Cluster, len(clusters))
	for _, c := range clusters {
		byName[c.Name] = c
	}
	// open builds a client for the target cluster. The caller must Close it.
	open := func(call action.Call) (*Client, error) {
		cl, ok := byName[call.Target]
		if !ok {
			return nil, &action.Error{Code: action.CodeNotFound, Message: "unknown kubernetes cluster", Reason: "cluster not configured"}
		}
		return openCluster(cl, creds)
	}
	nsField := action.Field{Name: "namespace", Type: action.String, Required: true, MinLen: 1, MaxLen: 63, Pattern: namespaceRE}
	nameField := action.Field{Name: "name", Type: action.String, Required: true, MinLen: 1, MaxLen: maxNameLen, Pattern: nameRE}
	specs := []action.Spec{
		{
			// Names only: no client is opened and no credential is read.
			Name:    ActionClusterList,
			MinRole: action.RoleViewer,
			Handler: func(_ context.Context, call action.Call) (any, error) {
				if call.Target != ClusterListTarget {
					return nil, &action.Error{Code: action.CodeInvalidRequest, Message: "invalid target", Reason: "k8s.cluster.list needs the placeholder target"}
				}
				names := make([]string, 0, len(byName))
				for name := range byName {
					names = append(names, name)
				}
				sort.Strings(names)
				out := ClusterList{Clusters: make([]ClusterEntry, 0, len(names))}
				for _, n := range names {
					out.Clusters = append(out.Clusters, ClusterEntry{Name: n})
				}
				return out, nil
			},
		},
		{
			Name:    ActionNamespaceList,
			MinRole: action.RoleViewer,
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := open(call)
				if err != nil {
					return nil, err
				}
				defer c.Close()
				return c.ListNamespaces(ctx)
			},
		},
		{
			Name:    ActionWorkloadList,
			MinRole: action.RoleViewer,
			Schema: action.Schema{
				nsField,
				{Name: "kind", Type: action.Enum, Required: true, Enum: []string{KindDeployment, KindStatefulSet, KindDaemonSet}},
			},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := open(call)
				if err != nil {
					return nil, err
				}
				defer c.Close()
				return c.ListWorkloads(ctx, call.Params.String("namespace"), call.Params.String("kind"))
			},
		},
		{
			Name:    ActionPodList,
			MinRole: action.RoleViewer,
			Schema:  action.Schema{nsField},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := open(call)
				if err != nil {
					return nil, err
				}
				defer c.Close()
				return c.ListPods(ctx, call.Params.String("namespace"))
			},
		},
		{
			Name:        ActionWorkloadRestart,
			MinRole:     action.RoleOperator,
			Destructive: true,
			Schema: action.Schema{
				nsField,
				{Name: "kind", Type: action.Enum, Required: true, Enum: []string{KindDeployment, KindStatefulSet, KindDaemonSet}},
				nameField,
			},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := open(call)
				if err != nil {
					return nil, err
				}
				defer c.Close()
				return c.RestartWorkload(ctx, call.Params.String("namespace"), call.Params.String("kind"), call.Params.String("name"))
			},
		},
		{
			Name:        ActionWorkloadScale,
			MinRole:     action.RoleOperator,
			Destructive: true,
			Schema: action.Schema{
				nsField,
				// DaemonSets have no scale subresource.
				{Name: "kind", Type: action.Enum, Required: true, Enum: []string{KindDeployment, KindStatefulSet}},
				nameField,
				{Name: "replicas", Type: action.Int, Required: true, Min: 0, Max: maxScaleReplicas},
			},
			Handler: func(ctx context.Context, call action.Call) (any, error) {
				c, err := open(call)
				if err != nil {
					return nil, err
				}
				defer c.Close()
				return c.ScaleWorkload(ctx, call.Params.String("namespace"), call.Params.String("kind"), call.Params.String("name"), call.Params.Int("replicas"))
			},
		},
		{
			// Logs may contain secrets; the viewer role is the same decision as
			// for docker.container.logs (ADR 0016).
			Name:    ActionPodLogs,
			MinRole: action.RoleViewer,
			Schema: action.Schema{
				nsField,
				{Name: "pod", Type: action.String, Required: true, MinLen: 1, MaxLen: maxNameLen, Pattern: nameRE},
				{Name: "container", Type: action.String, MinLen: 1, MaxLen: 63, Pattern: namespaceRE},
				{Name: "follow", Type: action.Bool},
				{Name: "tail", Type: action.Int, Min: 0, Max: maxLogTail},
				{Name: "since", Type: action.Int, Min: 0, Max: maxLogSince},
			},
			StreamHandler: func(ctx context.Context, call action.Call, w action.StreamWriter) (string, error) {
				c, err := open(call)
				if err != nil {
					return "", err
				}
				defer c.Close()
				opts := LogOptions{
					Container: call.Params.String("container"),
					Follow:    call.Params.Bool("follow"),
					Tail:      defaultLogTail,
					Since:     call.Params.Int("since"),
				}
				if _, ok := call.Params["tail"]; ok {
					opts.Tail = call.Params.Int("tail")
				}
				return c.StreamLogs(ctx, call.Params.String("namespace"), call.Params.String("pod"), opts, w)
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

// openCluster loads and validates the kubeconfig of a cluster and builds a
// client. Errors are generic; the secret never appears in them.
func openCluster(cl Cluster, creds Credentials) (*Client, error) {
	unavailable := func(reason string) *action.Error {
		return &action.Error{Code: action.CodeUpstreamUnavailable, Message: "cluster credential unavailable", Reason: reason}
	}
	var meta *credstore.Meta
	for _, m := range creds.List() {
		if m.ID == cl.CredentialRef {
			meta = &m
			break
		}
	}
	if meta == nil {
		return nil, unavailable("credential not found")
	}
	if meta.Type != credstore.TypeKubeconfig {
		return nil, unavailable("credential is not of type kubeconfig")
	}
	secret, err := creds.Decrypt(cl.CredentialRef)
	if err != nil {
		return nil, unavailable("credential cannot be decrypted")
	}
	cfg, err := ParseKubeconfig(secret)
	if err != nil {
		return nil, unavailable(fmt.Sprintf("kubeconfig rejected: %v", err))
	}
	c, err := NewClient(cfg, WithTimeout(cl.timeout()))
	if err != nil {
		return nil, unavailable("client cannot be built")
	}
	return c, nil
}

// ListNamespaces returns the namespaces of the cluster.
func (c *Client) ListNamespaces(ctx context.Context) (NamespaceList, error) {
	var in namespaceListIn
	if err := c.get(ctx, "/api/v1/namespaces", maxListItems, &in); err != nil {
		return NamespaceList{}, err
	}
	return mapNamespaces(in), nil
}

// ListWorkloads returns the deployments, statefulsets or daemonsets of a
// namespace.
func (c *Client) ListWorkloads(ctx context.Context, namespace, kind string) (WorkloadList, error) {
	res, ok := workloadResources[kind]
	if !ok || !namespaceRE.MatchString(namespace) {
		return WorkloadList{}, &action.Error{Code: action.CodeInvalidParams, Message: "invalid namespace or kind"}
	}
	var in workloadListIn
	if err := c.get(ctx, "/apis/apps/v1/namespaces/"+url.PathEscape(namespace)+"/"+res, maxListItems, &in); err != nil {
		return WorkloadList{}, err
	}
	return mapWorkloads(in, kind, namespace), nil
}

// ListPods returns the pods of a namespace.
func (c *Client) ListPods(ctx context.Context, namespace string) (PodList, error) {
	if !namespaceRE.MatchString(namespace) {
		return PodList{}, &action.Error{Code: action.CodeInvalidParams, Message: "invalid namespace"}
	}
	var in podListIn
	if err := c.get(ctx, "/api/v1/namespaces/"+url.PathEscape(namespace)+"/pods", maxListItems, &in); err != nil {
		return PodList{}, err
	}
	return mapPods(in, namespace), nil
}
