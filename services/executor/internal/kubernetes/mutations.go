package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// restartAnnotation is the annotation `kubectl rollout restart` sets. It is
// the only field the restart request writes.
const restartAnnotation = "kubectl.kubernetes.io/restartedAt"

// maxNameLen is the maximum length of a DNS-1123 subdomain.
const maxNameLen = 253

// maxScaleReplicas is the upper limit of k8s.workload.scale (ADR 0016).
const maxScaleReplicas = 50

func validWorkload(namespace, name string) bool {
	return namespaceRE.MatchString(namespace) && nameRE.MatchString(name) && len(name) <= maxNameLen
}

// RestartWorkload triggers a rolling restart: a fixed strategic merge patch
// that sets only the restartedAt annotation of the pod template.
func (c *Client) RestartWorkload(ctx context.Context, namespace, kind, name string) (RestartResult, error) {
	res, ok := workloadResources[kind]
	if !ok || !validWorkload(namespace, name) {
		return RestartResult{}, &action.Error{Code: action.CodeInvalidParams, Message: "invalid namespace, kind or name"}
	}
	at := c.now().UTC().Format(time.RFC3339)
	body, err := json.Marshal(map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{
		"annotations": map[string]string{restartAnnotation: at},
	}}}})
	if err != nil {
		return RestartResult{}, &action.Error{Code: action.CodeInternal, Message: "internal error", Reason: "encode patch failed"}
	}
	var out workloadPatchIn
	path := "/apis/apps/v1/namespaces/" + namespace + "/" + res + "/" + name
	if err := c.patch(ctx, path, contentTypeStrategicMerge, body, &out); err != nil {
		return RestartResult{}, err
	}
	return RestartResult{Kind: kind, Namespace: namespace, Name: name, RestartedAt: at}, nil
}

// ScaleWorkload sets the replica count through the scale subresource with a
// fixed merge patch. DaemonSets have no scale subresource.
func (c *Client) ScaleWorkload(ctx context.Context, namespace, kind, name string, replicas int64) (ScaleResult, error) {
	res, ok := workloadResources[kind]
	if !ok || kind == KindDaemonSet || !validWorkload(namespace, name) || replicas < 0 || replicas > maxScaleReplicas {
		return ScaleResult{}, &action.Error{Code: action.CodeInvalidParams, Message: "invalid namespace, kind, name or replicas"}
	}
	body := []byte(fmt.Sprintf(`{"spec":{"replicas":%d}}`, replicas))
	var out scaleIn
	path := "/apis/apps/v1/namespaces/" + namespace + "/" + res + "/" + name + "/scale"
	if err := c.patch(ctx, path, contentTypeMerge, body, &out); err != nil {
		return ScaleResult{}, err
	}
	got := replicas
	if out.Spec.Replicas != nil {
		got = *out.Spec.Replicas
	}
	return ScaleResult{Kind: kind, Namespace: namespace, Name: name, Replicas: got}, nil
}
