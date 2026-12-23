package kubernetes

import (
	"time"
	"unicode/utf8"
)

const maxStringLen = 253

// ClusterEntry is one entry of k8s.cluster.list. It deliberately has only the
// name: never credentialRef, server URL, CA data or timeouts.
type ClusterEntry struct {
	Name string `json:"name"`
}

// ClusterList is the result of k8s.cluster.list, sorted by name.
type ClusterList struct {
	Clusters []ClusterEntry `json:"clusters"`
}

// NamespaceSummary is one entry of k8s.namespace.list.
type NamespaceSummary struct {
	Name      string `json:"name"`
	Phase     string `json:"phase"`
	CreatedAt string `json:"createdAt,omitempty"`
}

// NamespaceList is the result of k8s.namespace.list. Truncated is set if the
// cluster has more namespaces than the list holds.
type NamespaceList struct {
	Namespaces []NamespaceSummary `json:"namespaces"`
	Truncated  bool               `json:"truncated"`
}

// WorkloadSummary is one entry of k8s.workload.list. Replicas is the desired
// count; for DaemonSets the desired number of scheduled pods.
type WorkloadSummary struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Replicas  int64  `json:"replicas"`
	Ready     int64  `json:"ready"`
	CreatedAt string `json:"createdAt,omitempty"`
}

// WorkloadList is the result of k8s.workload.list.
type WorkloadList struct {
	Workloads []WorkloadSummary `json:"workloads"`
	Truncated bool              `json:"truncated"`
}

// PodSummary is one entry of k8s.pod.list.
type PodSummary struct {
	Name       string `json:"name"`
	Namespace  string `json:"namespace"`
	Phase      string `json:"phase"`
	Node       string `json:"node,omitempty"`
	Ready      int    `json:"ready"`
	Containers int    `json:"containers"`
	Restarts   int64  `json:"restarts"`
	CreatedAt  string `json:"createdAt,omitempty"`
}

// PodList is the result of k8s.pod.list.
type PodList struct {
	Pods      []PodSummary `json:"pods"`
	Truncated bool         `json:"truncated"`
}

// Upstream shapes. Only the fields that are mapped are declared; everything
// else in the response (annotations, env, ...) is dropped by the decoder.

type objectMeta struct {
	Name              string `json:"name"`
	Namespace         string `json:"namespace"`
	CreationTimestamp string `json:"creationTimestamp"`
}

type listMeta struct {
	Continue string `json:"continue"`
}

type namespaceIn struct {
	Metadata objectMeta      `json:"metadata"`
	Status   namespaceStatus `json:"status"`
}

type namespaceStatus struct {
	Phase string `json:"phase"`
}

type namespaceListIn struct {
	Metadata listMeta      `json:"metadata"`
	Items    []namespaceIn `json:"items"`
}

type workloadIn struct {
	Metadata objectMeta     `json:"metadata"`
	Spec     workloadSpec   `json:"spec"`
	Status   workloadStatus `json:"status"`
}

type workloadSpec struct {
	Replicas *int64 `json:"replicas"`
}

type workloadStatus struct {
	ReadyReplicas          int64 `json:"readyReplicas"`
	NumberReady            int64 `json:"numberReady"`
	DesiredNumberScheduled int64 `json:"desiredNumberScheduled"`
}

type workloadListIn struct {
	Metadata listMeta     `json:"metadata"`
	Items    []workloadIn `json:"items"`
}

type podIn struct {
	Metadata objectMeta `json:"metadata"`
	Spec     podSpec    `json:"spec"`
	Status   podStatus  `json:"status"`
}

type podSpec struct {
	NodeName string `json:"nodeName"`
}

type podStatus struct {
	Phase             string            `json:"phase"`
	ContainerStatuses []containerStatus `json:"containerStatuses"`
}

type containerStatus struct {
	Ready        bool  `json:"ready"`
	RestartCount int64 `json:"restartCount"`
}

type podListIn struct {
	Metadata listMeta `json:"metadata"`
	Items    []podIn  `json:"items"`
}

func mapNamespaces(in namespaceListIn) NamespaceList {
	out := NamespaceList{Namespaces: []NamespaceSummary{}, Truncated: in.Metadata.Continue != "" || len(in.Items) > maxListItems}
	for _, it := range in.Items {
		if len(out.Namespaces) >= maxListItems {
			break
		}
		out.Namespaces = append(out.Namespaces, NamespaceSummary{
			Name:      clip(it.Metadata.Name),
			Phase:     clip(it.Status.Phase),
			CreatedAt: timestamp(it.Metadata.CreationTimestamp),
		})
	}
	return out
}

func mapWorkloads(in workloadListIn, kind, namespace string) WorkloadList {
	out := WorkloadList{Workloads: []WorkloadSummary{}, Truncated: in.Metadata.Continue != "" || len(in.Items) > maxListItems}
	for _, it := range in.Items {
		if len(out.Workloads) >= maxListItems {
			break
		}
		w := WorkloadSummary{
			Name:      clip(it.Metadata.Name),
			Namespace: namespace,
			Kind:      kind,
			Ready:     it.Status.ReadyReplicas,
			CreatedAt: timestamp(it.Metadata.CreationTimestamp),
		}
		if kind == KindDaemonSet {
			w.Replicas = it.Status.DesiredNumberScheduled
			w.Ready = it.Status.NumberReady
		} else if it.Spec.Replicas != nil {
			w.Replicas = *it.Spec.Replicas
		} else {
			// Kubernetes defaults an unset replica count to 1.
			w.Replicas = 1
		}
		out.Workloads = append(out.Workloads, w)
	}
	return out
}

func mapPods(in podListIn, namespace string) PodList {
	out := PodList{Pods: []PodSummary{}, Truncated: in.Metadata.Continue != "" || len(in.Items) > maxListItems}
	for _, it := range in.Items {
		if len(out.Pods) >= maxListItems {
			break
		}
		p := PodSummary{
			Name:       clip(it.Metadata.Name),
			Namespace:  namespace,
			Phase:      clip(it.Status.Phase),
			Node:       clip(it.Spec.NodeName),
			Containers: len(it.Status.ContainerStatuses),
			CreatedAt:  timestamp(it.Metadata.CreationTimestamp),
		}
		for _, cs := range it.Status.ContainerStatuses {
			if cs.Ready {
				p.Ready++
			}
			p.Restarts += cs.RestartCount
		}
		out.Pods = append(out.Pods, p)
	}
	return out
}

// clip limits s to maxStringLen bytes without cutting a UTF-8 sequence.
func clip(s string) string {
	if len(s) <= maxStringLen {
		return s
	}
	s = s[:maxStringLen]
	for !utf8.ValidString(s) && len(s) > 0 {
		s = s[:len(s)-1]
	}
	return s
}

// timestamp returns an RFC 3339 timestamp or "" if v is not one.
func timestamp(v string) string {
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// RestartResult is the result of k8s.workload.restart.
type RestartResult struct {
	Kind        string `json:"kind"`
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	RestartedAt string `json:"restartedAt"`
}

// ScaleResult is the result of k8s.workload.scale. Replicas is the desired
// count the cluster reports after the change.
type ScaleResult struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Replicas  int64  `json:"replicas"`
}

// workloadPatchIn is the part of a PATCH response that is read (restart).
type workloadPatchIn struct {
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
}

// scaleIn is the part of a scale subresource response that is read.
type scaleIn struct {
	Spec struct {
		Replicas *int64 `json:"replicas"`
	} `json:"spec"`
}
