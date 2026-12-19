package proxmox

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
)

// nodeNameRE restricts node names (host names) so they cannot carry path
// separators or query syntax.
var nodeNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`)

// Guest types.
const (
	TypeQEMU = "qemu"
	TypeLXC  = "lxc"
)

// Vmid bounds (Proxmox allows 100..999999999).
const (
	minVMID = 100
	maxVMID = 999999999
)

var (
	nodeStatuses  = map[string]bool{"online": true, "offline": true, "unknown": true}
	guestStatuses = map[string]bool{"running": true, "stopped": true, "paused": true, "suspended": true, "unknown": true}
)

// --- Output DTOs (stable, returned to callers) ---

// ClusterStatus is the result of proxmox.cluster.status. Name is empty and
// Clustered false for a standalone node.
type ClusterStatus struct {
	Name      string        `json:"name"`
	Clustered bool          `json:"clustered"`
	Quorate   bool          `json:"quorate"`
	Nodes     []ClusterNode `json:"nodes"`
}

// ClusterNode is one node entry of the cluster status.
type ClusterNode struct {
	Name   string `json:"name"`
	Online bool   `json:"online"`
	Local  bool   `json:"local"`
}

// NodeList is the result of proxmox.node.list.
type NodeList struct {
	Nodes []NodeSummary `json:"nodes"`
}

// NodeSummary is one node. Offline nodes report zero metrics.
type NodeSummary struct {
	Name          string  `json:"name"`
	Status        string  `json:"status"`
	CPU           float64 `json:"cpu"`
	MaxCPU        int64   `json:"maxcpu"`
	Mem           int64   `json:"mem"`
	MaxMem        int64   `json:"maxmem"`
	UptimeSeconds int64   `json:"uptimeSeconds"`
}

// GuestList is the result of proxmox.guest.list (qemu and lxc together).
type GuestList struct {
	Guests []GuestSummary `json:"guests"`
}

// GuestSummary is one VM or container.
type GuestSummary struct {
	VMID          int64   `json:"vmid"`
	Name          string  `json:"name"`
	Node          string  `json:"node"`
	Type          string  `json:"type"`
	Status        string  `json:"status"`
	CPU           float64 `json:"cpu"`
	Mem           int64   `json:"mem"`
	MaxMem        int64   `json:"maxmem"`
	UptimeSeconds int64   `json:"uptimeSeconds"`
	Template      bool    `json:"template"`
}

// GuestStatus is the result of proxmox.guest.status.
type GuestStatus struct {
	VMID          int64   `json:"vmid"`
	Name          string  `json:"name"`
	Node          string  `json:"node"`
	Type          string  `json:"type"`
	Status        string  `json:"status"`
	CPU           float64 `json:"cpu"`
	CPUs          int64   `json:"cpus"`
	Mem           int64   `json:"mem"`
	MaxMem        int64   `json:"maxmem"`
	UptimeSeconds int64   `json:"uptimeSeconds"`
}

// --- Upstream structs (explicit; unknown fields are ignored) ---

type apiClusterItem struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Quorate *int   `json:"quorate"`
	Online  *int   `json:"online"`
	Local   *int   `json:"local"`
}

type apiNode struct {
	Node   string   `json:"node"`
	Status string   `json:"status"`
	CPU    *float64 `json:"cpu"`
	MaxCPU *int64   `json:"maxcpu"`
	Mem    *int64   `json:"mem"`
	MaxMem *int64   `json:"maxmem"`
	Uptime *int64   `json:"uptime"`
}

type apiResource struct {
	Type     string   `json:"type"`
	VMID     *int64   `json:"vmid"`
	Name     string   `json:"name"`
	Node     string   `json:"node"`
	Status   string   `json:"status"`
	CPU      *float64 `json:"cpu"`
	Mem      *int64   `json:"mem"`
	MaxMem   *int64   `json:"maxmem"`
	Uptime   *int64   `json:"uptime"`
	Template *int     `json:"template"`
}

// apiTaskStatus is GET /nodes/{node}/tasks/{upid}/status. Unknown fields are
// dropped.
type apiTaskStatus struct {
	Status     string `json:"status"`
	ExitStatus string `json:"exitstatus"`
}

type apiGuestStatus struct {
	VMID   *int64   `json:"vmid"`
	Name   string   `json:"name"`
	Status string   `json:"status"`
	CPU    *float64 `json:"cpu"`
	CPUs   *int64   `json:"cpus"`
	Mem    *int64   `json:"mem"`
	MaxMem *int64   `json:"maxmem"`
	Uptime *int64   `json:"uptime"`
}

// --- Validation helpers ---

func flag(v *int, field string) (bool, error) {
	if v == nil {
		return false, nil
	}
	if *v != 0 && *v != 1 {
		return false, fmt.Errorf("%s must be 0 or 1", field)
	}
	return *v == 1, nil
}

func nonNegInt(v *int64, field string) (int64, error) {
	if v == nil {
		return 0, nil
	}
	if *v < 0 {
		return 0, fmt.Errorf("%s must not be negative", field)
	}
	return *v, nil
}

func nonNegFloat(v *float64, field string) (float64, error) {
	if v == nil {
		return 0, nil
	}
	if !(*v >= 0) { // also rejects NaN
		return 0, fmt.Errorf("%s must not be negative", field)
	}
	return *v, nil
}

func validName(name string) error {
	if len(name) > 255 {
		return errors.New("name too long")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return errors.New("name contains control characters")
		}
	}
	return nil
}

// --- Mapping ---

func mapClusterStatus(in []apiClusterItem) (ClusterStatus, error) {
	out := ClusterStatus{Nodes: []ClusterNode{}}
	seenCluster := false
	for _, it := range in {
		switch it.Type {
		case "cluster":
			if seenCluster {
				return ClusterStatus{}, errors.New("more than one cluster entry")
			}
			seenCluster = true
			if it.Name == "" || validName(it.Name) != nil {
				return ClusterStatus{}, errors.New("invalid cluster name")
			}
			if it.Quorate == nil {
				return ClusterStatus{}, errors.New("cluster entry without quorate")
			}
			q, err := flag(it.Quorate, "quorate")
			if err != nil {
				return ClusterStatus{}, err
			}
			out.Name, out.Clustered, out.Quorate = it.Name, true, q
		case "node":
			if !nodeNameRE.MatchString(it.Name) {
				return ClusterStatus{}, errors.New("invalid node name")
			}
			if it.Online == nil {
				return ClusterStatus{}, errors.New("node entry without online")
			}
			online, err := flag(it.Online, "online")
			if err != nil {
				return ClusterStatus{}, err
			}
			local, err := flag(it.Local, "local")
			if err != nil {
				return ClusterStatus{}, err
			}
			out.Nodes = append(out.Nodes, ClusterNode{Name: it.Name, Online: online, Local: local})
		default:
			return ClusterStatus{}, errors.New("unknown cluster status entry type")
		}
	}
	if len(out.Nodes) == 0 {
		return ClusterStatus{}, errors.New("cluster status has no nodes")
	}
	sort.Slice(out.Nodes, func(i, j int) bool { return out.Nodes[i].Name < out.Nodes[j].Name })
	return out, nil
}

func mapNodes(in []apiNode) (NodeList, error) {
	out := NodeList{Nodes: make([]NodeSummary, 0, len(in))}
	for _, n := range in {
		if !nodeNameRE.MatchString(n.Node) {
			return NodeList{}, errors.New("invalid node name")
		}
		if !nodeStatuses[n.Status] {
			return NodeList{}, errors.New("invalid node status")
		}
		var s NodeSummary
		var err error
		s.Name, s.Status = n.Node, n.Status
		if s.CPU, err = nonNegFloat(n.CPU, "cpu"); err != nil {
			return NodeList{}, err
		}
		if s.MaxCPU, err = nonNegInt(n.MaxCPU, "maxcpu"); err != nil {
			return NodeList{}, err
		}
		if s.Mem, err = nonNegInt(n.Mem, "mem"); err != nil {
			return NodeList{}, err
		}
		if s.MaxMem, err = nonNegInt(n.MaxMem, "maxmem"); err != nil {
			return NodeList{}, err
		}
		if s.UptimeSeconds, err = nonNegInt(n.Uptime, "uptime"); err != nil {
			return NodeList{}, err
		}
		out.Nodes = append(out.Nodes, s)
	}
	sort.Slice(out.Nodes, func(i, j int) bool { return out.Nodes[i].Name < out.Nodes[j].Name })
	return out, nil
}

func validVMID(v *int64) (int64, error) {
	if v == nil {
		return 0, errors.New("missing vmid")
	}
	if *v < minVMID || *v > maxVMID {
		return 0, errors.New("vmid out of range")
	}
	return *v, nil
}

func mapGuests(in []apiResource) (GuestList, error) {
	out := GuestList{Guests: make([]GuestSummary, 0, len(in))}
	for _, r := range in {
		if r.Type != TypeQEMU && r.Type != TypeLXC {
			return GuestList{}, errors.New("invalid resource type")
		}
		vmid, err := validVMID(r.VMID)
		if err != nil {
			return GuestList{}, err
		}
		if !nodeNameRE.MatchString(r.Node) {
			return GuestList{}, errors.New("invalid node name")
		}
		if !guestStatuses[r.Status] {
			return GuestList{}, errors.New("invalid guest status")
		}
		if err := validName(r.Name); err != nil {
			return GuestList{}, err
		}
		g := GuestSummary{VMID: vmid, Name: r.Name, Node: r.Node, Type: r.Type, Status: r.Status}
		if g.CPU, err = nonNegFloat(r.CPU, "cpu"); err != nil {
			return GuestList{}, err
		}
		if g.Mem, err = nonNegInt(r.Mem, "mem"); err != nil {
			return GuestList{}, err
		}
		if g.MaxMem, err = nonNegInt(r.MaxMem, "maxmem"); err != nil {
			return GuestList{}, err
		}
		if g.UptimeSeconds, err = nonNegInt(r.Uptime, "uptime"); err != nil {
			return GuestList{}, err
		}
		if g.Template, err = flag(r.Template, "template"); err != nil {
			return GuestList{}, err
		}
		out.Guests = append(out.Guests, g)
	}
	sort.Slice(out.Guests, func(i, j int) bool {
		if out.Guests[i].VMID != out.Guests[j].VMID {
			return out.Guests[i].VMID < out.Guests[j].VMID
		}
		return out.Guests[i].Node < out.Guests[j].Node
	})
	return out, nil
}

func mapGuestStatus(in apiGuestStatus, node, typ string, wantVMID int64) (GuestStatus, error) {
	vmid, err := validVMID(in.VMID)
	if err != nil {
		return GuestStatus{}, err
	}
	if vmid != wantVMID {
		return GuestStatus{}, errors.New("vmid does not match the request")
	}
	if !guestStatuses[in.Status] {
		return GuestStatus{}, errors.New("invalid guest status")
	}
	if err := validName(in.Name); err != nil {
		return GuestStatus{}, err
	}
	g := GuestStatus{VMID: vmid, Name: in.Name, Node: node, Type: typ, Status: in.Status}
	if g.CPU, err = nonNegFloat(in.CPU, "cpu"); err != nil {
		return GuestStatus{}, err
	}
	if g.CPUs, err = nonNegInt(in.CPUs, "cpus"); err != nil {
		return GuestStatus{}, err
	}
	if g.Mem, err = nonNegInt(in.Mem, "mem"); err != nil {
		return GuestStatus{}, err
	}
	if g.MaxMem, err = nonNegInt(in.MaxMem, "maxmem"); err != nil {
		return GuestStatus{}, err
	}
	if g.UptimeSeconds, err = nonNegInt(in.Uptime, "uptime"); err != nil {
		return GuestStatus{}, err
	}
	return g, nil
}
