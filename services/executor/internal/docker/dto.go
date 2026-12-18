package docker

import (
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits applied when mapping Engine responses.
const (
	maxContainers  = 1000
	maxLabels      = 32
	maxLabelKeyLen = 128
	maxLabelValLen = 256
	maxPorts       = 64
	maxMounts      = 64
	maxNetworks    = 32
	maxStringLen   = 512
)

// HostInfo is the stable DTO of docker.host.info.
type HostInfo struct {
	Name          string          `json:"name"`
	ServerVersion string          `json:"serverVersion"`
	APIVersion    string          `json:"apiVersion"`
	OS            string          `json:"os"`
	OSType        string          `json:"osType"`
	Architecture  string          `json:"architecture"`
	KernelVersion string          `json:"kernelVersion"`
	CPUs          int             `json:"cpus"`
	MemoryBytes   int64           `json:"memoryBytes"`
	Containers    ContainerCounts `json:"containers"`
	Images        int             `json:"images"`
}

// ContainerCounts are the container counters of a host.
type ContainerCounts struct {
	Total   int `json:"total"`
	Running int `json:"running"`
	Paused  int `json:"paused"`
	Stopped int `json:"stopped"`
}

// Port is a published (or exposed) container port.
type Port struct {
	IP          string `json:"ip,omitempty"`
	PrivatePort int    `json:"privatePort"`
	PublicPort  int    `json:"publicPort,omitempty"`
	Type        string `json:"type"`
}

// ContainerSummary is one entry of docker.container.list.
type ContainerSummary struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Image   string            `json:"image"`
	State   string            `json:"state"`
	Status  string            `json:"status"`
	Created time.Time         `json:"created"`
	Ports   []Port            `json:"ports"`
	Labels  map[string]string `json:"labels"`
}

// ContainerList is the result of docker.container.list.
type ContainerList struct {
	Containers []ContainerSummary `json:"containers"`
	Truncated  bool               `json:"truncated,omitempty"`
}

// ContainerState is the runtime state of a container.
type ContainerState struct {
	Status     string     `json:"status"`
	Running    bool       `json:"running"`
	Paused     bool       `json:"paused"`
	Restarting bool       `json:"restarting"`
	ExitCode   int        `json:"exitCode"`
	Health     string     `json:"health,omitempty"`
	StartedAt  *time.Time `json:"startedAt,omitempty"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
}

// RestartPolicy of a container.
type RestartPolicy struct {
	Name              string `json:"name"`
	MaximumRetryCount int    `json:"maximumRetryCount"`
}

// Mount of a container.
type Mount struct {
	Type        string `json:"type"`
	Name        string `json:"name,omitempty"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	ReadWrite   bool   `json:"readWrite"`
}

// Network attachment of a container.
type Network struct {
	Name      string `json:"name"`
	IPAddress string `json:"ipAddress,omitempty"`
	Gateway   string `json:"gateway,omitempty"`
}

// ContainerDetail is the result of docker.container.inspect. It deliberately
// has no environment, command, entrypoint or args (they may contain secrets).
type ContainerDetail struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Image         string            `json:"image"`
	Created       time.Time         `json:"created"`
	State         ContainerState    `json:"state"`
	RestartPolicy RestartPolicy     `json:"restartPolicy"`
	Ports         []Port            `json:"ports"`
	Mounts        []Mount           `json:"mounts"`
	Networks      []Network         `json:"networks"`
	Labels        map[string]string `json:"labels"`
}

// Engine API shapes. Only the fields listed here are decoded; everything else
// (notably Config.Env, Config.Cmd, Config.Entrypoint) is dropped by the JSON
// decoder and can never reach a DTO.

type engineInfo struct {
	Name              string `json:"Name"`
	ServerVersion     string `json:"ServerVersion"`
	OperatingSystem   string `json:"OperatingSystem"`
	OSType            string `json:"OSType"`
	Architecture      string `json:"Architecture"`
	KernelVersion     string `json:"KernelVersion"`
	NCPU              int    `json:"NCPU"`
	MemTotal          int64  `json:"MemTotal"`
	Containers        int    `json:"Containers"`
	ContainersRunning int    `json:"ContainersRunning"`
	ContainersPaused  int    `json:"ContainersPaused"`
	ContainersStopped int    `json:"ContainersStopped"`
	Images            int    `json:"Images"`
}

type enginePort struct {
	IP          string `json:"IP"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort"`
	Type        string `json:"Type"`
}

type engineListItem struct {
	ID      string            `json:"Id"`
	Names   []string          `json:"Names"`
	Image   string            `json:"Image"`
	State   string            `json:"State"`
	Status  string            `json:"Status"`
	Created int64             `json:"Created"`
	Ports   []enginePort      `json:"Ports"`
	Labels  map[string]string `json:"Labels"`
}

type engineInspect struct {
	ID      string `json:"Id"`
	Name    string `json:"Name"`
	Created string `json:"Created"`
	Config  struct {
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
		Tty    bool              `json:"Tty"`
	} `json:"Config"`
	State struct {
		Status     string `json:"Status"`
		Running    bool   `json:"Running"`
		Paused     bool   `json:"Paused"`
		Restarting bool   `json:"Restarting"`
		ExitCode   int    `json:"ExitCode"`
		StartedAt  string `json:"StartedAt"`
		FinishedAt string `json:"FinishedAt"`
		Health     *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	HostConfig struct {
		RestartPolicy struct {
			Name              string `json:"Name"`
			MaximumRetryCount int    `json:"MaximumRetryCount"`
		} `json:"RestartPolicy"`
	} `json:"HostConfig"`
	Mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
		Networks map[string]struct {
			IPAddress string `json:"IPAddress"`
			Gateway   string `json:"Gateway"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// limitLabels copies at most maxLabels labels (sorted by key, so the result is
// deterministic) with capped key and value lengths.
func limitLabels(in map[string]string) map[string]string {
	out := map[string]string{}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(out) >= maxLabels {
			break
		}
		out[truncate(k, maxLabelKeyLen)] = truncate(in[k], maxLabelValLen)
	}
	return out
}

func parseTime(s string) *time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() <= 1 {
		return nil
	}
	t = t.UTC()
	return &t
}

func mapHostInfo(in engineInfo, apiVersion string) HostInfo {
	return HostInfo{
		Name:          truncate(in.Name, maxStringLen),
		ServerVersion: truncate(in.ServerVersion, maxStringLen),
		APIVersion:    truncate(apiVersion, 32),
		OS:            truncate(in.OperatingSystem, maxStringLen),
		OSType:        truncate(in.OSType, 64),
		Architecture:  truncate(in.Architecture, 64),
		KernelVersion: truncate(in.KernelVersion, maxStringLen),
		CPUs:          in.NCPU,
		MemoryBytes:   in.MemTotal,
		Containers: ContainerCounts{
			Total: in.Containers, Running: in.ContainersRunning,
			Paused: in.ContainersPaused, Stopped: in.ContainersStopped,
		},
		Images: in.Images,
	}
}

func mapPort(p enginePort) Port {
	return Port{IP: truncate(p.IP, 64), PrivatePort: p.PrivatePort, PublicPort: p.PublicPort, Type: truncate(p.Type, 16)}
}

func trimName(s string) string { return truncate(strings.TrimPrefix(s, "/"), maxStringLen) }

func mapContainerList(in []engineListItem) ContainerList {
	out := ContainerList{Containers: []ContainerSummary{}}
	for _, c := range in {
		if len(out.Containers) >= maxContainers {
			out.Truncated = true
			break
		}
		name := ""
		if len(c.Names) > 0 {
			name = trimName(c.Names[0])
		}
		ports := []Port{}
		for _, p := range c.Ports {
			if len(ports) >= maxPorts {
				break
			}
			ports = append(ports, mapPort(p))
		}
		out.Containers = append(out.Containers, ContainerSummary{
			ID:      truncate(c.ID, 128),
			Name:    name,
			Image:   truncate(c.Image, maxStringLen),
			State:   truncate(c.State, 64),
			Status:  truncate(c.Status, maxStringLen),
			Created: time.Unix(c.Created, 0).UTC(),
			Ports:   ports,
			Labels:  limitLabels(c.Labels),
		})
	}
	return out
}

func mapContainerDetail(in engineInspect) ContainerDetail {
	d := ContainerDetail{
		ID:    truncate(in.ID, 128),
		Name:  trimName(in.Name),
		Image: truncate(in.Config.Image, maxStringLen),
		State: ContainerState{
			Status:     truncate(in.State.Status, 64),
			Running:    in.State.Running,
			Paused:     in.State.Paused,
			Restarting: in.State.Restarting,
			ExitCode:   in.State.ExitCode,
			StartedAt:  parseTime(in.State.StartedAt),
			FinishedAt: parseTime(in.State.FinishedAt),
		},
		RestartPolicy: RestartPolicy{
			Name:              truncate(in.HostConfig.RestartPolicy.Name, 64),
			MaximumRetryCount: in.HostConfig.RestartPolicy.MaximumRetryCount,
		},
		Ports:    []Port{},
		Mounts:   []Mount{},
		Networks: []Network{},
		Labels:   limitLabels(in.Config.Labels),
	}
	if t := parseTime(in.Created); t != nil {
		d.Created = *t
	}
	if in.State.Health != nil {
		d.State.Health = truncate(in.State.Health.Status, 64)
	}

	specs := make([]string, 0, len(in.NetworkSettings.Ports))
	for spec := range in.NetworkSettings.Ports {
		specs = append(specs, spec)
	}
	sort.Strings(specs)
	for _, spec := range specs {
		portStr, typ, _ := strings.Cut(spec, "/")
		private, _ := strconv.Atoi(portStr)
		bindings := in.NetworkSettings.Ports[spec]
		if len(bindings) == 0 {
			d.Ports = appendPort(d.Ports, Port{PrivatePort: private, Type: truncate(typ, 16)})
			continue
		}
		for _, b := range bindings {
			public, _ := strconv.Atoi(b.HostPort)
			d.Ports = appendPort(d.Ports, Port{IP: truncate(b.HostIP, 64), PrivatePort: private, PublicPort: public, Type: truncate(typ, 16)})
		}
	}

	for _, m := range in.Mounts {
		if len(d.Mounts) >= maxMounts {
			break
		}
		d.Mounts = append(d.Mounts, Mount{
			Type:        truncate(m.Type, 32),
			Name:        truncate(m.Name, maxStringLen),
			Source:      truncate(m.Source, 1024),
			Destination: truncate(m.Destination, 1024),
			ReadWrite:   m.RW,
		})
	}

	names := make([]string, 0, len(in.NetworkSettings.Networks))
	for n := range in.NetworkSettings.Networks {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if len(d.Networks) >= maxNetworks {
			break
		}
		nw := in.NetworkSettings.Networks[n]
		d.Networks = append(d.Networks, Network{Name: truncate(n, maxStringLen), IPAddress: truncate(nw.IPAddress, 64), Gateway: truncate(nw.Gateway, 64)})
	}
	return d
}

func appendPort(ports []Port, p Port) []Port {
	if len(ports) >= maxPorts {
		return ports
	}
	return append(ports, p)
}

// ContainerActionResult is the answer to start, stop and restart. State is
// the state the action brings the container into ("running" or "stopped");
// Docker's own response is never passed through.
type ContainerActionResult struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	State  string `json:"state"`
}
