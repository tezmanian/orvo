package unifi

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// maxItems caps every list returned to the caller.
	maxItems = 2000
	// maxStringRunes caps every string copied out of a controller response.
	maxStringRunes = 128
)

// Output DTOs. They carry only the fields the UI needs; raw controller JSON
// never leaves this package.

// Site is one UniFi site. Name is the identifier to pass as the "site"
// parameter of the device and client actions.
type Site struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// SiteList is the result of unifi.site.list.
type SiteList struct {
	Sites     []Site `json:"sites"`
	Truncated bool   `json:"truncated,omitempty"`
}

// Device is one adopted UniFi device.
type Device struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Model         string `json:"model"`
	IP            string `json:"ip"`
	MAC           string `json:"mac"`
	Status        string `json:"status"`
	UptimeSeconds int64  `json:"uptimeSeconds"`
	Firmware      string `json:"firmware"`
}

// DeviceList is the result of unifi.device.list.
type DeviceList struct {
	Site      string   `json:"site"`
	Devices   []Device `json:"devices"`
	Truncated bool     `json:"truncated,omitempty"`
}

// DeviceRestartResult is the result of unifi.device.restart. The controller
// accepted the command; the device is restarting.
type DeviceRestartResult struct {
	Site   string `json:"site"`
	MAC    string `json:"mac"`
	Action string `json:"action"`
	State  string `json:"state"`
}

// Connection kinds of a client.
const (
	ConnectionWired    = "wired"
	ConnectionWireless = "wireless"
)

// NetworkClient is one network client.
type NetworkClient struct {
	Name       string `json:"name"`
	IP         string `json:"ip"`
	MAC        string `json:"mac"`
	Connection string `json:"connection"`
	SSID       string `json:"ssid,omitempty"`
}

// ClientList is the result of unifi.client.list.
type ClientList struct {
	Site      string          `json:"site"`
	Clients   []NetworkClient `json:"clients"`
	Truncated bool            `json:"truncated,omitempty"`
}

// Upstream structs. Only the fields we need are declared; unknown fields are
// ignored so firmware updates do not break the integration, but the basic
// structure (meta.rc and a data array) is checked strictly.

type upstreamMeta struct {
	RC string `json:"rc"`
}

type upstreamSite struct {
	ID   string `json:"_id"`
	Name string `json:"name"`
	Desc string `json:"desc"`
}

type upstreamDevice struct {
	ID      string  `json:"_id"`
	Name    string  `json:"name"`
	Model   string  `json:"model"`
	IP      string  `json:"ip"`
	MAC     string  `json:"mac"`
	State   int     `json:"state"`
	Uptime  float64 `json:"uptime"`
	Version string  `json:"version"`
}

type upstreamClient struct {
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	IsWired  bool   `json:"is_wired"`
	ESSID    string `json:"essid"`
}

// decodeData validates the envelope {"meta":{"rc":"ok"},"data":[...]} and
// decodes the data array into a slice of T.
func decodeData[T any](body []byte) ([]T, error) {
	var env struct {
		Meta *upstreamMeta `json:"meta"`
		Data []T           `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, errors.New("invalid JSON structure")
	}
	if env.Meta == nil || env.Meta.RC != "ok" {
		return nil, errors.New("controller reported an error")
	}
	if env.Data == nil {
		return nil, errors.New("missing data array")
	}
	return env.Data, nil
}

// clean removes control characters and shortens the string.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	if utf8.RuneCountInString(s) > maxStringRunes {
		s = string([]rune(s)[:maxStringRunes])
	}
	return s
}

func mapSites(in []upstreamSite) SiteList {
	out := SiteList{Sites: make([]Site, 0, len(in))}
	for _, s := range in {
		if len(out.Sites) >= maxItems {
			out.Truncated = true
			break
		}
		out.Sites = append(out.Sites, Site{ID: clean(s.ID), Name: clean(s.Name), Description: clean(s.Desc)})
	}
	return out
}

// deviceStatus maps the numeric controller state to a stable word.
func deviceStatus(state int) string {
	switch state {
	case 0:
		return "offline"
	case 1:
		return "online"
	case 4:
		return "upgrading"
	case 5:
		return "provisioning"
	case 11:
		return "isolated"
	}
	return "unknown"
}

func mapDevices(site string, in []upstreamDevice) DeviceList {
	out := DeviceList{Site: site, Devices: make([]Device, 0, len(in))}
	for _, d := range in {
		if len(out.Devices) >= maxItems {
			out.Truncated = true
			break
		}
		uptime := int64(0)
		if d.Uptime > 0 && d.Uptime < 1e12 {
			uptime = int64(d.Uptime)
		}
		out.Devices = append(out.Devices, Device{
			ID: clean(d.ID), Name: clean(d.Name), Model: clean(d.Model), IP: clean(d.IP),
			MAC: clean(d.MAC), Status: deviceStatus(d.State), UptimeSeconds: uptime, Firmware: clean(d.Version),
		})
	}
	return out
}

func mapClients(site string, in []upstreamClient) ClientList {
	out := ClientList{Site: site, Clients: make([]NetworkClient, 0, len(in))}
	for _, c := range in {
		if len(out.Clients) >= maxItems {
			out.Truncated = true
			break
		}
		name := c.Name
		if name == "" {
			name = c.Hostname
		}
		cl := NetworkClient{Name: clean(name), IP: clean(c.IP), MAC: clean(c.MAC), Connection: ConnectionWired}
		if !c.IsWired {
			cl.Connection = ConnectionWireless
			cl.SSID = clean(c.ESSID)
		}
		out.Clients = append(out.Clients, cl)
	}
	return out
}
