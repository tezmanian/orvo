package proxmox

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

// Power verbs, the last path element of /nodes/{node}/{type}/{vmid}/status/.
const (
	verbStart    = "start"
	verbShutdown = "shutdown"
	verbReboot   = "reboot"
	verbStop     = "stop"
)

// powerVerbs is the allowlist of verbs post accepts.
var powerVerbs = map[string]bool{verbStart: true, verbShutdown: true, verbReboot: true, verbStop: true}

const (
	// defaultPollInterval is the pause between two task status requests.
	defaultPollInterval = time.Second
	// defaultPollDeadline is the maximum time spent waiting for a task. It
	// is deliberately below the 30 s the API allows a plugin invocation
	// (INVOKE_TIMEOUT_MS) so the executor answers before the caller gives up.
	defaultPollDeadline = 20 * time.Second
	// maxPowerDuration caps one whole power call (status read, POST and
	// polling), also below the 30 s invocation limit.
	maxPowerDuration = 25 * time.Second

	// maxExitStatusLen caps the exit status text copied into an error reason.
	maxExitStatusLen = 200
)

// Result states of GuestPowerResult.Status.
const (
	PowerCompleted = "completed"
	PowerAlready   = "already_in_target_state"
)

// upidRE is the format of a Proxmox task id, for example
// UPID:pve1:000A1B2C:0123ABCD:67A1B2C3:qmstart:100:orvo@pve!monitor:
var upidRE = regexp.MustCompile(`^UPID:[A-Za-z0-9-]{1,63}:[0-9A-Fa-f]{8}:[0-9A-Fa-f]{8}:[0-9A-Fa-f]{8}:[a-z]{1,32}:[A-Za-z0-9_-]{0,16}:[A-Za-z0-9._@!-]{1,128}:$`)

// GuestPowerResult is the result of the proxmox.guest.start/shutdown/reboot/
// stop actions. UPID is empty when the guest already was in the target state.
type GuestPowerResult struct {
	VMID   int64  `json:"vmid"`
	Node   string `json:"node"`
	Type   string `json:"type"`
	Action string `json:"action"`
	Status string `json:"status"`
	UPID   string `json:"upid,omitempty"`
}

// targetState returns the guest status a verb leads to, or "" when the verb
// has no fixed target state (reboot).
func targetState(verb string) string {
	switch verb {
	case verbStart:
		return "running"
	case verbShutdown, verbStop:
		return "stopped"
	}
	return ""
}

// GuestPower runs one power verb on a guest and waits for the Proxmox task.
// If the guest already is in the target state nothing is sent. The POST is
// never retried: on a timeout the task may still run and the UPID is named in
// the error reason.
func (c *Client) GuestPower(ctx context.Context, node, typ string, vmid int64, verb string) (GuestPowerResult, error) {
	if !nodeNameRE.MatchString(node) || (typ != TypeQEMU && typ != TypeLXC) || vmid < minVMID || vmid > maxVMID || !powerVerbs[verb] {
		return GuestPowerResult{}, &action.Error{Code: action.CodeInvalidParams, Message: "invalid guest reference"}
	}
	ctx, cancel := context.WithTimeout(ctx, maxPowerDuration)
	defer cancel()

	res := GuestPowerResult{VMID: vmid, Node: node, Type: typ, Action: verb}
	want := targetState(verb)

	st, err := c.GuestStatus(ctx, node, typ, vmid)
	if err != nil {
		return GuestPowerResult{}, err
	}
	if want != "" && st.Status == want {
		res.Status = PowerAlready
		return res, nil
	}

	upid, err := c.post(ctx, node, typ, vmid, verb)
	if err != nil {
		// The state may have changed between the status read and the POST
		// (Proxmox answers "already running" with an error). Look once more.
		var ae *action.Error
		if want != "" && errors.As(err, &ae) && ae.Code == action.CodeUpstreamError && !strings.Contains(ae.Reason, "rejected the API token") {
			if st2, err2 := c.GuestStatus(ctx, node, typ, vmid); err2 == nil && st2.Status == want {
				res.Status = PowerAlready
				return res, nil
			}
		}
		return GuestPowerResult{}, err
	}
	res.UPID = upid
	if err := c.waitTask(ctx, node, upid); err != nil {
		return GuestPowerResult{}, err
	}
	res.Status = PowerCompleted
	return res, nil
}

// waitTask polls the task status until the task has stopped, the poll
// deadline passes or ctx ends. exitstatus OK is success; anything else is an
// upstream error. A deadline is an upstream timeout that names the UPID,
// because the task keeps running.
func (c *Client) waitTask(ctx context.Context, node, upid string) error {
	deadline := time.NewTimer(c.pollDeadline)
	defer deadline.Stop()
	path := "/nodes/" + url.PathEscape(node) + "/tasks/" + url.PathEscape(upid) + "/status"

	timeout := func() error {
		return &action.Error{Code: action.CodeUpstreamTimeout, Message: "proxmox task did not finish in time",
			Reason: "task " + upid + " still running or unknown; it is not cancelled and the request is not repeated"}
	}
	for {
		var in apiTaskStatus
		if err := c.get(ctx, path, nil, &in); err != nil {
			var ae *action.Error
			if errors.As(err, &ae) && ae.Code == action.CodeUpstreamTimeout {
				return timeout()
			}
			return err
		}
		switch in.Status {
		case "running":
		case "stopped":
			if in.ExitStatus == "OK" {
				return nil
			}
			return upstreamError("task " + upid + " failed: " + cleanExitStatus(in.ExitStatus))
		default:
			return upstreamError("task " + upid + " has an unknown status")
		}
		select {
		case <-ctx.Done():
			return timeout()
		case <-deadline.C:
			return timeout()
		case <-time.After(c.pollInterval):
		}
	}
}

// cleanExitStatus makes an upstream exit status safe for a reason: printable
// ASCII only, bounded length.
func cleanExitStatus(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < maxExitStatusLen; i++ {
		if s[i] >= 0x20 && s[i] <= 0x7e {
			b.WriteByte(s[i])
		}
	}
	if b.Len() == 0 {
		return "no exit status"
	}
	return b.String()
}
