// Package wireguard implements the WireGuard actions of the agent.
//
// It starts exactly three argument forms of "/usr/bin/wg" (no shell, no PATH
// lookup): "show <iface> dump", "set <iface> peer <pubkey> allowed-ips <cidrs>"
// and "set <iface> peer <pubkey> remove". The dump contains private and
// preshared keys; the parser skips those fields by position and never copies
// them anywhere. No argument form carries a private or preshared key.
package wireguard

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/tezmanian/orvo/services/agent/internal/config"
)

// wgPath is the fixed binary. It is never looked up via PATH.
const wgPath = "/usr/bin/wg"

// maxOutputBytes bounds what is read from wg.
const maxOutputBytes = 256 << 10

const runnerTimeout = 5 * time.Second

// Runner runs one of the fixed wg argument forms and returns its stdout. The production
// implementation is WgRunner; tests use a fake.
type Runner interface {
	Run(ctx context.Context, args []string) ([]byte, error)
}

// Args is the only argument list the agent ever hands to wg.
func Args(iface string) []string {
	return []string{"show", iface, "dump"}
}

// SetArgs is the argument list of "wg set <iface> peer <pubkey> allowed-ips
// <cidrs>". The caller must have validated all values.
func SetArgs(iface, pub string, cidrs []string) []string {
	return []string{"set", iface, "peer", pub, "allowed-ips", strings.Join(cidrs, ",")}
}

// RemoveArgs is the argument list of "wg set <iface> peer <pubkey> remove".
func RemoveArgs(iface, pub string) []string {
	return []string{"set", iface, "peer", pub, "remove"}
}

// argsAreFixed accepts exactly the three argument forms and re-validates
// every value, so a bug elsewhere cannot start a process with other input.
func argsAreFixed(args []string) bool {
	switch len(args) {
	case 3:
		return args[0] == "show" && args[2] == "dump" && validName(args[1])
	case 5:
		return args[0] == "set" && validName(args[1]) && args[2] == "peer" &&
			ValidPublicKey(args[3]) && args[4] == "remove"
	case 6:
		if args[0] != "set" || !validName(args[1]) || args[2] != "peer" ||
			!ValidPublicKey(args[3]) || args[4] != "allowed-ips" {
			return false
		}
		_, err := ParseAllowedIPs(strings.Split(args[5], ","))
		return err == nil
	}
	return false
}

// WgRunner starts /usr/bin/wg directly with an almost empty environment, a
// timeout and a bounded output. stderr is discarded.
type WgRunner struct{}

// Run executes one of the fixed wg forms and returns stdout.
func (WgRunner) Run(ctx context.Context, args []string) ([]byte, error) {
	if !argsAreFixed(args) {
		return nil, errors.New("refusing unexpected wg arguments")
	}
	ctx, cancel := context.WithTimeout(ctx, runnerTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, wgPath, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.WaitDelay = time.Second
	out := &limitedBuffer{max: maxOutputBytes}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return nil, errors.New("wg failed")
	}
	if out.over {
		return nil, errors.New("wg output too large")
	}
	return out.buf.Bytes(), nil
}

// limitedBuffer keeps at most max bytes and remembers if more arrived.
type limitedBuffer struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	room := l.max - l.buf.Len()
	if room < 0 {
		room = 0
	}
	if len(p) > room {
		l.over = true
		l.buf.Write(p[:room])
		return len(p), nil
	}
	return l.buf.Write(p)
}

// validName is ValidIfname minus the two words that "wg show" treats as
// subcommands instead of interfaces.
func validName(name string) bool {
	return name != "all" && name != "interfaces" && config.ValidIfname(name)
}
