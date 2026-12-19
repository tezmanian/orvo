package actions

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"time"
)

// systemctlPath is the fixed binary. It is never looked up via PATH.
const systemctlPath = "/usr/bin/systemctl"

const runnerTimeout = 5 * time.Second

// SystemctlRunner is the only place in the agent that starts a process. It
// calls systemctl directly (no shell) with the fixed argument shape
// "show --no-pager --property=ActiveState,SubState -- <unit>", an almost empty
// environment, a timeout and a bounded output.
type SystemctlRunner struct{}

// argsAreFixed re-checks the argument shape so that this runner can not be
// misused for anything else, whatever the caller does.
func argsAreFixed(args []string) bool {
	fixed := systemctlArgs("x.service")
	if len(args) != len(fixed) {
		return false
	}
	for i := 0; i < len(fixed)-1; i++ {
		if args[i] != fixed[i] {
			return false
		}
	}
	unit := args[len(args)-1]
	return unit != "" && unit[0] != '-'
}

// Run executes systemctl with args and returns stdout.
func (SystemctlRunner) Run(ctx context.Context, args []string) ([]byte, error) {
	if !argsAreFixed(args) {
		return nil, errors.New("refusing unexpected systemctl arguments")
	}
	ctx, cancel := context.WithTimeout(ctx, runnerTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, systemctlPath, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.WaitDelay = time.Second
	out := &limitedBuffer{max: maxOutputBytes}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	if out.over {
		return nil, errors.New("systemctl output too large")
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
