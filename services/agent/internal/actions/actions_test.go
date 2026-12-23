package actions

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRunner struct {
	mu    sync.Mutex
	calls [][]string
	out   []byte
	err   error
	block bool
}

func (f *fakeRunner) Run(ctx context.Context, args []string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string(nil), args...))
	f.mu.Unlock()
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return f.out, f.err
}

func (f *fakeRunner) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func newRegistry(t *testing.T, r Runner, units ...string) *Registry {
	t.Helper()
	reg, err := New(Options{Units: units, Runner: r, ServiceTimeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func statusParams(unit string) json.RawMessage {
	b, _ := json.Marshal(map[string]string{"unit": unit})
	return b
}

func TestServiceStatusSuccessAndExactArgs(t *testing.T) {
	r := &fakeRunner{out: []byte("ActiveState=active\nSubState=running\n")}
	reg := newRegistry(t, r, "sshd.service")
	res := reg.Execute(context.Background(), ActionServiceStatus, statusParams("sshd.service"))
	if !res.OK {
		t.Fatalf("not ok: %+v", res)
	}
	want := `{"unit":"sshd.service","activeState":"active","subState":"running"}`
	if string(res.Data) != want {
		t.Errorf("data %s", res.Data)
	}
	wantArgs := []string{"show", "--no-pager", "--property=ActiveState,SubState", "--", "sshd.service"}
	if len(r.calls) != 1 || !reflect.DeepEqual(r.calls[0], wantArgs) {
		t.Errorf("args %v", r.calls)
	}
}

func TestUnitOutsideAllowlistRejected(t *testing.T) {
	r := &fakeRunner{out: []byte("ActiveState=active\nSubState=running\n")}
	reg := newRegistry(t, r, "sshd.service")
	res := reg.Execute(context.Background(), ActionServiceStatus, statusParams("cron.service"))
	if res.OK || res.Error != "unit not allowed" {
		t.Errorf("result %+v", res)
	}
	if r.callCount() != 0 {
		t.Error("runner called for unit outside the allowlist")
	}
}

func TestEmptyAllowlistRejectsEverything(t *testing.T) {
	r := &fakeRunner{}
	reg := newRegistry(t, r)
	res := reg.Execute(context.Background(), ActionServiceStatus, statusParams("sshd.service"))
	if res.OK || r.callCount() != 0 {
		t.Errorf("result %+v calls %d", res, r.callCount())
	}
}

func TestUnknownActionsRejected(t *testing.T) {
	r := &fakeRunner{}
	reg := newRegistry(t, r, "sshd.service")
	for _, name := range []string{
		"host.exec", "shell", "command", "exec", "", "run", "eval", "host.service.restart",
		"HOST.SYSTEM.INFO", "Host.Service.Status", " host.system.info", "host.system.info ", "host.system.info\x00",
	} {
		res := reg.Execute(context.Background(), name, json.RawMessage(`{}`))
		if res.OK || res.Error != "unknown action" {
			t.Errorf("%q: %+v", name, res)
		}
	}
	if r.callCount() != 0 {
		t.Error("runner called for an unknown action")
	}
}

func TestUnitInjectionRejected(t *testing.T) {
	r := &fakeRunner{out: []byte("ActiveState=active\nSubState=running\n")}
	reg := newRegistry(t, r, "sshd.service")
	bad := []string{
		"a.service; rm -rf /",
		"$(id).service",
		"`id`.service",
		"a.service && id",
		"a.service|id",
		"-h.service",
		"--all.service",
		"--property=Id.service",
		"a b.service",
		"a.service\n",
		"a.service\nb.service",
		"a\x00.service",
		"../a.service",
		"/etc/systemd/system/a.service",
		"a/b.service",
		"a.service/../b",
		strings.Repeat("a", 201) + ".service",
		"übung.service",
		"a\u202e.service",
		"",
		"sshd",
		"sshd.exe",
		"*.service",
		"a.service ",
	}
	for _, unit := range bad {
		res := reg.Execute(context.Background(), ActionServiceStatus, statusParams(unit))
		if res.OK || res.Error != "invalid unit name" {
			t.Errorf("%q: %+v", unit, res)
		}
	}
	if r.callCount() != 0 {
		t.Errorf("runner called %d times for invalid units", r.callCount())
	}
}

func TestServiceParamsAreStrict(t *testing.T) {
	r := &fakeRunner{out: []byte("ActiveState=active\nSubState=running\n")}
	reg := newRegistry(t, r, "sshd.service")
	for _, p := range []string{
		``, `null`, `{}`, `[]`, `"sshd.service"`, `{"unit":5}`, `{"unit":null}`,
		`{"unit":"sshd.service","extra":1}`, `{"unit":"sshd.service"} {}`, `{"Unit":"sshd.service","x":1}`,
	} {
		res := reg.Execute(context.Background(), ActionServiceStatus, json.RawMessage(p))
		if res.OK {
			t.Errorf("params %q accepted", p)
		}
	}
	if r.callCount() != 0 {
		t.Error("runner called for invalid params")
	}
}

func TestParseShowOutput(t *testing.T) {
	good := []struct {
		out, active, sub string
	}{
		{"ActiveState=active\nSubState=running\n", "active", "running"},
		{"SubState=dead\nActiveState=inactive\n", "inactive", "dead"},
		{"ActiveState=failed\nSubState=start-limit-hit", "failed", "start-limit-hit"},
	}
	for _, g := range good {
		a, s, err := parseShowOutput([]byte(g.out))
		if err != nil || a != g.active || s != g.sub {
			t.Errorf("%q: %q %q %v", g.out, a, s, err)
		}
	}
	bad := []string{
		"",
		"\n",
		"ActiveState=active\n",
		"SubState=running\n",
		"ActiveState=bogus\nSubState=running\n",
		"ActiveState=active\nSubState=Running\n",
		"ActiveState=active\nSubState=\n",
		"ActiveState=active\nSubState=running\nId=sshd.service\n",
		"ActiveState=active\nActiveState=active\nSubState=running\n",
		"ActiveState=active\nSubState=running\nSubState=dead\n",
		"ActiveState=active\nSubState=running\njunk\n",
		"ActiveState=active; id\nSubState=running\n",
		"ActiveState=active\nSubState=" + strings.Repeat("a", 33) + "\n",
		"ActiveState=active\nSubState=running\n" + strings.Repeat("x", maxOutputBytes),
	}
	for _, b := range bad {
		if _, _, err := parseShowOutput([]byte(b)); err == nil {
			t.Errorf("%.60q accepted", b)
		}
	}
}

func TestRunnerFailureAndTimeoutGiveErrorResult(t *testing.T) {
	failing := &fakeRunner{err: errors.New("exit status 1: secret detail")}
	reg := newRegistry(t, failing, "sshd.service")
	res := reg.Execute(context.Background(), ActionServiceStatus, statusParams("sshd.service"))
	if res.OK || res.Error == "" || strings.Contains(res.Error, "secret detail") {
		t.Errorf("failure result %+v", res)
	}

	blocking := &fakeRunner{block: true}
	reg = newRegistry(t, blocking, "sshd.service")
	start := time.Now()
	res = reg.Execute(context.Background(), ActionServiceStatus, statusParams("sshd.service"))
	if res.OK || res.Error == "" {
		t.Errorf("timeout result %+v", res)
	}
	if time.Since(start) > 5*time.Second {
		t.Error("timeout not enforced")
	}

	garbage := &fakeRunner{out: []byte("<html>")}
	reg = newRegistry(t, garbage, "sshd.service")
	if res := reg.Execute(context.Background(), ActionServiceStatus, statusParams("sshd.service")); res.OK {
		t.Error("garbage output accepted")
	}
}

func TestNewRejectsInvalidAllowlist(t *testing.T) {
	for _, u := range []string{"-h.service", "a;b.service", "sshd", ""} {
		if _, err := New(Options{Units: []string{u}, Runner: &fakeRunner{}}); err == nil {
			t.Errorf("%q accepted in allowlist", u)
		}
	}
}

func TestRegistryHasTheFixedActions(t *testing.T) {
	reg := newRegistry(t, &fakeRunner{})
	want := []string{"host.service.status", "host.system.info", "wireguard.interface.list", "wireguard.peer.add", "wireguard.peer.list", "wireguard.peer.remove"}
	if got := reg.Names(); !reflect.DeepEqual(got, want) {
		t.Errorf("names %v", got)
	}
}

func TestRunnerRefusesOtherArguments(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"sh", "-c", "id"},
		{"show", "--no-pager", "--property=ActiveState,SubState", "--", "-h"},
		{"show", "--no-pager", "--property=ActiveState,SubState", "--", ""},
		{"show", "--no-pager", "--property=ActiveState,SubState", "a.service"},
		{"restart", "--no-pager", "--property=ActiveState,SubState", "--", "a.service"},
		{"show", "--no-pager", "--property=ActiveState,SubState", "--", "a.service", "b.service"},
	} {
		if argsAreFixed(args) {
			t.Errorf("%v accepted", args)
		}
		if _, err := (SystemctlRunner{}).Run(context.Background(), args); err == nil {
			t.Errorf("%v executed", args)
		}
	}
	if !argsAreFixed(systemctlArgs("sshd.service")) {
		t.Error("fixed arguments rejected")
	}
}

func TestLimitedBuffer(t *testing.T) {
	b := &limitedBuffer{max: 4}
	if n, err := b.Write([]byte("ab")); n != 2 || err != nil || b.over {
		t.Fatal("first write")
	}
	if n, err := b.Write([]byte("cdef")); n != 4 || err != nil || !b.over {
		t.Fatal("second write")
	}
	if b.buf.String() != "abcd" {
		t.Errorf("buffer %q", b.buf.String())
	}
}
