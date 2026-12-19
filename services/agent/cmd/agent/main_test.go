package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type harness struct {
	env    env
	out    *bytes.Buffer
	errBuf *bytes.Buffer
	vars   map[string]string
}

func newHarness(stdin string) *harness {
	h := &harness{out: &bytes.Buffer{}, errBuf: &bytes.Buffer{}, vars: map[string]string{}}
	h.env = env{
		get:   func(k string) string { return h.vars[k] },
		unset: func(k string) { delete(h.vars, k) },
		stdin: strings.NewReader(stdin),
		out:   h.out,
		err:   h.errBuf,
	}
	return h
}

func TestDispatch(t *testing.T) {
	cases := []struct {
		args []string
		code int
	}{
		{nil, exitUsage},
		{[]string{"bogus"}, exitUsage},
		{[]string{"exec"}, exitUsage},
		{[]string{"shell"}, exitUsage},
		{[]string{""}, exitUsage},
		{[]string{"-version"}, exitOK},
		{[]string{"--help"}, exitOK},
	}
	for _, c := range cases {
		h := newHarness("")
		if got := run(c.args, h.env); got != c.code {
			t.Errorf("%v: exit %d, want %d", c.args, got, c.code)
		}
	}
	h := newHarness("")
	run([]string{"-version"}, h.env)
	if !strings.Contains(h.out.String(), "orvo-agent") {
		t.Errorf("version output %q", h.out.String())
	}
}

func TestTokenIsNotAcceptedAsArgument(t *testing.T) {
	for _, args := range [][]string{
		{"enrol", "-token", "SECRET"},
		{"enrol", "--token=SECRET"},
		{"enrol", "SECRET"},
		{"run", "-token", "SECRET"},
	} {
		h := newHarness("")
		if got := run(args, h.env); got != exitUsage {
			t.Errorf("%v: exit %d, want %d", args, got, exitUsage)
		}
	}
}

func TestRunWithoutEnrolmentFails(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"executor":"https://127.0.0.1:1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	h := newHarness("")
	h.vars[envConfig] = cfg
	h.vars[envStateDir] = state
	if got := run([]string{"run"}, h.env); got != exitFailure {
		t.Errorf("exit %d", got)
	}
	if !strings.Contains(h.errBuf.String(), "not enrolled") {
		t.Errorf("stderr %q", h.errBuf.String())
	}
}

func TestRunWithoutConfigFails(t *testing.T) {
	h := newHarness("")
	h.vars[envConfig] = filepath.Join(t.TempDir(), "missing.json")
	if got := run([]string{"run"}, h.env); got != exitFailure {
		t.Errorf("exit %d", got)
	}
}

func TestReadToken(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "token")
	if err := os.WriteFile(good, []byte("tok-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loose := filepath.Join(dir, "loose")
	if err := os.WriteFile(loose, []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}

	h := newHarness("")
	if tok, err := readToken(good, h.env); err != nil || tok != "tok-123" {
		t.Errorf("file: %q %v", tok, err)
	}
	if _, err := readToken(loose, h.env); err == nil {
		t.Error("world-readable token file accepted")
	}
	if _, err := readToken(filepath.Join(dir, "missing"), h.env); err == nil {
		t.Error("missing token file accepted")
	}

	h = newHarness("from-stdin\n")
	if tok, err := readToken("-", h.env); err != nil || tok != "from-stdin" {
		t.Errorf("stdin: %q %v", tok, err)
	}

	h = newHarness("")
	h.vars[envToken] = "from-env"
	if tok, err := readToken("", h.env); err != nil || tok != "from-env" {
		t.Errorf("env: %q %v", tok, err)
	}
	if h.vars[envToken] != "" {
		t.Error("token variable not removed from the environment")
	}

	h = newHarness("")
	if _, err := readToken("", h.env); err == nil {
		t.Error("missing token accepted")
	}
	h = newHarness("   \n")
	if _, err := readToken("-", h.env); err == nil {
		t.Error("blank token accepted")
	}
	h = newHarness(strings.Repeat("a", 5000))
	if _, err := readToken("-", h.env); err == nil {
		t.Error("oversized token accepted")
	}
}

func TestEnrolNeedsATrustAnchorAndDoesNotLeakToken(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"executor":"https://127.0.0.1:1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness("")
	h.vars[envConfig] = cfg
	h.vars[envStateDir] = filepath.Join(dir, "state")
	h.vars[envToken] = "SECRET-TOKEN-VALUE"
	if got := run([]string{"enrol"}, h.env); got != exitFailure {
		t.Errorf("exit %d", got)
	}
	if strings.Contains(h.errBuf.String(), "SECRET-TOKEN-VALUE") || strings.Contains(h.out.String(), "SECRET-TOKEN-VALUE") {
		t.Error("token printed")
	}
}
