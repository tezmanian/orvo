package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadValid(t *testing.T) {
	p := write(t, `{"executor":"https://executor.lan:8444","units":["sshd.service","getty@tty1.service"]}`, 0o640)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.StateDir != DefaultStateDir || len(c.Units) != 2 {
		t.Errorf("unexpected config: %+v", c)
	}
}

func TestEmptyAllowlistIsValid(t *testing.T) {
	c, err := Parse([]byte(`{"executor":"https://127.0.0.1:8444"}`))
	if err != nil || len(c.Units) != 0 {
		t.Fatalf("got %+v, %v", c, err)
	}
}

func TestRejects(t *testing.T) {
	cases := [][2]string{
		{"unknown field", `{"executor":"https://h:1","extra":1}`},
		{"http", `{"executor":"http://h:1"}`},
		{"no scheme", `{"executor":"h:1"}`},
		{"credentials", `{"executor":"https://u:p@h:1"}`},
		{"query", `{"executor":"https://h:1/?x=1"}`},
		{"bad unit", `{"executor":"https://h:1","units":["a.service; rm -rf /"]}`},
		{"option unit", `{"executor":"https://h:1","units":["-h.service"]}`},
		{"no suffix", `{"executor":"https://h:1","units":["sshd"]}`},
		{"duplicate", `{"executor":"https://h:1","units":["a.service","a.service"]}`},
		{"bad wg interface", `{"executor":"https://h:1","wireguardInterfaces":["wg0/x"]}`},
		{"option wg interface", `{"executor":"https://h:1","wireguardInterfaces":["-wg0"]}`},
		{"long wg interface", `{"executor":"https://h:1","wireguardInterfaces":["0123456789abcdef"]}`},
		{"duplicate wg interface", `{"executor":"https://h:1","wireguardInterfaces":["wg0","wg0"]}`},
		{"trailing data", `{"executor":"https://h:1"} {}`},
		{"not json", `executor: https://h:1`},
		{"missing address", `{}`},
	}
	for _, c := range cases {
		if _, err := Parse([]byte(c[1])); err == nil {
			t.Errorf("%s: accepted", c[0])
		}
	}
}

func TestLoadRejectsUnsafeMode(t *testing.T) {
	for _, mode := range []os.FileMode{0o666, 0o662, 0o620} {
		p := write(t, `{"executor":"https://h:1"}`, mode)
		_, err := Load(p)
		if err == nil || !strings.Contains(err.Error(), "writable") {
			t.Errorf("mode %04o: err=%v", mode, err)
		}
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.json")); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestWireGuardInterfaces(t *testing.T) {
	c, err := Parse([]byte(`{"executor":"https://h:1","wireguardInterfaces":["wg0","wg-lan"]}`))
	if err != nil || len(c.WireGuardInterfaces) != 2 {
		t.Fatalf("c=%+v err=%v", c, err)
	}
}

func TestValidIfname(t *testing.T) {
	good := []string{"wg0", "a", "0123456789abcde", "wg-lan", "wg_1", "a.b", "a=b", "a+b", ".a", "..a"}
	bad := []string{"", ".", "..", "-wg0", "0123456789abcdef", "wg/0", "wg 0", "wg\t0", "wg\n", "wg\x00", "wgü", "wg:0", "wg;id", "wg\x7f"}
	for _, n := range good {
		if !ValidIfname(n) {
			t.Errorf("%q rejected", n)
		}
	}
	for _, n := range bad {
		if ValidIfname(n) {
			t.Errorf("%q accepted", n)
		}
	}
}
