package kubernetes

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseConfig(t *testing.T) {
	cs, err := ParseConfig([]byte(`{"clusters":[{"name":"lab","credentialRef":"abc-123","timeoutSeconds":20},{"name":"nas.k3s","credentialRef":"def"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 || cs[0].Name != "lab" || cs[0].CredentialRef != "abc-123" || cs[0].timeout().Seconds() != 20 || cs[1].timeout() != defaultTimeout {
		t.Fatalf("clusters = %+v", cs)
	}
}

func TestParseConfigRejects(t *testing.T) {
	bad := []string{
		``,
		`[]`,
		`{"clusters":[{"name":"lab"}]}`,
		`{"clusters":[{"name":"lab","credentialRef":"../x"}]}`,
		`{"clusters":[{"name":"Lab","credentialRef":"x"}]}`,
		`{"clusters":[{"name":"","credentialRef":"x"}]}`,
		`{"clusters":[{"name":"lab","credentialRef":"x","timeoutSeconds":-1}]}`,
		`{"clusters":[{"name":"lab","credentialRef":"x","timeoutSeconds":121}]}`,
		`{"clusters":[{"name":"lab","credentialRef":"x"},{"name":"lab","credentialRef":"y"}]}`,
		`{"clusters":[{"name":"lab","credentialRef":"x","kubeconfig":"/etc/k"}]}`,
		`{"clusters":[],"extra":1}`,
		`{"clusters":[]} {}`,
	}
	for _, in := range bad {
		if _, err := ParseConfig([]byte(in)); err == nil {
			t.Errorf("config %q should be rejected", in)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ConfigFile)
	if _, found, err := LoadConfig(path); found || err != nil {
		t.Fatalf("missing file: found=%v err=%v", found, err)
	}
	if err := os.WriteFile(path, []byte(`{"clusters":[{"name":"lab","credentialRef":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cs, found, err := LoadConfig(path)
	if !found || err != nil || len(cs) != 1 {
		t.Fatalf("found=%v err=%v clusters=%v", found, err, cs)
	}
	if err := os.WriteFile(path, []byte(`{"clusters":[{"name":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, found, err := LoadConfig(path); !found || err == nil {
		t.Fatalf("invalid file: found=%v err=%v", found, err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat(" ", maxConfigBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadConfig(path); err == nil {
		t.Fatal("oversized file must be rejected")
	}
}

func TestConfigPath(t *testing.T) {
	t.Setenv(ConfigEnv, "")
	if got := ConfigPath("/data"); got != "/data/kubernetes.json" {
		t.Fatalf("path = %s", got)
	}
	t.Setenv(ConfigEnv, "/etc/k.json")
	if got := ConfigPath("/data"); got != "/etc/k.json" {
		t.Fatalf("path = %s", got)
	}
}
