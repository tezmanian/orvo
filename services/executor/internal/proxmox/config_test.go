package proxmox

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const fp64 = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"

func cfgJSON(cluster string) []byte { return []byte(`{"clusters":[` + cluster + `]}`) }

func TestParseConfigValid(t *testing.T) {
	base := t.TempDir()
	data := cfgJSON(`
	  {"name":"lab","host":"pve.lan:8006","credentialId":"px-1","caCert":"ca.pem","timeoutSeconds":30},
	  {"name":"edge","host":"192.0.2.5:8006","credentialId":"px-2","fingerprintSha256":"` + strings.ToUpper(fp64) + `"},
	  {"name":"v6","host":"[2001:db8::1]:8006","credentialId":"px-3","fingerprintSha256":"AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"}`)
	cl, err := ParseConfig(data, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(cl) != 3 {
		t.Fatalf("clusters = %d", len(cl))
	}
	if cl[0].CACert != filepath.Join(base, "ca.pem") {
		t.Errorf("relative CA path not resolved: %q", cl[0].CACert)
	}
	if cl[0].timeout().Seconds() != 30 || cl[1].timeout() != defaultTimeout {
		t.Errorf("timeouts: %v %v", cl[0].timeout(), cl[1].timeout())
	}
	if cl[1].FingerprintSHA256 != fp64 || cl[2].FingerprintSHA256 != fp64 {
		t.Errorf("fingerprint not normalised: %q %q", cl[1].FingerprintSHA256, cl[2].FingerprintSHA256)
	}
}

func TestParseConfigRejects(t *testing.T) {
	ok := `"name":"lab","host":"pve.lan:8006","credentialId":"px-1"`
	cases := map[string]string{
		"unknown field":    `{` + ok + `,"caCert":"/ca.pem","insecureSkipVerify":true}`,
		"secret field":     `{` + ok + `,"caCert":"/ca.pem","token":"x"}`,
		"neither":          `{` + ok + `}`,
		"both":             `{` + ok + `,"caCert":"/ca.pem","fingerprintSha256":"` + fp64 + `"}`,
		"short pin":        `{` + ok + `,"fingerprintSha256":"abcd"}`,
		"non-hex pin":      `{` + ok + `,"fingerprintSha256":"` + strings.Repeat("zz", 32) + `"}`,
		"mixed colon pin":  `{` + ok + `,"fingerprintSha256":"aa:` + fp64[2:] + `"}`,
		"scheme in host":   `{"name":"lab","host":"https://pve.lan:8006","credentialId":"px-1","caCert":"/ca.pem"}`,
		"path in host":     `{"name":"lab","host":"pve.lan:8006/x","credentialId":"px-1","caCert":"/ca.pem"}`,
		"no port":          `{"name":"lab","host":"pve.lan","credentialId":"px-1","caCert":"/ca.pem"}`,
		"bad port":         `{"name":"lab","host":"pve.lan:99999","credentialId":"px-1","caCert":"/ca.pem"}`,
		"userinfo in host": `{"name":"lab","host":"u@pve.lan:8006","credentialId":"px-1","caCert":"/ca.pem"}`,
		"bad name":         `{"name":"Lab!","host":"pve.lan:8006","credentialId":"px-1","caCert":"/ca.pem"}`,
		"no credential":    `{"name":"lab","host":"pve.lan:8006","caCert":"/ca.pem"}`,
		"bad credential":   `{"name":"lab","host":"pve.lan:8006","credentialId":"../x","caCert":"/ca.pem"}`,
		"timeout too big":  `{` + ok + `,"caCert":"/ca.pem","timeoutSeconds":121}`,
		"timeout negative": `{` + ok + `,"caCert":"/ca.pem","timeoutSeconds":-1}`,
	}
	for name, c := range cases {
		if _, err := ParseConfig(cfgJSON(c), t.TempDir()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	dup := `{` + ok + `,"caCert":"/ca.pem"},{` + ok + `,"caCert":"/ca.pem"}`
	if _, err := ParseConfig(cfgJSON(dup), t.TempDir()); err == nil {
		t.Error("duplicate names accepted")
	}
	if _, err := ParseConfig([]byte(`{"clusters":[]} {}`), t.TempDir()); err == nil {
		t.Error("trailing data accepted")
	}
	if _, err := ParseConfig([]byte(`{"clusters":[],"extra":1}`), t.TempDir()); err == nil {
		t.Error("unknown top-level field accepted")
	}
}

func writeCfg(t *testing.T, dir string, data []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, ConfigFile)
	if err := os.WriteFile(p, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	cl, found, err := LoadConfig(filepath.Join(dir, ConfigFile))
	if err != nil || found || cl != nil {
		t.Fatalf("missing file: %v %v %v", cl, found, err)
	}
	p := writeCfg(t, dir, cfgJSON(`{"name":"lab","host":"pve.lan:8006","credentialId":"px-1","fingerprintSha256":"`+fp64+`"}`), 0o600)
	cl, found, err = LoadConfig(p)
	if err != nil || !found || len(cl) != 1 {
		t.Fatalf("valid file: %v %v %v", cl, found, err)
	}
}

func TestLoadConfigErrors(t *testing.T) {
	dir := t.TempDir()
	p := writeCfg(t, dir, []byte(`{"clusters":[{"name":"x"}]}`), 0o600)
	if _, found, err := LoadConfig(p); err == nil || !found {
		t.Errorf("invalid file: found=%v err=%v", found, err)
	}
	big := writeCfg(t, t.TempDir(), []byte(`{"clusters":[],"pad":"`+strings.Repeat("a", maxConfigBytes)+`"}`), 0o600)
	if _, _, err := LoadConfig(big); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("large file: %v", err)
	}
	if runtime.GOOS != "windows" {
		open := writeCfg(t, t.TempDir(), cfgJSON(``), 0o644)
		if _, _, err := LoadConfig(open); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("open permissions: %v", err)
		}
	}
}

func TestConfigPathEnvOverride(t *testing.T) {
	t.Setenv(ConfigEnv, "")
	if got := ConfigPath("/data"); got != filepath.Join("/data", ConfigFile) {
		t.Errorf("default = %q", got)
	}
	t.Setenv(ConfigEnv, "/etc/orvo/px.json")
	if got := ConfigPath("/data"); got != "/etc/orvo/px.json" {
		t.Errorf("override = %q", got)
	}
}
