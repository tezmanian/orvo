package dococd

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const fp64 = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"

func cfgJSON(endpoint string) []byte { return []byte(`{"endpoints":[` + endpoint + `]}`) }

func TestParseConfigValid(t *testing.T) {
	base := t.TempDir()
	data := cfgJSON(`
	  {"name":"main","url":"https://doco.lan:8443","credentialId":"dc-1","caCert":"ca.pem","timeoutSeconds":30,"dockerContexts":["prod","lab"],"repositories":["example/web","example/db"]},
	  {"name":"edge","url":"https://192.0.2.5","credentialId":"dc-2","fingerprintSha256":"` + strings.ToUpper(fp64) + `"},
	  {"name":"local","url":"http://127.0.0.1:8080","credentialId":"dc-3"},
	  {"name":"local6","url":"http://[::1]:8080/","credentialId":"dc-3"}`)
	eps, err := ParseConfig(data, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 4 {
		t.Fatalf("endpoints = %d", len(eps))
	}
	if eps[0].CACert != filepath.Join(base, "ca.pem") {
		t.Errorf("relative CA path not resolved: %q", eps[0].CACert)
	}
	if eps[0].timeout().Seconds() != 30 || eps[1].timeout() != defaultTimeout {
		t.Errorf("timeouts: %v %v", eps[0].timeout(), eps[1].timeout())
	}
	if eps[1].FingerprintSHA256 != fp64 {
		t.Errorf("fingerprint not normalised: %q", eps[1].FingerprintSHA256)
	}
	if !eps[0].contextAllowed("prod") || eps[0].contextAllowed("other") || eps[1].contextAllowed("prod") {
		t.Error("context allowlist wrong")
	}
	if !eps[0].isHTTPS() || eps[2].isHTTPS() {
		t.Error("isHTTPS wrong")
	}
}

func TestParseConfigRejects(t *testing.T) {
	ok := `"name":"main","url":"https://doco.lan:8443","credentialId":"dc-1"`
	cases := map[string]string{
		"unknown field":     `{` + ok + `,"caCert":"/ca.pem","insecureSkipVerify":true}`,
		"secret field":      `{` + ok + `,"caCert":"/ca.pem","apiKey":"x"}`,
		"neither":           `{` + ok + `}`,
		"both":              `{` + ok + `,"caCert":"/ca.pem","fingerprintSha256":"` + fp64 + `"}`,
		"short pin":         `{` + ok + `,"fingerprintSha256":"abcd"}`,
		"non-hex pin":       `{` + ok + `,"fingerprintSha256":"` + strings.Repeat("zz", 32) + `"}`,
		"mixed colon pin":   `{` + ok + `,"fingerprintSha256":"aa:` + fp64[2:] + `"}`,
		"http non-loopback": `{"name":"main","url":"http://doco.lan:8080","credentialId":"dc-1"}`,
		"http private ip":   `{"name":"main","url":"http://192.168.1.5:8080","credentialId":"dc-1"}`,
		"http localhost":    `{"name":"main","url":"http://localhost:8080","credentialId":"dc-1"}`,
		"http with ca":      `{"name":"main","url":"http://127.0.0.1:8080","credentialId":"dc-1","caCert":"/ca.pem"}`,
		"http with pin":     `{"name":"main","url":"http://127.0.0.1:8080","credentialId":"dc-1","fingerprintSha256":"` + fp64 + `"}`,
		"ftp scheme":        `{"name":"main","url":"ftp://doco.lan","credentialId":"dc-1","caCert":"/ca.pem"}`,
		"no scheme":         `{"name":"main","url":"doco.lan:8443","credentialId":"dc-1","caCert":"/ca.pem"}`,
		"path in url":       `{"name":"main","url":"https://doco.lan/v1","credentialId":"dc-1","caCert":"/ca.pem"}`,
		"query in url":      `{"name":"main","url":"https://doco.lan?x=1","credentialId":"dc-1","caCert":"/ca.pem"}`,
		"fragment in url":   `{"name":"main","url":"https://doco.lan#x","credentialId":"dc-1","caCert":"/ca.pem"}`,
		"userinfo in url":   `{"name":"main","url":"https://u:p@doco.lan","credentialId":"dc-1","caCert":"/ca.pem"}`,
		"bad port":          `{"name":"main","url":"https://doco.lan:99999","credentialId":"dc-1","caCert":"/ca.pem"}`,
		"empty port":        `{"name":"main","url":"https://doco.lan:","credentialId":"dc-1","caCert":"/ca.pem"}`,
		"bad name":          `{"name":"Main!","url":"https://doco.lan","credentialId":"dc-1","caCert":"/ca.pem"}`,
		"no credential":     `{"name":"main","url":"https://doco.lan","caCert":"/ca.pem"}`,
		"bad credential":    `{"name":"main","url":"https://doco.lan","credentialId":"../x","caCert":"/ca.pem"}`,
		"timeout too big":   `{` + ok + `,"caCert":"/ca.pem","timeoutSeconds":121}`,
		"timeout negative":  `{` + ok + `,"caCert":"/ca.pem","timeoutSeconds":-1}`,
		"bad context":       `{` + ok + `,"caCert":"/ca.pem","dockerContexts":["a/b"]}`,
		"duplicate context": `{` + ok + `,"caCert":"/ca.pem","dockerContexts":["a","a"]}`,
		"bad repository":    `{` + ok + `,"caCert":"/ca.pem","repositories":["a b"]}`,
		"repo traversal":    `{` + ok + `,"caCert":"/ca.pem","repositories":["../x"]}`,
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
	if _, err := ParseConfig([]byte(`{"endpoints":[]} {}`), t.TempDir()); err == nil {
		t.Error("trailing data accepted")
	}
	if _, err := ParseConfig([]byte(`{"endpoints":[],"extra":1}`), t.TempDir()); err == nil {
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
	eps, found, err := LoadConfig(filepath.Join(dir, ConfigFile))
	if err != nil || found || eps != nil {
		t.Fatalf("missing file: %v %v %v", eps, found, err)
	}
	p := writeCfg(t, dir, cfgJSON(`{"name":"main","url":"https://doco.lan","credentialId":"dc-1","fingerprintSha256":"`+fp64+`"}`), 0o600)
	eps, found, err = LoadConfig(p)
	if err != nil || !found || len(eps) != 1 {
		t.Fatalf("valid file: %v %v %v", eps, found, err)
	}
}

func TestLoadConfigErrors(t *testing.T) {
	dir := t.TempDir()
	p := writeCfg(t, dir, []byte(`{"endpoints":[{"name":"x"}]}`), 0o600)
	if _, found, err := LoadConfig(p); err == nil || !found {
		t.Errorf("invalid file: found=%v err=%v", found, err)
	}
	big := writeCfg(t, t.TempDir(), []byte(`{"endpoints":[],"pad":"`+strings.Repeat("a", maxConfigBytes)+`"}`), 0o600)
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
	t.Setenv(ConfigEnv, "/etc/orvo/dc.json")
	if got := ConfigPath("/data"); got != "/etc/orvo/dc.json" {
		t.Errorf("override = %q", got)
	}
}
