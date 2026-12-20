package unifi

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const goodPin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func epJSON(extra string) string {
	return `{"endpoints":[{"name":"main","url":"https://192.168.1.1","credential":"unifi-main","variant":"unifios",` + extra + `}]}`
}

func TestParseConfigValid(t *testing.T) {
	eps, err := ParseConfig([]byte(epJSON(`"fingerprintSha256":"`+strings.ToUpper(goodPin)+`","timeoutSeconds":5`)), "/etc/orvo")
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 1 || eps[0].FingerprintSHA256 != goodPin || eps[0].timeout().Seconds() != 5 {
		t.Fatalf("eps = %+v", eps)
	}
	eps, err = ParseConfig([]byte(epJSON(`"caCert":"ca.pem"`)), "/etc/orvo")
	if err != nil {
		t.Fatal(err)
	}
	if eps[0].CACert != filepath.Join("/etc/orvo", "ca.pem") {
		t.Errorf("caCert = %q", eps[0].CACert)
	}
	eps, err = ParseConfig([]byte(`{"endpoints":[{"name":"c","url":"https://ctl.lan:8443/","credential":"x","variant":"classic","caCert":"/ca.pem"}]}`), "/")
	if err != nil || eps[0].Variant != VariantClassic {
		t.Fatalf("classic: %v %+v", err, eps)
	}
}

func TestParseConfigInvalid(t *testing.T) {
	base := `"name":"main","url":"https://h","credential":"unifi-main","variant":"unifios"`
	cases := []struct{ name, in string }{
		{"unknown field", `{"endpoints":[],"extra":1}`},
		{"unknown ep field", `{"endpoints":[{` + base + `,"password":"x","fingerprintSha256":"` + goodPin + `"}]}`},
		{"trailing data", epJSON(`"caCert":"/c"`) + `{}`},
		{"not json", `nope`},
		{"http url", `{"endpoints":[{"name":"main","url":"http://h","credential":"c","variant":"unifios","caCert":"/c"}]}`},
		{"userinfo", `{"endpoints":[{"name":"main","url":"https://u:p@h","credential":"c","variant":"unifios","caCert":"/c"}]}`},
		{"query", `{"endpoints":[{"name":"main","url":"https://h?a=1","credential":"c","variant":"unifios","caCert":"/c"}]}`},
		{"path", `{"endpoints":[{"name":"main","url":"https://h/api","credential":"c","variant":"unifios","caCert":"/c"}]}`},
		{"no host", `{"endpoints":[{"name":"main","url":"https://","credential":"c","variant":"unifios","caCert":"/c"}]}`},
		{"no trust anchor", `{"endpoints":[{` + base + `}]}`},
		{"both anchors", `{"endpoints":[{` + base + `,"caCert":"/c","fingerprintSha256":"` + goodPin + `"}]}`},
		{"short pin", epJSON(`"fingerprintSha256":"abcd"`)},
		{"non-hex pin", epJSON(`"fingerprintSha256":"` + strings.Repeat("zz", 32) + `"`)},
		{"missing cred", `{"endpoints":[{"name":"main","url":"https://h","variant":"unifios","caCert":"/c"}]}`},
		{"bad cred id", `{"endpoints":[{"name":"main","url":"https://h","credential":"../x","variant":"unifios","caCert":"/c"}]}`},
		{"bad variant", `{"endpoints":[{"name":"main","url":"https://h","credential":"c","variant":"v9","caCert":"/c"}]}`},
		{"missing variant", `{"endpoints":[{"name":"main","url":"https://h","credential":"c","caCert":"/c"}]}`},
		{"bad name", `{"endpoints":[{"name":"Main X","url":"https://h","credential":"c","variant":"unifios","caCert":"/c"}]}`},
		{"bad timeout", epJSON(`"caCert":"/c","timeoutSeconds":9999`)},
		{"duplicate", `{"endpoints":[{` + base + `,"caCert":"/c"},{` + base + `,"caCert":"/c"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseConfig([]byte(tc.in), "/"); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestParseConfigTooManyEndpoints(t *testing.T) {
	var parts []string
	for i := 0; i <= maxEndpoints; i++ {
		parts = append(parts, `{"name":"e`+strings.Repeat("a", i%5)+string(rune('a'+i%26))+`","url":"https://h","credential":"c","variant":"unifios","caCert":"/c"}`)
	}
	if _, err := ParseConfig([]byte(`{"endpoints":[`+strings.Join(parts, ",")+`]}`), "/"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ConfigFile)

	if eps, found, err := LoadConfig(path); err != nil || found || eps != nil {
		t.Fatalf("missing file: %v %v %v", eps, found, err)
	}

	write := func(content string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(epJSON(`"fingerprintSha256":"`+goodPin+`"`), 0o600)
	if eps, found, err := LoadConfig(path); err != nil || !found || len(eps) != 1 {
		t.Fatalf("valid file: %v %v %v", eps, found, err)
	}

	write(`{"endpoints":[{"name":"x"}]}`, 0o600)
	if _, found, err := LoadConfig(path); err == nil || !found {
		t.Fatalf("invalid file: found=%v err=%v", found, err)
	}

	write(`{"endpoints":[],"pad":"`+strings.Repeat("a", maxConfigBytes)+`"}`, 0o600)
	if _, _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized file: %v", err)
	}

	if runtime.GOOS != "windows" {
		write(epJSON(`"fingerprintSha256":"`+goodPin+`"`), 0o644)
		if _, found, err := LoadConfig(path); err == nil || !found {
			t.Fatalf("group-readable file accepted: %v", err)
		}
	}
}

func TestConfigPath(t *testing.T) {
	t.Setenv(ConfigEnv, "")
	if got := ConfigPath("/data"); got != filepath.Join("/data", ConfigFile) {
		t.Errorf("default path = %q", got)
	}
	t.Setenv(ConfigEnv, "/x/u.json")
	if got := ConfigPath("/data"); got != "/x/u.json" {
		t.Errorf("env path = %q", got)
	}
}
