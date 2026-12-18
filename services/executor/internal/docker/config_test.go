package docker

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestParseConfigValid(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "client.key"), "k", 0o600)
	eps, err := ParseConfig([]byte(`{"endpoints":[
	  {"name":"local","socket":"/var/run/docker.sock"},
	  {"name":"nas.lan","host":"nas.lan:2376","caCert":"ca.pem","clientCert":"/abs/client.pem","clientKey":"client.key","timeoutSeconds":5}
	]}`), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 2 || eps[0].timeout() != defaultTimeout || eps[1].timeout() != 5*time.Second {
		t.Fatalf("endpoints = %+v", eps)
	}
	if eps[1].CACert != filepath.Join(dir, "ca.pem") || eps[1].ClientCert != "/abs/client.pem" {
		t.Fatalf("paths not resolved: %+v", eps[1])
	}
}

func TestParseConfigInvalid(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "client.key"), "k", 0o600)
	tcp := func(extra string) string {
		return `{"endpoints":[{"name":"r","host":"h:2376"` + extra + `}]}`
	}
	full := `,"caCert":"ca","clientCert":"c","clientKey":"client.key"`
	cases := map[string]string{
		"not json":           `nope`,
		"unknown field":      `{"endpoints":[{"name":"a","socket":"/s","insecure":true}]}`,
		"unknown top field":  `{"endpoints":[],"x":1}`,
		"trailing data":      `{"endpoints":[]} {}`,
		"bad name":           `{"endpoints":[{"name":"A b","socket":"/s"}]}`,
		"empty name":         `{"endpoints":[{"socket":"/s"}]}`,
		"duplicate":          `{"endpoints":[{"name":"a","socket":"/s"},{"name":"a","socket":"/t"}]}`,
		"no transport":       `{"endpoints":[{"name":"a"}]}`,
		"both transports":    `{"endpoints":[{"name":"a","socket":"/s","host":"h:1"}]}`,
		"socket with tls":    `{"endpoints":[{"name":"a","socket":"/s","caCert":"ca"}]}`,
		"relative socket":    `{"endpoints":[{"name":"a","socket":"docker.sock"}]}`,
		"plain tcp":          tcp(``),
		"missing client key": tcp(`,"caCert":"ca","clientCert":"c"`),
		"scheme in host":     `{"endpoints":[{"name":"a","host":"tcp://h:2376","caCert":"ca","clientCert":"c","clientKey":"client.key"}]}`,
		"no port":            `{"endpoints":[{"name":"a","host":"h","caCert":"ca","clientCert":"c","clientKey":"client.key"}]}`,
		"bad port":           `{"endpoints":[{"name":"a","host":"h:99999","caCert":"ca","clientCert":"c","clientKey":"client.key"}]}`,
		"negative timeout":   `{"endpoints":[{"name":"a","socket":"/s","timeoutSeconds":-1}]}`,
		"huge timeout":       `{"endpoints":[{"name":"a","socket":"/s","timeoutSeconds":9999}]}`,
		"key missing":        `{"endpoints":[{"name":"a","host":"h:1","caCert":"ca","clientCert":"c","clientKey":"gone.key"}]}`,
	}
	for name, body := range cases {
		if _, err := ParseConfig([]byte(body), dir); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := ParseConfig([]byte(tcp(full)), dir); err != nil {
		t.Errorf("control case failed: %v", err)
	}
}

func TestParseConfigRejectsOpenKeyFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix modes")
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "client.key"), "k", 0o640)
	_, err := ParseConfig([]byte(`{"endpoints":[{"name":"a","host":"h:1","caCert":"ca","clientCert":"c","clientKey":"client.key"}]}`), dir)
	if err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ConfigFile)

	if eps, found, err := LoadConfig(path); err != nil || found || eps != nil {
		t.Fatalf("missing file: %v %v %v", eps, found, err)
	}

	writeFile(t, path, `{"endpoints":[{"name":"local","socket":"/var/run/docker.sock"}]}`, 0o600)
	eps, found, err := LoadConfig(path)
	if err != nil || !found || len(eps) != 1 || eps[0].Name != "local" {
		t.Fatalf("valid file: %v %v %v", eps, found, err)
	}

	writeFile(t, path, `{"endpoints":[{"name":"local"}]}`, 0o600)
	if _, found, err := LoadConfig(path); err == nil || !found {
		t.Fatalf("invalid file must fail: %v %v", found, err)
	}

	if runtime.GOOS != "windows" {
		writeFile(t, path, `{"endpoints":[]}`, 0o644)
		if _, _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Fatalf("open config file must fail: %v", err)
		}
	}
}

func TestConfigPath(t *testing.T) {
	t.Setenv(ConfigEnv, "")
	if got := ConfigPath("/data"); got != filepath.Join("/data", ConfigFile) {
		t.Fatalf("got %s", got)
	}
	t.Setenv(ConfigEnv, "/etc/orvo/docker.json")
	if got := ConfigPath("/data"); got != "/etc/orvo/docker.json" {
		t.Fatalf("got %s", got)
	}
}
