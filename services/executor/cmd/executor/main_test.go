package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/credstore"
	"github.com/tezmanian/orvo/services/executor/internal/pki"
	"github.com/tezmanian/orvo/services/executor/internal/unifi"
)

func runCmd(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestInitCreatesKey(t *testing.T) {
	dir := t.TempDir()
	code, out, errOut := runCmd("init", "-data-dir", dir)
	if code != 0 {
		t.Fatalf("init = %d: %s", code, errOut)
	}
	key, err := credstore.LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, string(key)) || strings.Contains(errOut, string(key)) {
		t.Error("init printed the key")
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(credstore.KeyPath(dir))
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("key mode = %04o", fi.Mode().Perm())
		}
	}
}

func TestInitDoesNotOverwriteKey(t *testing.T) {
	dir := t.TempDir()
	if code, _, e := runCmd("init", "-data-dir", dir); code != 0 {
		t.Fatalf("init = %d: %s", code, e)
	}
	before := readFile(t, credstore.KeyPath(dir))
	caBefore := readFile(t, filepath.Join(pki.PKIDir(dir), pki.CAKeyFile))

	if code, _, _ := runCmd("init", "-data-dir", dir); code == 0 {
		t.Fatal("second init succeeded")
	}
	if !bytes.Equal(before, readFile(t, credstore.KeyPath(dir))) {
		t.Fatal("key was overwritten without -force")
	}
	if !bytes.Equal(caBefore, readFile(t, filepath.Join(pki.PKIDir(dir), pki.CAKeyFile))) {
		t.Fatal("PKI was replaced without -force")
	}

	if code, _, e := runCmd("init", "-force", "-data-dir", dir); code != 0 {
		t.Fatalf("init -force = %d: %s", code, e)
	}
	if bytes.Equal(before, readFile(t, credstore.KeyPath(dir))) {
		t.Fatal("-force did not replace the key")
	}
}

func TestInitRetrofitsKeyForExistingPKI(t *testing.T) {
	dir := t.TempDir()
	if code, _, e := runCmd("init", "-data-dir", dir); code != 0 {
		t.Fatalf("init = %d: %s", code, e)
	}
	if err := os.Remove(credstore.KeyPath(dir)); err != nil {
		t.Fatal(err)
	}
	pkiDir := pki.PKIDir(dir)
	files := []string{pki.CACertFile, pki.CAKeyFile, pki.ServerCertFile, pki.ServerKeyFile, pki.ClientCertFile, pki.ClientKeyFile}
	before := map[string][]byte{}
	for _, f := range files {
		before[f] = readFile(t, filepath.Join(pkiDir, f))
	}

	code, _, e := runCmd("init", "-data-dir", dir)
	if code != 0 {
		t.Fatalf("retrofit init = %d: %s", code, e)
	}
	if _, err := credstore.LoadKey(dir); err != nil {
		t.Fatalf("key not created: %v", err)
	}
	for _, f := range files {
		if !bytes.Equal(before[f], readFile(t, filepath.Join(pkiDir, f))) {
			t.Errorf("PKI file %s changed", f)
		}
	}
}

func TestServeWithoutKeyFails(t *testing.T) {
	dir := t.TempDir()
	if code, _, e := runCmd("init", "-data-dir", dir); code != 0 {
		t.Fatalf("init = %d: %s", code, e)
	}
	if err := os.Remove(credstore.KeyPath(dir)); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCmd("serve", "-data-dir", dir)
	if code != 1 {
		t.Fatalf("serve without key = %d, want 1", code)
	}
	if !strings.Contains(errOut, "credential key") {
		t.Errorf("stderr = %q", errOut)
	}
}

func TestServeWithBadKeyFails(t *testing.T) {
	dir := t.TempDir()
	if code, _, e := runCmd("init", "-data-dir", dir); code != 0 {
		t.Fatalf("init = %d: %s", code, e)
	}
	if err := os.WriteFile(credstore.KeyPath(dir), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCmd("serve", "-data-dir", dir); code != 1 {
		t.Fatalf("serve with short key = %d, want 1", code)
	}
}

func TestRegisterUnifiMissingConfig(t *testing.T) {
	t.Setenv(unifi.ConfigEnv, "")
	reg := action.NewRegistry()
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	if err := registerUnifi(reg, t.TempDir(), nil, logger); err != nil {
		t.Fatalf("missing file must not be an error: %v", err)
	}
	if len(reg.Names()) != 0 {
		t.Errorf("actions registered without configuration: %v", reg.Names())
	}
	if !strings.Contains(logs.String(), "unifi actions are disabled") {
		t.Errorf("missing info log: %s", logs.String())
	}
}

func TestRegisterUnifiInvalidConfigFails(t *testing.T) {
	t.Setenv(unifi.ConfigEnv, "")
	dir := t.TempDir()
	bad := `{"endpoints":[{"name":"main","url":"http://192.168.1.1","credential":"c","variant":"unifios","fingerprintSha256":"` + strings.Repeat("ab", 32) + `"}]}`
	if err := os.WriteFile(filepath.Join(dir, unifi.ConfigFile), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))
	if err := registerUnifi(action.NewRegistry(), dir, nil, logger); err == nil {
		t.Fatal("invalid configuration must be a start-up error")
	}
}

func TestRegisterUnifiValidConfigRegistersActions(t *testing.T) {
	t.Setenv(unifi.ConfigEnv, "")
	dir := t.TempDir()
	good := `{"endpoints":[{"name":"main","url":"https://192.168.1.1","credential":"c","variant":"unifios","fingerprintSha256":"` + strings.Repeat("ab", 32) + `"}]}`
	if err := os.WriteFile(filepath.Join(dir, unifi.ConfigFile), []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	reg := action.NewRegistry()
	logger := slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))
	// The controller is never contacted at start-up.
	if err := registerUnifi(reg, dir, nil, logger); err != nil {
		t.Fatal(err)
	}
	if len(reg.Names()) != 3 {
		t.Errorf("actions = %v", reg.Names())
	}
}
