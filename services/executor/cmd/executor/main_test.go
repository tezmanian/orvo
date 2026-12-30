package main

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/credstore"
	"github.com/tezmanian/orvo/services/executor/internal/dococd"
	"github.com/tezmanian/orvo/services/executor/internal/pki"
	"github.com/tezmanian/orvo/services/executor/internal/proxmox"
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

func TestInitIfMissingIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	exportDir := t.TempDir()
	if code, _, e := runCmd("init", "-if-missing", "-san", "executor", "-data-dir", dir, "-export-dir", exportDir); code != 0 {
		t.Fatalf("first init = %d: %s", code, e)
	}
	keyBefore := readFile(t, credstore.KeyPath(dir))
	caBefore := readFile(t, filepath.Join(pki.PKIDir(dir), pki.CAKeyFile))
	if err := os.Remove(filepath.Join(exportDir, pki.ClientKeyFile)); err != nil {
		t.Fatal(err)
	}

	code, _, e := runCmd("init", "-if-missing", "-san", "executor", "-data-dir", dir, "-export-dir", exportDir)
	if code != 0 {
		t.Fatalf("second init = %d: %s", code, e)
	}
	if !bytes.Equal(keyBefore, readFile(t, credstore.KeyPath(dir))) {
		t.Fatal("credential key was replaced")
	}
	if !bytes.Equal(caBefore, readFile(t, filepath.Join(pki.PKIDir(dir), pki.CAKeyFile))) {
		t.Fatal("PKI was replaced")
	}
	// The export is refreshed from the existing PKI.
	readFile(t, filepath.Join(exportDir, pki.ClientKeyFile))
	if _, err := os.Stat(filepath.Join(exportDir, pki.CAKeyFile)); err == nil {
		t.Fatal("CA key was exported")
	}
}

func TestInitIfMissingRejectsForce(t *testing.T) {
	if code, _, _ := runCmd("init", "-if-missing", "-force", "-data-dir", t.TempDir()); code != 2 {
		t.Fatalf("init -if-missing -force = %d, want 2", code)
	}
}

func newTestStore(t *testing.T, dir string) *credstore.Store {
	t.Helper()
	if code, _, e := runCmd("init", "-data-dir", dir); code != 0 {
		t.Fatalf("init = %d: %s", code, e)
	}
	key, err := credstore.LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := credstore.Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func writeProxmoxConfig(t *testing.T, dir, credID string) {
	t.Helper()
	cfg := `{"clusters":[{"name":"lab","host":"pve.lan:8006","credentialId":"` + credID + `","fingerprintSha256":"` + strings.Repeat("ab", 32) + `"}]}`
	if err := os.WriteFile(filepath.Join(dir, proxmox.ConfigFile), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRegisterProxmox(t *testing.T) {
	t.Setenv(proxmox.ConfigEnv, "")
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	// No configuration file: no actions, no error.
	dir := t.TempDir()
	store := newTestStore(t, dir)
	reg := action.NewRegistry()
	if err := registerProxmox(reg, dir, store, logger); err != nil || len(reg.Names()) != 0 {
		t.Fatalf("without config: err=%v actions=%v", err, reg.Names())
	}

	// Invalid configuration is a start-up error.
	if err := os.WriteFile(filepath.Join(dir, proxmox.ConfigFile), []byte(`{"clusters":[{"name":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := registerProxmox(action.NewRegistry(), dir, store, logger); err == nil {
		t.Error("invalid configuration accepted")
	}

	// Missing vault entry is a start-up error.
	writeProxmoxConfig(t, dir, "missing-entry")
	if err := registerProxmox(action.NewRegistry(), dir, store, logger); err == nil {
		t.Error("missing proxmox.token entry accepted")
	}

	// Entry of the wrong type is a start-up error.
	wrong, err := store.Create(credstore.TypeDockerEndpoint, "docker", []byte("something"))
	if err != nil {
		t.Fatal(err)
	}
	writeProxmoxConfig(t, dir, wrong.ID)
	if err := registerProxmox(action.NewRegistry(), dir, store, logger); err == nil {
		t.Error("wrong credential type accepted")
	}

	// Valid entry: the eight actions are registered; an unreachable cluster is
	// not a start-up error.
	const secret = "orvo@pve!monitor=3f2b8c1e-9d4a-4b7e-8a61-5c0d2e7f9a10"
	meta, err := store.Create(credstore.TypeProxmoxToken, "pve", []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	writeProxmoxConfig(t, dir, meta.ID)
	reg = action.NewRegistry()
	if err := registerProxmox(reg, dir, store, logger); err != nil {
		t.Fatal(err)
	}
	if len(reg.Names()) != 8 {
		t.Errorf("actions = %v", reg.Names())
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
	if len(reg.Names()) != 4 {
		t.Errorf("actions = %v", reg.Names())
	}
}

func writeDococdConfig(t *testing.T, dir, credID string) {
	t.Helper()
	cfg := `{"endpoints":[{"name":"main","url":"https://doco.lan:8443","credentialId":"` + credID + `","fingerprintSha256":"` + strings.Repeat("ab", 32) + `"}]}`
	if err := os.WriteFile(filepath.Join(dir, dococd.ConfigFile), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRegisterDococd(t *testing.T) {
	t.Setenv(dococd.ConfigEnv, "")
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	// No configuration file: no actions, no error.
	dir := t.TempDir()
	store := newTestStore(t, dir)
	reg := action.NewRegistry()
	if err := registerDococd(reg, dir, store, logger); err != nil || len(reg.Names()) != 0 {
		t.Fatalf("without config: err=%v actions=%v", err, reg.Names())
	}

	// Invalid configuration is a start-up error.
	if err := os.WriteFile(filepath.Join(dir, dococd.ConfigFile), []byte(`{"endpoints":[{"name":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := registerDococd(action.NewRegistry(), dir, store, logger); err == nil {
		t.Error("invalid configuration accepted")
	}

	// Missing vault entry is a start-up error.
	writeDococdConfig(t, dir, "missing-entry")
	if err := registerDococd(action.NewRegistry(), dir, store, logger); err == nil {
		t.Error("missing dococd.apikey entry accepted")
	}

	// Entry of the wrong type is a start-up error.
	wrong, err := store.Create(credstore.TypeDockerEndpoint, "docker", []byte("something"))
	if err != nil {
		t.Fatal(err)
	}
	writeDococdConfig(t, dir, wrong.ID)
	if err := registerDococd(action.NewRegistry(), dir, store, logger); err == nil {
		t.Error("wrong credential type accepted")
	}

	// Valid entry: the seven read and six write actions are registered; an
	// unreachable doco-cd is not a start-up error.
	meta, err := store.Create(credstore.TypeDocoCDAPIKey, "doco", []byte("dcd_0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	writeDococdConfig(t, dir, meta.ID)
	reg = action.NewRegistry()
	if err := registerDococd(reg, dir, store, logger); err != nil {
		t.Fatal(err)
	}
	if len(reg.Names()) != 13 {
		t.Errorf("actions = %v", reg.Names())
	}
}
