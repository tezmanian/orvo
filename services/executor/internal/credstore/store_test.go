package credstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const marker = "SECRET-MARKER-123"

func testKey(b byte) []byte { return bytes.Repeat([]byte{b}, KeySize) }

func openStore(t *testing.T, dir string, key []byte) (*Store, *time.Time) {
	t.Helper()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s, err := Open(dir, key, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	return s, &now
}

func skipOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
}

func readEntry(t *testing.T, dir, id string) entryFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, DirName, id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var f entryFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func writeEntry(t *testing.T, dir, id string, f entryFile) {
	t.Helper()
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, DirName, id+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, _ := openStore(t, dir, testKey(1))
	m, err := s.Create(TypeProxmoxToken, "pve main", []byte(marker))
	if err != nil {
		t.Fatal(err)
	}
	if !idRE.MatchString(m.ID) || m.Type != TypeProxmoxToken || m.Name != "pve main" {
		t.Fatalf("unexpected meta %+v", m)
	}
	got, err := s.Decrypt(m.ID)
	if err != nil || string(got) != marker {
		t.Fatalf("Decrypt = %q, %v", got, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, DirName, m.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(marker)) {
		t.Fatal("secret stored in plaintext")
	}
	// A reopened store with the same key reads the entry.
	s2, _ := openStore(t, dir, testKey(1))
	if got, err := s2.Decrypt(m.ID); err != nil || string(got) != marker {
		t.Fatalf("reopened Decrypt = %q, %v", got, err)
	}
}

func TestWrongKeyRejected(t *testing.T) {
	dir := t.TempDir()
	s, _ := openStore(t, dir, testKey(1))
	if _, err := s.Create(TypeKubeconfig, "k", []byte(marker)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, testKey(2)); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Open with wrong key: %v", err)
	}
	if _, err := Open(dir, []byte("short")); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestTamperingRejected(t *testing.T) {
	setup := func(t *testing.T) (string, Meta) {
		dir := t.TempDir()
		s, _ := openStore(t, dir, testKey(1))
		m, err := s.Create(TypeProxmoxToken, "a", []byte(marker))
		if err != nil {
			t.Fatal(err)
		}
		return dir, m
	}
	cases := []struct {
		name   string
		mutate func(f *entryFile)
	}{
		{"ciphertext", func(f *entryFile) { f.Ciphertext[0] ^= 1 }},
		{"nonce", func(f *entryFile) { f.Nonce[0] ^= 1 }},
		{"short nonce", func(f *entryFile) { f.Nonce = f.Nonce[:4] }},
		{"type swapped", func(f *entryFile) { f.Type = TypeDockerEndpoint }},
		{"unknown type", func(f *entryFile) { f.Type = "evil.type" }},
	}
	for _, tc := range cases {
		name, mutate := tc.name, tc.mutate
		dir, m := setup(t)
		f := readEntry(t, dir, m.ID)
		mutate(&f)
		writeEntry(t, dir, m.ID, f)
		if _, err := Open(dir, testKey(1)); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: Open err = %v, want ErrCorrupt", name, err)
		}
	}

	// An entry moved to another id fails (AAD contains the id).
	dir, m := setup(t)
	f := readEntry(t, dir, m.ID)
	f.ID = "other-id"
	writeEntry(t, dir, "other-id", f)
	if err := os.Remove(filepath.Join(dir, DirName, m.ID+".json")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, testKey(1)); !errors.Is(err, ErrCorrupt) {
		t.Errorf("swapped id: Open err = %v, want ErrCorrupt", err)
	}

	// The file name must match the id inside.
	dir, m = setup(t)
	f = readEntry(t, dir, m.ID)
	writeEntry(t, dir, "renamed", f)
	if _, err := Open(dir, testKey(1)); !errors.Is(err, ErrCorrupt) {
		t.Errorf("file name mismatch: Open err = %v, want ErrCorrupt", err)
	}
}

func TestTamperingAfterOpenRejected(t *testing.T) {
	dir := t.TempDir()
	s, _ := openStore(t, dir, testKey(1))
	m, err := s.Create(TypeProxmoxToken, "a", []byte(marker))
	if err != nil {
		t.Fatal(err)
	}
	f := readEntry(t, dir, m.ID)
	f.Ciphertext[0] ^= 1
	writeEntry(t, dir, m.ID, f)
	if _, err := s.Decrypt(m.ID); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Decrypt err = %v, want ErrCorrupt", err)
	}
}

func TestOpenRejectsBadFiles(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	s, _ := openStore(t, dir, testKey(1))
	m, err := s.Create(TypeProxmoxToken, "a", []byte(marker))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, DirName, m.ID+".json")

	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, testKey(1)); err == nil {
		t.Error("entry with mode 0644 accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, testKey(1)); !errors.Is(err, ErrCorrupt) {
		t.Errorf("broken JSON: err = %v", err)
	}
}

func TestFilePermissions(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	s, _ := openStore(t, dir, testKey(1))
	m, err := s.Create(TypeProxmoxToken, "a", []byte(marker))
	if err != nil {
		t.Fatal(err)
	}
	di, err := os.Stat(filepath.Join(dir, DirName))
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Errorf("directory mode = %04o", di.Mode().Perm())
	}
	fi, err := os.Stat(filepath.Join(dir, DirName, m.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %04o", fi.Mode().Perm())
	}
	if _, err := s.Replace(m.ID, []byte("x")); err != nil {
		t.Fatal(err)
	}
	fi, _ = os.Stat(filepath.Join(dir, DirName, m.ID+".json"))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode after replace = %04o", fi.Mode().Perm())
	}
}

func TestNoTempLeftovers(t *testing.T) {
	dir := t.TempDir()
	s, _ := openStore(t, dir, testKey(1))
	m, _ := s.Create(TypeProxmoxToken, "a", []byte("x"))
	if _, err := s.Replace(m.ID, []byte("y")); err != nil {
		t.Fatal(err)
	}
	des, err := os.ReadDir(filepath.Join(dir, DirName))
	if err != nil {
		t.Fatal(err)
	}
	if len(des) != 1 || des[0].Name() != m.ID+".json" {
		t.Fatalf("unexpected files: %v", des)
	}
}

func TestNonceChangesOnEveryWrite(t *testing.T) {
	dir := t.TempDir()
	s, _ := openStore(t, dir, testKey(1))
	m, _ := s.Create(TypeProxmoxToken, "a", []byte("same"))
	n1 := readEntry(t, dir, m.ID).Nonce
	if _, err := s.Replace(m.ID, []byte("same")); err != nil {
		t.Fatal(err)
	}
	n2 := readEntry(t, dir, m.ID).Nonce
	if bytes.Equal(n1, n2) {
		t.Fatal("nonce reused")
	}
}

func TestValidation(t *testing.T) {
	s, _ := openStore(t, t.TempDir(), testKey(1))
	if _, err := s.Create("nope", "a", []byte("x")); !errors.Is(err, ErrInvalidType) {
		t.Errorf("type: %v", err)
	}
	for _, name := range []string{"", " x", "../x", "a/b", strings.Repeat("a", 65)} {
		if _, err := s.Create(TypeProxmoxToken, name, []byte("x")); !errors.Is(err, ErrInvalidName) {
			t.Errorf("name %q: %v", name, err)
		}
	}
	if _, err := s.Create(TypeProxmoxToken, "a", nil); !errors.Is(err, ErrSecretSize) {
		t.Errorf("empty secret: %v", err)
	}
	for _, id := range []string{"", "../etc/passwd", "A", "a/b", "a.b", "-a", strings.Repeat("a", 64)} {
		if _, err := s.Replace(id, []byte("x")); !errors.Is(err, ErrInvalidID) {
			t.Errorf("replace id %q: %v", id, err)
		}
		if err := s.Delete(id); !errors.Is(err, ErrInvalidID) {
			t.Errorf("delete id %q: %v", id, err)
		}
		if _, err := s.Decrypt(id); !errors.Is(err, ErrInvalidID) {
			t.Errorf("decrypt id %q: %v", id, err)
		}
	}
	if _, err := s.Replace("unknown", []byte("x")); !errors.Is(err, ErrNotFound) {
		t.Errorf("replace unknown: %v", err)
	}
	if err := s.Delete("unknown"); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete unknown: %v", err)
	}
}

func TestSizeLimitsPerType(t *testing.T) {
	s, _ := openStore(t, t.TempDir(), testKey(1))
	if _, err := s.Create(TypeProxmoxToken, "ok", bytes.Repeat([]byte("a"), DefaultMaxSecretBytes)); err != nil {
		t.Fatalf("default limit: %v", err)
	}
	if _, err := s.Create(TypeProxmoxToken, "big", bytes.Repeat([]byte("a"), DefaultMaxSecretBytes+1)); !errors.Is(err, ErrSecretSize) {
		t.Errorf("over default limit: %v", err)
	}
	m, err := s.Create(TypeKubeconfig, "ok", bytes.Repeat([]byte("a"), KubeconfigMaxSecretBytes))
	if err != nil {
		t.Fatalf("kubeconfig limit: %v", err)
	}
	if _, err := s.Create(TypeKubeconfig, "big", bytes.Repeat([]byte("a"), KubeconfigMaxSecretBytes+1)); !errors.Is(err, ErrSecretSize) {
		t.Errorf("over kubeconfig limit: %v", err)
	}
	if _, err := s.Replace(m.ID, bytes.Repeat([]byte("a"), KubeconfigMaxSecretBytes+1)); !errors.Is(err, ErrSecretSize) {
		t.Errorf("replace over kubeconfig limit: %v", err)
	}
}

func TestNameUniquePerType(t *testing.T) {
	s, _ := openStore(t, t.TempDir(), testKey(1))
	if _, err := s.Create(TypeProxmoxToken, "main", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(TypeProxmoxToken, "MAIN", []byte("x")); !errors.Is(err, ErrDuplicate) {
		t.Errorf("duplicate: %v", err)
	}
	if _, err := s.Create(TypeDockerEndpoint, "main", []byte("x")); err != nil {
		t.Errorf("same name, other type: %v", err)
	}
}

func TestReplaceAndDelete(t *testing.T) {
	dir := t.TempDir()
	s, clock := openStore(t, dir, testKey(1))
	m, err := s.Create(TypeProxmoxToken, "a", []byte("old"))
	if err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(time.Hour)
	r, err := s.Replace(m.ID, []byte("new"))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Created.Equal(m.Created) || !r.Updated.After(m.Updated) || r.Name != "a" || r.Type != TypeProxmoxToken {
		t.Fatalf("meta after replace: %+v (before %+v)", r, m)
	}
	if got, _ := s.Decrypt(m.ID); string(got) != "new" {
		t.Fatalf("secret after replace = %q", got)
	}
	if err := s.Delete(m.ID); err != nil {
		t.Fatal(err)
	}
	if len(s.List()) != 0 {
		t.Fatal("entry still listed")
	}
	if _, err := os.Stat(filepath.Join(dir, DirName, m.ID+".json")); !os.IsNotExist(err) {
		t.Fatalf("file still present: %v", err)
	}
	if _, err := s.Decrypt(m.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Decrypt after delete: %v", err)
	}
}

func TestListHasNoSecrets(t *testing.T) {
	s, _ := openStore(t, t.TempDir(), testKey(1))
	if _, err := s.Create(TypeProxmoxToken, "a", []byte(marker)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(TypeKubeconfig, "b", []byte(marker)); err != nil {
		t.Fatal(err)
	}
	list := s.List()
	if len(list) != 2 {
		t.Fatalf("len = %d", len(list))
	}
	out, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{marker, "ciphertext", "nonce", "secret"} {
		if strings.Contains(string(out), bad) {
			t.Errorf("list output contains %q: %s", bad, out)
		}
	}
}

func TestOpenIgnoresTempLeftovers(t *testing.T) {
	dir := t.TempDir()
	openStore(t, dir, testKey(1))
	if err := os.WriteFile(filepath.Join(dir, DirName, tmpPrefix+"123"), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, testKey(1)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, DirName, "stray.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, testKey(1)); err == nil {
		t.Fatal("unexpected file accepted")
	}
}

func TestGenerateAndLoadKey(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadKey(dir); err == nil {
		t.Fatal("missing key accepted")
	}
	if err := GenerateKey(dir, false); err != nil {
		t.Fatal(err)
	}
	key, err := LoadKey(dir)
	if err != nil || len(key) != KeySize {
		t.Fatalf("LoadKey: %d bytes, %v", len(key), err)
	}
	if !KeyExists(dir) {
		t.Fatal("KeyExists = false")
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(KeyPath(dir))
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("key mode = %04o", fi.Mode().Perm())
		}
	}
	if err := GenerateKey(dir, false); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("overwrite without force: %v", err)
	}
	same, _ := LoadKey(dir)
	if !bytes.Equal(key, same) {
		t.Fatal("key changed without force")
	}
	if err := GenerateKey(dir, true); err != nil {
		t.Fatal(err)
	}
	fresh, _ := LoadKey(dir)
	if bytes.Equal(key, fresh) {
		t.Fatal("key not replaced with force")
	}
}

func TestLoadKeyRejectsBadFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(KeyPath(dir), []byte("too short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(dir); err == nil {
		t.Error("wrong length accepted")
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.WriteFile(KeyPath(dir), testKey(7), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(KeyPath(dir), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(dir); err == nil {
		t.Error("mode 0644 accepted")
	}
}

func TestDocoCDAPIKeyType(t *testing.T) {
	if !containsString(Types(), TypeDocoCDAPIKey) || TypeDocoCDAPIKey != "dococd.apikey" {
		t.Fatalf("types = %v", Types())
	}
	s, _ := openStore(t, t.TempDir(), testKey(1))
	m, err := s.Create(TypeDocoCDAPIKey, "doco", []byte("dcd_key"))
	if err != nil || m.Type != TypeDocoCDAPIKey {
		t.Fatalf("create: %+v %v", m, err)
	}
	if _, err := s.Create(TypeDocoCDAPIKey, "big", bytes.Repeat([]byte("a"), DefaultMaxSecretBytes+1)); !errors.Is(err, ErrSecretSize) {
		t.Errorf("oversize secret: %v", err)
	}
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
