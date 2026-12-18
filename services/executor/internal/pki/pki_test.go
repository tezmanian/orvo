package pki

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func skipOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
}

func TestInitCreatesFilesWithRestrictedPermissions(t *testing.T) {
	skipOnWindows(t)
	data := t.TempDir()
	dir, err := Init(data, InitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Errorf("pki dir mode = %04o, want 0700", info.Mode().Perm())
	}
	for _, name := range []string{CACertFile, CAKeyFile, ServerCertFile, ServerKeyFile, ClientCertFile, ClientKeyFile, RevokedFile} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %04o, want 0600", name, fi.Mode().Perm())
		}
	}
	if err := CheckPermissions(dir); err != nil {
		t.Errorf("CheckPermissions: %v", err)
	}
}

func TestInitDoesNotOverwriteExistingPKI(t *testing.T) {
	data := t.TempDir()
	dir, err := Init(data, InitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, CAKeyFile))
	if _, err := Init(data, InitOptions{}); err == nil {
		t.Fatal("second init succeeded, want error")
	}
	after, _ := os.ReadFile(filepath.Join(dir, CAKeyFile))
	if string(before) != string(after) {
		t.Error("CA key changed despite refused init")
	}
	if _, err := Init(data, InitOptions{Force: true}); err != nil {
		t.Fatalf("forced init: %v", err)
	}
	forced, _ := os.ReadFile(filepath.Join(dir, CAKeyFile))
	if string(before) == string(forced) {
		t.Error("CA key unchanged after forced init")
	}
}

func TestCheckPermissionsFailsClosed(t *testing.T) {
	skipOnWindows(t)
	dir, err := Init(t.TempDir(), InitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, CAKeyFile)
	if err := os.Chmod(keyPath, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := CheckPermissions(dir); err == nil {
		t.Error("group-readable CA key accepted")
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := CheckPermissions(dir); err == nil {
		t.Error("group-readable pki directory accepted")
	}
}

func TestRotateClientRevokesOldCertificate(t *testing.T) {
	dir, err := Init(t.TempDir(), InitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	old, err := ReadCertificate(filepath.Join(dir, ClientCertFile))
	if err != nil {
		t.Fatal(err)
	}
	res, err := RotateClient(dir)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := ReadCertificate(filepath.Join(dir, ClientCertFile))
	if err != nil {
		t.Fatal(err)
	}
	if res.OldSerial != SerialString(old) || res.NewSerial != SerialString(fresh) || res.OldSerial == res.NewSerial {
		t.Errorf("unexpected rotate result %+v", res)
	}
	deny := NewDenyList(filepath.Join(dir, RevokedFile))
	if revoked, err := deny.IsRevoked(old); err != nil || !revoked {
		t.Errorf("old cert revoked=%v err=%v, want true", revoked, err)
	}
	if revoked, err := deny.IsRevoked(fresh); err != nil || revoked {
		t.Errorf("new cert revoked=%v err=%v, want false", revoked, err)
	}
}

func TestRevokeIsIdempotent(t *testing.T) {
	dir, err := Init(t.TempDir(), InitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := ReadCertificate(filepath.Join(dir, ClientCertFile))
	path := filepath.Join(dir, RevokedFile)
	for i := 0; i < 2; i++ {
		if err := Revoke(path, cert, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := readDenyList(path, false)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries=%v err=%v, want exactly one", entries, err)
	}
}

func TestDefectiveDenyListFailsClosed(t *testing.T) {
	dir, err := Init(t.TempDir(), InitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := ReadCertificate(filepath.Join(dir, ClientCertFile))
	path := filepath.Join(dir, RevokedFile)
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDenyList(path).IsRevoked(cert); err == nil {
		t.Error("corrupt deny list did not produce an error")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDenyList(path).IsRevoked(cert); err == nil {
		t.Error("missing deny list did not produce an error")
	}
}

func TestExportClientNeverWritesCAKey(t *testing.T) {
	dir, err := Init(t.TempDir(), InitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "api")
	if err := ExportClient(dir, target); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(target)
	got := map[string]bool{}
	for _, e := range entries {
		got[e.Name()] = true
	}
	want := map[string]bool{CACertFile: true, ClientCertFile: true, ClientKeyFile: true}
	if len(got) != len(want) {
		t.Fatalf("exported %v, want %v", got, want)
	}
	for n := range want {
		if !got[n] {
			t.Errorf("missing %s", n)
		}
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(filepath.Join(target, ClientKeyFile))
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("exported key mode = %04o, want 0600", fi.Mode().Perm())
		}
	}
}
