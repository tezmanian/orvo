package state

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testID = "0123456789abcdef0123456789abcdef"

func material(t *testing.T) Material {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Material{Key: key, CertPEM: []byte("CERT"), CAPEM: []byte("CA"), AgentID: testID}
}

func TestSaveLoadAndModes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	m := material(t)
	if err := s.Save(m); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(dir)
	if info.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %04o", info.Mode().Perm())
	}
	for _, name := range []string{KeyFile, CertFile, CAFile, AgentIDFile} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %04o", name, fi.Mode().Perm())
		}
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !got.Key.Equal(m.Key) || got.AgentID != testID || string(got.CertPEM) != "CERT" || string(got.CAPEM) != "CA" {
		t.Errorf("round trip mismatch")
	}
}

func TestNoTempFilesLeft(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Save(material(t)); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 4 {
		t.Errorf("want 4 files, got %d", len(entries))
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Errorf("temp file left: %s", e.Name())
		}
	}
}

func TestLoadFailsOnLooseMode(t *testing.T) {
	for _, mode := range []os.FileMode{0o644, 0o660, 0o604} {
		dir := t.TempDir()
		_ = os.Chmod(dir, 0o700)
		s, _ := Open(dir, false)
		if err := s.Save(material(t)); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, KeyFile), mode); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Load(); err == nil {
			t.Errorf("mode %04o accepted", mode)
		}
	}
}

func TestOpenRejectsLooseDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, false); err == nil {
		t.Fatal("0755 directory accepted")
	}
}

func TestSaveRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	s, _ := Open(dir, false)
	if err := s.Save(material(t)); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(material(t)); err != ErrAlreadyEnrolled {
		t.Fatalf("got %v", err)
	}
}

func TestSaveRejectsIncomplete(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	s, _ := Open(dir, false)
	m := material(t)
	m.AgentID = "../x"
	if err := s.Save(m); err == nil {
		t.Fatal("bad agent id accepted")
	}
	if s.HasCertificate() {
		t.Fatal("certificate written for invalid material")
	}
}
