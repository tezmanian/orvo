package wireguard

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var pubNew = key(0x44)

// peerRunner is the fake wg: it answers the dump query and records every call.
type peerRunner struct {
	mu     sync.Mutex
	calls  [][]string
	setErr error
}

func (f *peerRunner) Run(_ context.Context, args []string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string(nil), args...))
	if len(args) == 3 {
		return []byte(line(privSentinel, pubIface, "51820", "off")), nil
	}
	if f.setErr != nil {
		return nil, f.setErr
	}
	return nil, nil
}

func (f *peerRunner) n() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *peerRunner) all() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var b strings.Builder
	for _, c := range f.calls {
		b.WriteString(strings.Join(c, " ") + "\n")
	}
	return b.String()
}

var serverPriv = key(0xC3)

func serverConf(eol string) string {
	s := "# managed by hand\n" +
		"[Interface]\n" +
		"Address = 10.0.0.1/24\n" +
		"ListenPort = 51820\n" +
		"PrivateKey = " + serverPriv + "\n" +
		"PostUp = iptables -A FORWARD -i %i -j ACCEPT # [Peer]\n" +
		"\n" +
		"# laptop\n" +
		"[Peer]\n" +
		"PublicKey = " + pubPeer1 + "\n" +
		"AllowedIPs = 10.0.0.2/32\n" +
		"\n" +
		"[Peer]\n" +
		"# phone\n" +
		"PublicKey = " + pubPeer2 + "\n" +
		"PresharedKey = " + pskSentinel + "\n" +
		"AllowedIPs = 10.0.0.3/32\n"
	return strings.ReplaceAll(s, "\n", eol)
}

func newPeerService(t *testing.T, conf string) (*Service, *peerRunner, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "wg0.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &peerRunner{}
	s, err := NewService([]string{"wg0"}, r, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s.UseConfig(NewConfigStore(dir))
	return s, r, dir
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGenerateKeyPair(t *testing.T) {
	p1, pub1, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	p2, pub2, _ := GenerateKeyPair()
	if len(p1) != 32 || !ValidPublicKey(pub1) {
		t.Fatalf("len=%d pub=%q", len(p1), pub1)
	}
	k, err := ecdh.X25519().NewPrivateKey(p1)
	if err != nil || base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()) != pub1 {
		t.Error("public key does not match private key")
	}
	if bytes.Equal(p1, p2) || pub1 == pub2 {
		t.Error("two calls returned the same pair")
	}
}

func TestAddPeerReturnsSecretOnceAndNeverStoresIt(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	log.SetOutput(&logs)
	t.Cleanup(func() { slog.SetDefault(old); log.SetOutput(os.Stderr) })

	s, r, dir := newPeerService(t, serverConf("\n"))
	res, err := s.AddPeer(context.Background(), "wg0", []string{"10.0.0.9/32"}, "vpn.example.org:51820")
	if err != nil {
		t.Fatal(err)
	}
	priv := string(res.privateKey)
	if len(priv) != 44 {
		t.Fatalf("private key = %d bytes", len(priv))
	}
	body, err := res.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), priv) {
		t.Error("response lacks the private key")
	}
	for _, want := range []string{"[Interface]\\nPrivateKey = " + priv, "Address = 10.0.0.9/32", "PublicKey = " + pubIface, "Endpoint = vpn.example.org:51820"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("config lacks %q", want)
		}
	}

	conf := readFile(t, filepath.Join(dir, "wg0.conf"))
	if !strings.HasPrefix(conf, serverConf("\n")) || !strings.Contains(conf, "PublicKey = "+res.PublicKey+"\nAllowedIPs = 10.0.0.9/32\n") {
		t.Errorf("server config = %q", conf)
	}
	if got := readFile(t, filepath.Join(dir, "wg0.conf.bak")); got != serverConf("\n") {
		t.Error("backup is not the previous version")
	}
	for _, f := range []string{"wg0.conf", "wg0.conf.bak"} {
		if st, _ := os.Stat(filepath.Join(dir, f)); st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v", f, st.Mode().Perm())
		}
	}
	privRaw, _ := base64.StdEncoding.DecodeString(priv)
	for name, hay := range map[string]string{"config": conf, "backup": readFile(t, filepath.Join(dir, "wg0.conf.bak")), "wg args": r.all(), "logs": logs.String()} {
		if strings.Contains(hay, priv) || strings.Contains(hay, string(privRaw)) {
			t.Errorf("private key found in %s", name)
		}
	}
	want := fmt.Sprintf("set wg0 peer %s allowed-ips 10.0.0.9/32", res.PublicKey)
	if !strings.Contains(r.all(), want) {
		t.Errorf("wg calls = %q", r.all())
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 2 {
		t.Errorf("leftover files in config dir: %v", ents)
	}

	res.Wipe()
	if strings.Contains(string(res.privateKey), priv) || strings.Contains(string(res.config), priv) {
		t.Error("Wipe left secrets behind")
	}
}

func TestAddPeerErrorsAreGenericAndRollBack(t *testing.T) {
	for _, eol := range []string{"\n", "\r\n"} {
		orig := serverConf(eol)
		s, r, dir := newPeerService(t, orig)
		r.setErr = errors.New("boom " + privSentinel)
		_, err := s.AddPeer(context.Background(), "wg0", []string{"10.0.0.9/32"}, "")
		if err == nil || err.Error() != "wg failed" {
			t.Fatalf("err = %v", err)
		}
		if got := readFile(t, filepath.Join(dir, "wg0.conf")); got != orig {
			t.Error("config not rolled back after failing wg set (add)")
		}

		// remove: wg fails, config must be restored.
		r.setErr = errors.New("boom")
		if err := s.RemovePeer(context.Background(), "wg0", pubPeer1); err == nil || err.Error() != "wg failed" {
			t.Fatalf("remove err = %v", err)
		}
		if got := readFile(t, filepath.Join(dir, "wg0.conf")); got != orig {
			t.Error("config not rolled back after failing wg set (remove)")
		}
	}
}

func TestRollbackFailureAsksForManualCheck(t *testing.T) {
	s, r, dir := newPeerService(t, serverConf("\n"))
	r.setErr = errors.New("x")
	// Make the rollback impossible: when wg set runs, the config path becomes a
	// directory.
	rr := &hookRunner{peerRunner: r, after: func() {
		_ = os.Remove(filepath.Join(dir, "wg0.conf"))
		_ = os.Mkdir(filepath.Join(dir, "wg0.conf"), 0o700)
	}}
	s.runner = rr
	_, err := s.AddPeer(context.Background(), "wg0", []string{"10.0.0.9/32"}, "")
	if !errors.Is(err, ErrManualCheck) {
		t.Fatalf("err = %v", err)
	}
}

// hookRunner runs after() before every wg set.
type hookRunner struct {
	*peerRunner
	after func()
}

func (h *hookRunner) Run(ctx context.Context, args []string) ([]byte, error) {
	if len(args) != 3 {
		h.after()
	}
	return h.peerRunner.Run(ctx, args)
}

func TestRemovePeer(t *testing.T) {
	for _, eol := range []string{"\n", "\r\n"} {
		orig := serverConf(eol)
		s, r, dir := newPeerService(t, orig)
		if err := s.RemovePeer(context.Background(), "wg0", pubPeer1); err != nil {
			t.Fatal(err)
		}
		want := strings.Replace(orig, strings.ReplaceAll("[Peer]\nPublicKey = "+pubPeer1+"\nAllowedIPs = 10.0.0.2/32\n\n", "\n", eol), "", 1)
		if got := readFile(t, filepath.Join(dir, "wg0.conf")); got != want {
			t.Errorf("config after remove = %q, want %q", got, want)
		}
		if readFile(t, filepath.Join(dir, "wg0.conf.bak")) != orig {
			t.Error("backup missing")
		}
		if !strings.Contains(r.all(), "set wg0 peer "+pubPeer1+" remove") {
			t.Errorf("calls = %q", r.all())
		}
		if err := s.RemovePeer(context.Background(), "wg0", pubPeer1); !errors.Is(err, ErrPeerNotFound) {
			t.Errorf("second remove: %v", err)
		}
	}
}

func TestAddThenRemoveRestoresBytes(t *testing.T) {
	orig := serverConf("\r\n")
	prefixes, _ := ParseAllowedIPs([]string{"10.0.0.9/32", "fd00::9/128"})
	added, err := AddPeerSection([]byte(orig), pubNew, prefixes)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(added), orig) || !strings.HasSuffix(string(added), "AllowedIPs = 10.0.0.9/32, fd00::9/128\r\n") {
		t.Errorf("added = %q", added)
	}
	if _, err := AddPeerSection(added, pubNew, prefixes); !errors.Is(err, ErrPeerExists) {
		t.Errorf("duplicate add: %v", err)
	}
	back, err := RemovePeerSection(added, pubNew)
	if err != nil || string(back) != orig {
		t.Errorf("round trip = %q, %v", back, err)
	}
	// File without final newline.
	noNL := strings.TrimSuffix(serverConf("\n"), "\n")
	added, err = AddPeerSection([]byte(noNL), pubNew, prefixes)
	if err != nil || !strings.HasPrefix(string(added), noNL+"\n\n[Peer]\n") {
		t.Errorf("no final newline: %q %v", added, err)
	}
	if _, err := AddPeerSection(nil, pubNew, prefixes); err != nil {
		t.Errorf("empty file: %v", err)
	}
}

func TestParserRejectsUnclearFiles(t *testing.T) {
	good := "[Peer]\nPublicKey = " + pubPeer1 + "\nAllowedIPs = 10.0.0.2/32\n"
	cases := map[string]string{
		"unknown section":    "[Foo]\n" + good,
		"header comment":     "[Peer] # x\nPublicKey = " + pubPeer1 + "\n",
		"peer without key":   "[Peer]\nAllowedIPs = 10.0.0.2/32\n",
		"peer junk line":     "[Peer]\nPublicKey = " + pubPeer1 + "\nfoo\n",
		"two public keys":    "[Peer]\nPublicKey = " + pubPeer1 + "\nPublicKey = " + pubPeer2 + "\n",
		"bad public key":     "[Peer]\nPublicKey = abc\n",
		"line before header": "Address = 1\n" + good,
		"lone CR":            "[Interface]\rAddress = 1\n",
		"mixed endings":      "[Interface]\r\nAddress = 1\n",
		"NUL":                "[Interface]\x00\n",
	}
	for name, conf := range cases {
		if _, err := AddPeerSection([]byte(conf), pubNew, mustPrefixes(t, "10.0.0.9/32")); err == nil {
			t.Errorf("%s: add accepted", name)
		}
		if _, err := RemovePeerSection([]byte(conf), pubPeer1); err == nil {
			t.Errorf("%s: remove accepted", name)
		}
	}
	if _, err := RemovePeerSection([]byte(good+"\n"+good), pubPeer1); err == nil {
		t.Error("remove with two matching sections accepted")
	}
}

func mustPrefixes(t *testing.T, s ...string) []netip.Prefix {
	t.Helper()
	p, err := ParseAllowedIPs(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigWriteIsAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wg0.conf")
	orig := serverConf("\n")
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	c := NewConfigStore(dir)
	c.BeforeRename = func() error { return errors.New("injected") }
	if err := c.Write("wg0", []byte(orig), []byte("new")); err == nil {
		t.Fatal("injected fault ignored")
	}
	if readFile(t, path) != orig {
		t.Error("original changed although rename never happened")
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
	c.BeforeRename = nil
	if err := c.Write("wg0", []byte(orig), []byte("new")); err != nil || readFile(t, path) != "new" {
		t.Fatalf("write: %v", err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", st.Mode().Perm())
	}
}

func TestConfigStoreRefusesSymlinksAndBadNames(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.conf")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "wg0.conf")); err != nil {
		t.Fatal(err)
	}
	c := NewConfigStore(dir)
	if _, err := c.Load("wg0"); err == nil {
		t.Error("symlinked config was read")
	}
	for _, n := range []string{"..", ".", "../wg0", "a/b", "", "-x", "all"} {
		if _, err := c.Load(n); err == nil {
			t.Errorf("name %q accepted", n)
		}
		if err := c.Write(n, nil, nil); err == nil {
			t.Errorf("write with name %q accepted", n)
		}
	}
}

func TestInvalidInputNeverStartsAProcess(t *testing.T) {
	s, r, _ := newPeerService(t, serverConf("\n"))
	ctx := context.Background()
	ok := []string{"10.0.0.9/32"}
	many := make([]string, 9)
	for i := range many {
		many[i] = fmt.Sprintf("10.0.%d.1/32", i)
	}
	bad := map[string]func() error{
		"name":          func() error { _, e := s.AddPeer(ctx, "wg/0", ok, ""); return e },
		"dotdot":        func() error { _, e := s.AddPeer(ctx, "..", ok, ""); return e },
		"not allowed":   func() error { _, e := s.AddPeer(ctx, "wg1", ok, ""); return e },
		"no cidr":       func() error { _, e := s.AddPeer(ctx, "wg0", nil, ""); return e },
		"host bits":     func() error { _, e := s.AddPeer(ctx, "wg0", []string{"10.0.0.9/24"}, ""); return e },
		"default":       func() error { _, e := s.AddPeer(ctx, "wg0", []string{"0.0.0.0/0"}, ""); return e },
		"text":          func() error { _, e := s.AddPeer(ctx, "wg0", []string{"10.0.0.9/32; id"}, ""); return e },
		"comma":         func() error { _, e := s.AddPeer(ctx, "wg0", []string{"10.0.0.9/32,10.0.0.8/32"}, ""); return e },
		"dupe cidr":     func() error { _, e := s.AddPeer(ctx, "wg0", []string{"10.0.0.9/32", "10.0.0.9/32"}, ""); return e },
		"too many":      func() error { _, e := s.AddPeer(ctx, "wg0", many, ""); return e },
		"endpoint":      func() error { _, e := s.AddPeer(ctx, "wg0", ok, "no-port"); return e },
		"endpoint nl":   func() error { _, e := s.AddPeer(ctx, "wg0", ok, "a.b:1\nPostUp=x"); return e },
		"endpoint port": func() error { _, e := s.AddPeer(ctx, "wg0", ok, "a.b:70000"); return e },
		"rm name":       func() error { return s.RemovePeer(ctx, "wg/0", pubPeer1) },
		"rm allowlist":  func() error { return s.RemovePeer(ctx, "wg1", pubPeer1) },
		"rm short key":  func() error { return s.RemovePeer(ctx, "wg0", "abc") },
		"rm bad base64": func() error { return s.RemovePeer(ctx, "wg0", strings.Repeat("!", 44)) },
		"rm long key":   func() error { return s.RemovePeer(ctx, "wg0", base64.StdEncoding.EncodeToString(make([]byte, 33))) },
		"rm flag":       func() error { return s.RemovePeer(ctx, "wg0", "--"+pubPeer1[2:]) },
	}
	for name, f := range bad {
		if err := f(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if r.n() != 0 {
		t.Errorf("%d processes started for invalid input", r.n())
	}
}

func TestWgRunnerAcceptsOnlyTheFixedSetForms(t *testing.T) {
	good := [][]string{
		SetArgs("wg0", pubPeer1, []string{"10.0.0.2/32", "fd00::2/128"}),
		RemoveArgs("wg0", pubPeer1),
		Args("wg0"),
	}
	for _, a := range good {
		if !argsAreFixed(a) {
			t.Errorf("%v rejected", a)
		}
	}
	bad := [][]string{
		{"set", "wg0", "peer", pubPeer1},
		{"set", "wg0", "peer", pubPeer1, "remove", "x"},
		{"set", "wg0", "private-key", "/dev/stdin"},
		{"set", "wg0", "peer", pubPeer1, "preshared-key", "/tmp/x"},
		{"set", "wg0", "peer", pubPeer1, "endpoint", "1.2.3.4:5"},
		{"set", "wg0", "peer", pubPeer1, "allowed-ips", "10.0.0.2/32;id"},
		{"set", "wg0", "peer", pubPeer1, "allowed-ips", "10.0.0.2/24"},
		{"set", "wg0", "peer", pubPeer1, "allowed-ips", ""},
		{"set", "wg0", "peer", "short", "remove"},
		{"set", "wg/0", "peer", pubPeer1, "remove"},
		{"set", "-wg0", "peer", pubPeer1, "remove"},
		{"set", "all", "peer", pubPeer1, "remove"},
		{"del", "wg0", "peer", pubPeer1, "remove"},
		{"genkey"},
	}
	for _, a := range bad {
		if argsAreFixed(a) {
			t.Errorf("%v accepted", a)
		}
		if _, err := (WgRunner{}).Run(context.Background(), a); err == nil {
			t.Errorf("%v executed", a)
		}
	}
}
