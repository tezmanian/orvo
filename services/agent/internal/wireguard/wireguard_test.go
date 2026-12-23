package wireguard

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// key builds a valid base64 encoded 32 byte key from a filler byte.
func key(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

var (
	// Sentinels for key material that must never leave the parser.
	privSentinel = key(0xA1)
	pskSentinel  = key(0xB2)
	pubIface     = key(0x11)
	pubPeer1     = key(0x22)
	pubPeer2     = key(0x33)
)

func line(fields ...string) string { return strings.Join(fields, "\t") + "\n" }

func validDump() string {
	return line(privSentinel, pubIface, "51820", "0xca6c") +
		line(pubPeer1, pskSentinel, "203.0.113.7:51820", "10.0.0.2/32,fd00::2/128", "1700000000", "1234", "5678", "25") +
		line(pubPeer2, "(none)", "[2001:db8::1]:443", "(none)", "0", "0", "0", "off")
}

func TestParseValid(t *testing.T) {
	info, peers, err := ParseDump([]byte(validDump()))
	if err != nil {
		t.Fatal(err)
	}
	if info.PublicKey != pubIface || info.ListenPort != 51820 || info.Fwmark != 0xca6c || info.PeerCount != 2 {
		t.Errorf("info = %+v", info)
	}
	if len(peers) != 2 {
		t.Fatalf("peers = %d", len(peers))
	}
	p := peers[0]
	if p.PublicKey != pubPeer1 || p.Endpoint != "203.0.113.7:51820" || len(p.AllowedIPs) != 2 ||
		p.AllowedIPs[1] != "fd00::2/128" || p.LatestHandshake != 1700000000 ||
		p.TransferRx != 1234 || p.TransferTx != 5678 || p.PersistentKeepalive != 25 {
		t.Errorf("peer 0 = %+v", p)
	}
	q := peers[1]
	if q.Endpoint != "[2001:db8::1]:443" || len(q.AllowedIPs) != 0 || q.AllowedIPs == nil || q.PersistentKeepalive != 0 {
		t.Errorf("peer 1 = %+v", q)
	}
}

func TestParseNoPeersAndNoneValues(t *testing.T) {
	info, peers, err := ParseDump([]byte(line("(none)", "(none)", "0", "off")))
	if err != nil || info.PublicKey != "" || info.ListenPort != 0 || info.Fwmark != 0 || len(peers) != 0 || peers == nil {
		t.Fatalf("info=%+v peers=%v err=%v", info, peers, err)
	}
	_, peers, err = ParseDump([]byte(line(privSentinel, pubIface, "1", "off") +
		line(pubPeer1, "(none)", "(none)", "(none)", "0", "0", "0", "off")))
	if err != nil || len(peers) != 1 || peers[0].Endpoint != "" {
		t.Fatalf("peers=%v err=%v", peers, err)
	}
}

func TestParseRejects(t *testing.T) {
	ifaceLine := line(privSentinel, pubIface, "51820", "off")
	peer := func(f ...string) string { return line(f...) }
	okPeer := []string{pubPeer1, pskSentinel, "1.2.3.4:5", "10.0.0.0/24", "1", "2", "3", "off"}
	with := func(i int, v string) string {
		f := append([]string(nil), okPeer...)
		f[i] = v
		return ifaceLine + peer(f...)
	}
	badIface := func(i int, v string) string {
		f := []string{privSentinel, pubIface, "51820", "off"}
		f[i] = v
		return line(f...)
	}
	cases := map[string]string{
		"empty":               "",
		"only newline":        "\n",
		"no trailing newline": strings.TrimSuffix(ifaceLine, "\n"),
		"blank line":          ifaceLine + "\n",
		"blank first line":    "\n" + ifaceLine,
		"iface 3 fields":      line(privSentinel, pubIface, "1"),
		"iface 5 fields":      line(privSentinel, pubIface, "1", "off", "x"),
		"peer 7 fields":       ifaceLine + line(pubPeer1, pskSentinel, "1.2.3.4:5", "10.0.0.0/24", "1", "2", "3"),
		"peer 9 fields":       ifaceLine + line(pubPeer1, pskSentinel, "1.2.3.4:5", "10.0.0.0/24", "1", "2", "3", "off", "x"),
		"iface bad base64":    badIface(1, strings.Repeat("!", 44)),
		"iface short key":     badIface(1, base64.StdEncoding.EncodeToString(make([]byte, 31))),
		"iface long key":      badIface(1, base64.StdEncoding.EncodeToString(make([]byte, 33))),
		"iface port 65536":    badIface(2, "65536"),
		"iface port neg":      badIface(2, "-1"),
		"iface port text":     badIface(2, "abc"),
		"iface port plus":     badIface(2, "+1"),
		"iface fwmark bad":    badIface(3, "0xzz"),
		"iface fwmark big":    badIface(3, "0x1ffffffff"),
		"iface fwmark empty":  badIface(3, ""),
		"peer bad base64":     with(0, strings.Repeat("%", 44)),
		"peer short key":      with(0, base64.StdEncoding.EncodeToString(make([]byte, 16))),
		"peer none key":       with(0, "(none)"),
		"peer endpoint":       with(2, "example.org:51820"),
		"peer endpoint v6":    with(2, "2001:db8::1:51820"),
		"peer endpoint port":  with(2, "1.2.3.4:70000"),
		"peer endpoint zero":  with(2, "1.2.3.4:0"),
		"peer cidr":           with(3, "10.0.0.0/33"),
		"peer cidr text":      with(3, "garbage"),
		"peer cidr list":      with(3, "10.0.0.0/24,"),
		"peer cidr space":     with(3, "10.0.0.0/24, 10.0.1.0/24"),
		"peer hs neg":         with(4, "-1"),
		"peer hs huge":        with(4, "99999999999999999999999"),
		"peer rx overflow":    with(5, "18446744073709551616"),
		"peer rx too big":     with(5, "18446744073709551615"),
		"peer tx neg":         with(6, "-5"),
		"peer keepalive":      with(7, "65536"),
		"peer keepalive neg":  with(7, "-1"),
		"crlf":                strings.ReplaceAll(validDump(), "\n", "\r\n"),
		"binary":              "\x00\x01\x02\xff\xfe\n",
		"binary with tabs":    "\x00\t\x01\t\x02\t\xff\n",
		"too long line":       line(privSentinel, pubIface, "1", strings.Repeat("0", maxLineBytes)),
		"too many peers":      ifaceLine + strings.Repeat(line(pubPeer1, pskSentinel, "(none)", "(none)", "0", "0", "0", "off"), maxPeers+1),
	}
	for name, in := range cases {
		info, peers, err := ParseDump([]byte(in))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if info != (InterfaceInfo{}) || peers != nil {
			t.Errorf("%s: partial result returned", name)
		}
		for _, s := range []string{privSentinel, pskSentinel, pubIface, pubPeer1} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: error contains key material", name)
			}
		}
	}
}

func TestParseMaxPeers(t *testing.T) {
	in := line(privSentinel, pubIface, "1", "off") +
		strings.Repeat(line(pubPeer1, pskSentinel, "(none)", "(none)", "0", "0", "0", "off"), maxPeers)
	if _, peers, err := ParseDump([]byte(in)); err != nil || len(peers) != maxPeers {
		t.Fatalf("len=%d err=%v", len(peers), err)
	}
}

type fakeRunner struct {
	mu    sync.Mutex
	calls [][]string
	out   string
	err   error
}

func (f *fakeRunner) Run(_ context.Context, args []string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string(nil), args...))
	f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return []byte(f.out), nil
}

func (f *fakeRunner) n() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func TestServiceQueries(t *testing.T) {
	r := &fakeRunner{out: validDump()}
	s, err := NewService(nil, r, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	peers, err := s.Peers(context.Background(), "wg0")
	if err != nil || len(peers) != 2 {
		t.Fatalf("peers=%v err=%v", peers, err)
	}
	ifs, err := s.Interfaces(context.Background(), "wg0")
	if err != nil || len(ifs) != 1 || ifs[0].Name != "wg0" || ifs[0].PeerCount != 2 {
		t.Fatalf("ifs=%+v err=%v", ifs, err)
	}
	for _, c := range r.calls {
		if strings.Join(c, " ") != "show wg0 dump" {
			t.Errorf("args = %v", c)
		}
	}
	// Without a name and without an allowlist there is nothing to enumerate.
	if _, err := s.Interfaces(context.Background(), ""); !errors.Is(err, ErrNoInterface) {
		t.Errorf("err = %v", err)
	}
}

func TestServiceAllowlistAndAll(t *testing.T) {
	r := &fakeRunner{out: validDump()}
	s, err := NewService([]string{"wg1", "wg0"}, r, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ifs, err := s.Interfaces(context.Background(), "")
	if err != nil || len(ifs) != 2 || ifs[0].Name != "wg0" || ifs[1].Name != "wg1" {
		t.Fatalf("ifs=%+v err=%v", ifs, err)
	}
	before := r.n()
	if _, err := s.Peers(context.Background(), "wg2"); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("err = %v", err)
	}
	if r.n() != before {
		t.Error("runner called for a name outside the allowlist")
	}
	if _, err := NewService([]string{"bad/name"}, r, 0); err == nil {
		t.Error("invalid allowlist entry accepted")
	}
}

func TestInvalidNamesNeverStartTheRunner(t *testing.T) {
	r := &fakeRunner{out: validDump()}
	s, _ := NewService(nil, r, time.Second)
	names := []string{"", "all", "interfaces", "0123456789abcdef", "wg/0", "wg 0", "..", ".", "-wg0", "wg\x00", "wg\n0", "wgü", "../etc"}
	for _, n := range names {
		if _, err := s.Peers(context.Background(), n); !errors.Is(err, ErrInvalidName) {
			t.Errorf("%q: err = %v", n, err)
		}
	}
	if r.n() != 0 {
		t.Errorf("runner called %d times", r.n())
	}
}

func TestKeyMaterialNeverLeaks(t *testing.T) {
	old := slog.Default()
	var logBuf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, nil)))
	defer slog.SetDefault(old)

	check := func(what string, b []byte) {
		for _, s := range []string{privSentinel, pskSentinel} {
			if bytes.Contains(b, []byte(s)) {
				t.Errorf("%s contains key material", what)
			}
		}
	}

	ok := &fakeRunner{out: validDump()}
	s, _ := NewService(nil, ok, time.Second)
	peers, err := s.Peers(context.Background(), "wg0")
	if err != nil {
		t.Fatal(err)
	}
	ifs, err := s.Interfaces(context.Background(), "wg0")
	if err != nil {
		t.Fatal(err)
	}
	pj, _ := json.Marshal(peers)
	ij, _ := json.Marshal(ifs)
	check("peers json", pj)
	check("interfaces json", ij)

	// Broken line after the key columns: the error must stay generic.
	broken := line(privSentinel, pubIface, "51820", "off") +
		line(pubPeer1, pskSentinel, "garbage", "10.0.0.2/32", "1", "2", "3", "off")
	bad := &fakeRunner{out: broken}
	s, _ = NewService(nil, bad, time.Second)
	_, err = s.Peers(context.Background(), "wg0")
	if err == nil {
		t.Fatal("broken dump accepted")
	}
	check("error text", []byte(err.Error()))
	check("log output", logBuf.Bytes())

	// Runner failing with an error that (wrongly) contains key material.
	leaky := &fakeRunner{err: errors.New("boom " + privSentinel)}
	s, _ = NewService(nil, leaky, time.Second)
	_, err = s.Peers(context.Background(), "wg0")
	if err == nil {
		t.Fatal("runner error swallowed")
	}
	check("runner error text", []byte(err.Error()))
}

func TestWgRunnerRefusesOtherArguments(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"show"},
		{"show", "wg0"},
		{"show", "wg0", "dump", "extra"},
		{"set", "wg0", "dump"},
		{"show", "wg0", "private-key"},
		{"show", "all", "dump"},
		{"show", "-wg0", "dump"},
		{"show", "wg/0", "dump"},
		{"show", "", "dump"},
		{"sh", "-c", "id"},
	} {
		if argsAreFixed(args) {
			t.Errorf("%v accepted", args)
		}
		if _, err := (WgRunner{}).Run(context.Background(), args); err == nil {
			t.Errorf("%v executed", args)
		}
	}
	if !argsAreFixed(Args("wg0")) {
		t.Error("own args rejected")
	}
}
