	s := hit[0]
	cut := s.last + 1
	for cut < s.end && len(bytes.TrimSpace(p.lines[cut])) == 0 {
		cut++
	}
	// A section at the end of the file also takes the blank line that
	// separated it from the previous one (undoes AddPeerSection exactly).
	from := s.start
	if cut == len(p.lines) {
		for from > 0 && len(bytes.TrimSpace(p.lines[from-1])) == 0 {
			from--
		}
	}
	out := make([]byte, 0, len(conf))
	for i, l := range p.lines {
		if i < from || i >= cut {package wireguard

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// DefaultConfigDir is where wg-quick keeps its interface files.
const DefaultConfigDir = "/etc/wireguard"

// maxConfigBytes bounds the config file the editor is willing to handle.
const maxConfigBytes = 1 << 20

// Errors of the config editor. Their texts never contain file content.
var (
	ErrPeerExists   = errors.New("peer already exists")
	ErrPeerNotFound = errors.New("peer not found")
	ErrConfig       = errors.New("config update failed")
	// errUnclear is returned for anything the strict parser does not
	// understand; the file is then left alone.
	errUnclear = errors.New("config file not understood")
)

// ConfigStore reads and writes <dir>/<iface>.conf. The path is built from a
// validated interface name only; symlinks are refused (O_NOFOLLOW).
type ConfigStore struct {
	dir string
	// BeforeRename, if set, runs after the temporary file is written and
	// synced but before it is renamed. Tests use it to inject a fault.
	BeforeRename func() error
}

// NewConfigStore returns a store for dir (default DefaultConfigDir).
func NewConfigStore(dir string) *ConfigStore {
	if dir == "" {
		dir = DefaultConfigDir
	}
	return &ConfigStore{dir: dir}
}

func (c *ConfigStore) path(iface string) (string, error) {
	if !validName(iface) {
		return "", ErrInvalidName
	}
	return filepath.Join(c.dir, iface+".conf"), nil
}

// Load reads the config of iface.
func (c *ConfigStore) Load(iface string) ([]byte, error) {
	p, err := c.path(iface)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrConfig
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, ErrConfig
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil || len(data) > maxConfigBytes {
		clear(data)
		return nil, ErrConfig
	}
	return data, nil
}

// Write stores old as <iface>.conf.bak and then replaces <iface>.conf with
// updated, both atomically (temp file in the same directory, fsync, rename,
// fsync of the directory, mode 0600). If anything fails the config file is
// unchanged.
func (c *ConfigStore) Write(iface string, old, updated []byte) error {
	p, err := c.path(iface)
	if err != nil {
		return err
	}
	if err := c.writeAtomic(p+".bak", old, nil); err != nil {
		return ErrConfig
	}
	if err := c.writeAtomic(p, updated, c.BeforeRename); err != nil {
		return ErrConfig
	}
	return nil
}

// Restore puts data back as <iface>.conf (rollback, no new backup).
func (c *ConfigStore) Restore(iface string, data []byte) error {
	p, err := c.path(iface)
	if err != nil {
		return err
	}
	if err := c.writeAtomic(p, data, nil); err != nil {
		return ErrConfig
	}
	return nil
}

func (c *ConfigStore) writeAtomic(path string, data []byte, hook func() error) (err error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp-"+hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if hook != nil {
		if err = hook(); err != nil {
			return err
		}
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	d, derr := os.Open(filepath.Dir(path))
	if derr != nil {
		return derr
	}
	defer d.Close()
	return d.Sync()
}

// parsed is a config file split into lines and sections.
type parsed struct {
	lines [][]byte // raw lines including their line ending
	eol   string
	peers []peerSection
}

type peerSection struct {
	pub        string
	start, end int // lines [start,end) of the whole section
	last       int // index of the last content line
}

// parseConfig is deliberately strict: anything it does not understand is an
// error instead of a guess. [Interface] sections are opaque; [Peer] sections
// may only contain blank lines, #-comments and "Key = Value" lines and need
// exactly one valid PublicKey.
func parseConfig(conf []byte) (*parsed, error) {
	if bytes.IndexByte(conf, 0) >= 0 {
		return nil, errUnclear
	}
	nLF := bytes.Count(conf, []byte("\n"))
	nCRLF := bytes.Count(conf, []byte("\r\n"))
	if bytes.Count(conf, []byte("\r")) != nCRLF || (nCRLF != 0 && nCRLF != nLF) {
		return nil, errUnclear // lone CR or mixed line endings
	}
	p := &parsed{eol: "\n"}
	if nCRLF > 0 {
		p.eol = "\r\n"
	}
	for rest := conf; len(rest) > 0; {
		n := bytes.IndexByte(rest, '\n') + 1
		if n == 0 {
			n = len(rest)
		}
		p.lines = append(p.lines, rest[:n])
		rest = rest[n:]
	}

	kind, start := "", 0 // "" = before the first header
	flush := func(end int) error {
		switch kind {
		case "":
			for _, l := range p.lines[start:end] {
				if t := bytes.TrimSpace(l); len(t) > 0 && t[0] != '#' {
					return errUnclear
				}
			}
		case "peer":
			ps, err := parsePeerSection(p.lines, start, end)
			if err != nil {
				return err
			}
			p.peers = append(p.peers, ps)
		}
		return nil
	}
	for i, l := range p.lines {
		t := bytes.TrimSpace(l)
		if len(t) == 0 || t[0] != '[' {
			continue
		}
		if err := flush(i); err != nil {
			return nil, err
		}
		switch strings.ToLower(string(t)) {
		case "[interface]":
			kind = "interface"
		case "[peer]":
			kind = "peer"
		default:
			return nil, errUnclear
		}
		start = i
	}
	if err := flush(len(p.lines)); err != nil {
		return nil, err
	}
	return p, nil
}

func parsePeerSection(lines [][]byte, start, end int) (peerSection, error) {
	ps := peerSection{start: start, end: end, last: start}
	for i := start + 1; i < end; i++ {
		t := bytes.TrimSpace(lines[i])
		if len(t) == 0 || t[0] == '#' {
			continue
		}
		ps.last = i
		eq := bytes.IndexByte(t, '=')
		if eq < 0 {
			return ps, errUnclear
		}
		key := strings.ToLower(string(bytes.TrimSpace(t[:eq])))
		if key != "publickey" {
			continue
		}
		val := t[eq+1:]
		if h := bytes.IndexByte(val, '#'); h >= 0 {
			val = val[:h]
		}
		pub := string(bytes.TrimSpace(val))
		if ps.pub != "" || !ValidPublicKey(pub) {
			return ps, errUnclear
		}
		ps.pub = pub
	}
	if ps.pub == "" {
		return ps, errUnclear
	}
	return ps, nil
}

// AddPeerSection returns conf with a new [Peer] section (PublicKey and
// AllowedIPs only) appended. All existing bytes stay as they are; it fails
// with ErrPeerExists if the key is already configured.
func AddPeerSection(conf []byte, pub string, allowed []netip.Prefix) ([]byte, error) {
	p, err := parseConfig(conf)
	if err != nil {
		return nil, err
	}
	for _, ps := range p.peers {
		if ps.pub == pub {
			return nil, ErrPeerExists
		}
	}
	strs := make([]string, len(allowed))
	for i, a := range allowed {
		strs[i] = a.String()
	}
	out := make([]byte, 0, len(conf)+256)
	out = append(out, conf...)
	if len(conf) > 0 {
		if conf[len(conf)-1] != '\n' {
			out = append(out, p.eol...)
		}
		if len(bytes.TrimSpace(p.lines[len(p.lines)-1])) != 0 {
			out = append(out, p.eol...)
		}
	}
	out = append(out, "[Peer]"+p.eol+"PublicKey = "+pub+p.eol+"AllowedIPs = "+strings.Join(strs, ", ")+p.eol...)
	return out, nil
}

// RemovePeerSection returns conf without the [Peer] section of pub: from its
// header to its last content line plus directly following blank lines.
// Comments are never removed. ErrPeerNotFound if there is no such section.
func RemovePeerSection(conf []byte, pub string) ([]byte, error) {
	p, err := parseConfig(conf)
	if err != nil {
		return nil, err
	}
	var hit []peerSection
	for _, ps := range p.peers {
		if ps.pub == pub {
			hit = append(hit, ps)
		}
	}
	if len(hit) == 0 {
		return nil, ErrPeerNotFound
	}
	if len(hit) > 1 {
		return nil, errUnclear
	}
	s := hit[0]
	cut := s.last + 1
	for cut < s.end && len(bytes.TrimSpace(p.lines[cut])) == 0 {
		cut++
	}
	// A section at the end of the file also takes the blank lines that
	// separated it from the previous one (undoes AddPeerSection exactly).
	from := s.start
	if cut == len(p.lines) {
		for from > 0 && len(bytes.TrimSpace(p.lines[from-1])) == 0 {
			from--
		}
	}
	out := make([]byte, 0, len(conf))
	for i, l := range p.lines {
		if i < from || i >= cut {
			out = append(out, l...)
		}
	}
	return out, nil
}
