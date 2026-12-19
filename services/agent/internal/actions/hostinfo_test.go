package actions

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

type infoFiles struct {
	osRelease, kernel, procVersion, uptime *string
}

func str(s string) *string { return &s }

func (f infoFiles) sources(t *testing.T) InfoSources {
	t.Helper()
	dir := t.TempDir()
	put := func(name string, content *string) string {
		p := filepath.Join(dir, name)
		if content != nil {
			if err := os.WriteFile(p, []byte(*content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return p
	}
	return InfoSources{
		OSRelease:     put("os-release", f.osRelease),
		KernelRelease: put("osrelease", f.kernel),
		ProcVersion:   put("version", f.procVersion),
		Uptime:        put("uptime", f.uptime),
	}
}

func runInfo(t *testing.T, s InfoSources, params string) Result {
	t.Helper()
	reg, err := New(Options{Info: s, Runner: &fakeRunner{}})
	if err != nil {
		t.Fatal(err)
	}
	return reg.Execute(context.Background(), ActionSystemInfo, json.RawMessage(params))
}

func decodeInfo(t *testing.T, res Result) SystemInfo {
	t.Helper()
	if !res.OK {
		t.Fatalf("not ok: %+v", res)
	}
	var si SystemInfo
	if err := json.Unmarshal(res.Data, &si); err != nil {
		t.Fatal(err)
	}
	return si
}

func TestSystemInfoFromFiles(t *testing.T) {
	f := infoFiles{
		osRelease: str("NAME=\"Debian GNU/Linux\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\n"),
		kernel:    str("6.1.0-18-amd64\n"),
		uptime:    str("12345.67 54321.00\n"),
	}
	si := decodeInfo(t, runInfo(t, f.sources(t), `{}`))
	if si.OS != "Debian GNU/Linux 12 (bookworm)" || si.Kernel != "6.1.0-18-amd64" || si.UptimeSeconds != 12345 {
		t.Errorf("info %+v", si)
	}
	for _, p := range []string{``, `null`} {
		decodeInfo(t, runInfo(t, f.sources(t), p))
	}
}

func TestSystemInfoRejectsParams(t *testing.T) {
	f := infoFiles{osRelease: str("ID=x\n"), kernel: str("6.1\n"), uptime: str("1.0 1.0\n")}
	for _, p := range []string{`{"x":1}`, `[]`, `"a"`, `{} {}`} {
		if res := runInfo(t, f.sources(t), p); res.OK {
			t.Errorf("params %q accepted", p)
		}
	}
}

func TestOSNameFallbacks(t *testing.T) {
	cases := []struct {
		content, want string
	}{
		{"NAME=Alpine\nID=alpine\n", "Alpine"},
		{"ID=arch\n", "arch"},
		{"# comment\nPRETTY_NAME='Single Quoted'\n", "Single Quoted"},
		{"PRETTY_NAME=\"Esc \\\"q\\\" \\\\ \"\n", "Esc \"q\" \\"},
		{"PRETTY_NAME=\"\"\nNAME=Fallback\n", "Fallback"},
		{"PRETTY_NAME=Plain Text\n", "Plain Text"},
	}
	for _, c := range cases {
		f := infoFiles{osRelease: str(c.content), kernel: str("6.1\n"), uptime: str("1 1\n")}
		si := decodeInfo(t, runInfo(t, f.sources(t), `{}`))
		if si.OS != c.want {
			t.Errorf("%q: got %q want %q", c.content, si.OS, c.want)
		}
	}
}

func TestKernelFallbackToProcVersion(t *testing.T) {
	f := infoFiles{
		osRelease:   str("ID=x\n"),
		procVersion: str("Linux version 5.15.0-91-generic (buildd@lcy02) (gcc) #101 SMP\n"),
		uptime:      str("1 1\n"),
	}
	si := decodeInfo(t, runInfo(t, f.sources(t), `{}`))
	if si.Kernel != "5.15.0-91-generic" {
		t.Errorf("kernel %q", si.Kernel)
	}
}

func TestMissingFilesGiveErrors(t *testing.T) {
	ok := infoFiles{osRelease: str("ID=x\n"), kernel: str("6.1\n"), uptime: str("1 1\n")}
	broken := []infoFiles{
		{kernel: ok.kernel, uptime: ok.uptime},
		{osRelease: ok.osRelease, uptime: ok.uptime},
		{osRelease: ok.osRelease, kernel: ok.kernel},
		{osRelease: str("\n"), kernel: ok.kernel, uptime: ok.uptime},
		{osRelease: ok.osRelease, kernel: ok.kernel, uptime: str("abc\n")},
		{osRelease: ok.osRelease, kernel: ok.kernel, uptime: str("-5.0 1\n")},
		{osRelease: ok.osRelease, kernel: ok.kernel, uptime: str("NaN 1\n")},
		{osRelease: ok.osRelease, kernel: ok.kernel, uptime: str("")},
		{osRelease: ok.osRelease, procVersion: str("garbage\n"), uptime: ok.uptime},
	}
	for i, f := range broken {
		if res := runInfo(t, f.sources(t), `{}`); res.OK || res.Error == "" {
			t.Errorf("case %d: %+v", i, res)
		}
	}
}

func TestInfoValuesAreSanitized(t *testing.T) {
	long := strings.Repeat("ä", 200) // 400 bytes
	f := infoFiles{
		osRelease: str("PRETTY_NAME=\"Evil\x1b[31mOS\x07\"\n"),
		kernel:    str(long + "\n"),
		uptime:    str("1 1\n"),
	}
	si := decodeInfo(t, runInfo(t, f.sources(t), `{}`))
	for _, r := range si.OS {
		if r < 0x20 || r == 0x7f {
			t.Errorf("control character in %q", si.OS)
		}
	}
	if len(si.Kernel) == 0 || len(si.Kernel) > 128 || !utf8.ValidString(si.Kernel) {
		t.Errorf("kernel not bounded: %d bytes", len(si.Kernel))
	}
}

func TestUptimeFloors(t *testing.T) {
	f := infoFiles{osRelease: str("ID=x\n"), kernel: str("6.1\n"), uptime: str("0.99 0.5\n")}
	if si := decodeInfo(t, runInfo(t, f.sources(t), `{}`)); si.UptimeSeconds != 0 {
		t.Errorf("uptime %d", si.UptimeSeconds)
	}
}
