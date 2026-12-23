package actions

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// agentRoot is services/agent, relative to this package.
const agentRoot = "../.."

// sourceFiles parses every non-test Go file of the agent module.
func sourceFiles(t *testing.T) map[string]*ast.File {
	t.Helper()
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	err := filepath.WalkDir(agentRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(path)] = f
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 8 {
		t.Fatalf("only %d source files found, wrong root?", len(files))
	}
	return files
}

const (
	runnerFile   = "../../internal/actions/runner.go"
	wgRunnerFile = "../../internal/wireguard/runner.go"
)

func TestOnlyRunnerImportsOSExec(t *testing.T) {
	sawRunner := false
	for path, f := range sourceFiles(t) {
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if p == "os/exec" {
				if path != runnerFile && path != wgRunnerFile {
					t.Errorf("%s imports os/exec", path)
				} else {
					sawRunner = true
				}
			}
		}
	}
	if !sawRunner {
		t.Error("runner.go no longer imports os/exec; adjust this test deliberately")
	}
}

func TestNoProcessStartingCallsOutsideRunner(t *testing.T) {
	forbidden := map[string]map[string]bool{
		"syscall": {"Exec": true, "ForkExec": true, "StartProcess": true},
		"os":      {"StartProcess": true},
		"exec":    {"Command": true, "CommandContext": true},
	}
	for path, f := range sourceFiles(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if forbidden[pkg.Name][sel.Sel.Name] && path != runnerFile && path != wgRunnerFile {
				t.Errorf("%s uses %s.%s", path, pkg.Name, sel.Sel.Name)
			}
			return true
		})
	}
}

func TestNoShellStrings(t *testing.T) {
	banned := map[string]bool{
		"sh": true, "bash": true, "dash": true, "zsh": true, "-c": true,
		"/bin/sh": true, "/bin/bash": true, "/usr/bin/sh": true, "/usr/bin/bash": true,
	}
	for path, f := range sourceFiles(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err == nil && banned[s] {
				t.Errorf("%s contains forbidden string %q", path, s)
			}
			return true
		})
	}
}

// stringConst returns the value of the top-level string constant name.
func stringConst(f *ast.File, name string) string {
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, id := range vs.Names {
				if id.Name == name && i < len(vs.Values) {
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok {
						s, _ := strconv.Unquote(lit.Value)
						return s
					}
				}
			}
		}
	}
	return ""
}

// The agent may start exactly two processes: systemctl show and
// /usr/bin/wg show <iface> dump. Each runner has one exec call that uses its
// own fixed path constant.
func TestRunnersExecuteOnlyTheFixedBinaries(t *testing.T) {
	cases := []struct {
		file, constName, value string
	}{
		{runnerFile, "systemctlPath", "/usr/bin/systemctl"},
		{wgRunnerFile, "wgPath", "/usr/bin/wg"},
	}
	for _, c := range cases {
		f := sourceFiles(t)[c.file]
		if f == nil {
			t.Fatalf("%s not found", c.file)
		}
		calls := 0
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok && x.Name == "exec" {
				calls++
				if sel.Sel.Name != "CommandContext" || len(call.Args) < 2 {
					t.Errorf("%s: unexpected exec call %s", c.file, sel.Sel.Name)
					return true
				}
				if id, ok := call.Args[1].(*ast.Ident); !ok || id.Name != c.constName {
					t.Errorf("%s: exec.CommandContext must use the %s constant", c.file, c.constName)
				}
			}
			return true
		})
		if calls != 1 {
			t.Errorf("%s: want exactly one exec call, got %d", c.file, calls)
		}
		if got := stringConst(f, c.constName); got != c.value {
			t.Errorf("%s = %q, want %q", c.constName, got, c.value)
		}
	}
}

func TestRegistryNames(t *testing.T) {
	reg, err := New(Options{Runner: &fakeRunner{}})
	if err != nil {
		t.Fatal(err)
	}
	names := reg.Names()
	if !reflect.DeepEqual(names, []string{"host.service.status", "host.system.info", "wireguard.interface.list", "wireguard.peer.add", "wireguard.peer.list", "wireguard.peer.remove"}) {
		t.Fatalf("registry names: %v", names)
	}
	for _, n := range names {
		lower := strings.ToLower(n)
		for _, word := range []string{"exec", "command", "shell", "run", "eval", "sh"} {
			for _, part := range strings.Split(lower, ".") {
				if part == word || (word != "sh" && strings.Contains(part, word)) {
					t.Errorf("action name %q contains forbidden word %q", n, word)
				}
			}
		}
	}
}

// No string literal in the agent may name wg subcommands or options that
// handle key material ("genkey", "private-key", ...) or wg-quick. Key pairs
// come from crypto/ecdh, keys never travel on a command line.
func TestNoKeyCommandsOrWgQuick(t *testing.T) {
	banned := []string{"genkey", "genpsk", "pubkey", "private-key", "preshared-key", "wg-quick", "syncconf", "setconf"}
	for path, f := range sourceFiles(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			for _, b := range banned {
				if strings.Contains(strings.ToLower(s), b) {
					t.Errorf("%s contains forbidden string %q", path, s)
				}
			}
			return true
		})
	}
}
