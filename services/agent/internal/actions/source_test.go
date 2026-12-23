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

// The agent starts exactly three process forms: systemctl show,
// /usr/bin/wg show <iface> dump and the two wg set forms (see
// TestWgArgumentForms). Each runner has one exec call that uses its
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

// funcStrings returns the string literals of the top-level function name.
func funcStrings(f *ast.File, name string) (lits []string, found bool) {
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Name.Name != name || fd.Recv != nil {
			continue
		}
		found = true
		ast.Inspect(fd, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				s, _ := strconv.Unquote(lit.Value)
				lits = append(lits, s)
			}
			return true
		})
	}
	return lits, found
}

// The wg runner knows exactly three argument forms: show <iface> dump,
// set <iface> peer <pub> allowed-ips <cidrs> and set <iface> peer <pub>
// remove. The literals of the builders and of the argument check are pinned
// here, so a new subcommand or a key-carrying option fails this test.
func TestWgArgumentForms(t *testing.T) {
	f := sourceFiles(t)[wgRunnerFile]
	if f == nil {
		t.Fatal("wireguard/runner.go not found")
	}
	want := map[string][]string{
		"Args":         {"show", "dump"},
		"SetArgs":      {"set", "peer", "allowed-ips", ","},
		"RemoveArgs":   {"set", "peer", "remove"},
		"argsAreFixed": {"show", "dump", "set", "peer", "remove", "allowed-ips", ","},
	}
	for name, w := range want {
		got, ok := funcStrings(f, name)
		if !ok {
			t.Errorf("function %s not found", name)
			continue
		}
		set := map[string]bool{}
		for _, s := range w {
			set[s] = true
		}
		for _, s := range got {
			if !set[s] {
				t.Errorf("%s: unexpected literal %q", name, s)
			}
		}
	}
	// Run hands the validated list on unchanged and never builds arguments.
	run := 0
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "CommandContext" {
			run++
			last, ok := call.Args[len(call.Args)-1].(*ast.Ident)
			if len(call.Args) != 3 || !ok || last.Name != "args" || call.Ellipsis == token.NoPos {
				t.Error("exec.CommandContext must be called as (ctx, wgPath, args...)")
			}
		}
		return true
	})
	if run != 1 {
		t.Errorf("want one CommandContext call, got %d", run)
	}

	// Nowhere in the agent may a wg option that carries or creates key
	// material, or a config-applying subcommand, appear as a literal.
	banned := map[string]bool{
		"private-key": true, "preshared-key": true, "genkey": true, "genpsk": true,
		"pubkey": true, "setconf": true, "syncconf": true, "addconf": true,
		"up": true, "down": true, "quick": true, "wg-quick": true, "save": true,
	}
	for path, file := range sourceFiles(t) {
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, _ := strconv.Unquote(lit.Value)
			if banned[s] {
				t.Errorf("%s contains forbidden wg literal %q", path, s)
			}
			return true
		})
	}
}
