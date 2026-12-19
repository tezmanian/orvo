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

const runnerFile = "../../internal/actions/runner.go"

func TestOnlyRunnerImportsOSExec(t *testing.T) {
	sawRunner := false
	for path, f := range sourceFiles(t) {
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if p == "os/exec" {
				if path != runnerFile {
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
			if forbidden[pkg.Name][sel.Sel.Name] && path != runnerFile {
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

func TestRunnerExecutesOnlyTheFixedBinary(t *testing.T) {
	f := sourceFiles(t)[runnerFile]
	if f == nil {
		t.Fatal("runner.go not found")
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
				t.Errorf("unexpected exec call %s", sel.Sel.Name)
				return true
			}
			if id, ok := call.Args[1].(*ast.Ident); !ok || id.Name != "systemctlPath" {
				t.Error("exec.CommandContext must use the systemctlPath constant")
			}
		}
		return true
	})
	if calls != 1 {
		t.Errorf("want exactly one exec call, got %d", calls)
	}
	if systemctlPath != "/usr/bin/systemctl" {
		t.Errorf("systemctlPath = %q", systemctlPath)
	}
}

func TestRegistryNames(t *testing.T) {
	reg, err := New(Options{Runner: &fakeRunner{}})
	if err != nil {
		t.Fatal(err)
	}
	names := reg.Names()
	if !reflect.DeepEqual(names, []string{"host.service.status", "host.system.info"}) {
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
