package authz

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/Miguel7293/PiM/"

type source struct {
	pkg, name string
	file      *ast.File
}

// sources parses every non-test Go file of the module, whatever its build tags.
func sources(t *testing.T) []source {
	t.Helper()
	root := filepath.Join("..", "..", "..")
	var result []source
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == "testdata" {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			result = append(result, source{path.Dir(rel), path.Base(rel), file})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return result
}

func isPom(pkg string) bool { return pkg == "internal/pom" || strings.HasPrefix(pkg, "internal/pom/") }

// Scanning must never be able to run PoM, and nothing of PoM may reach a model.
func TestPomIsSeparate(t *testing.T) {
	imports := map[string][]string{}
	all := sources(t)
	for _, s := range all {
		for _, i := range s.file.Imports {
			p, err := strconv.Unquote(i.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if p, ok := strings.CutPrefix(p, module); ok {
				imports[s.pkg] = append(imports[s.pkg], p)
				// "pim scan" lives in cmd/pim, so there only the pom files may.
				if isPom(p) && !isPom(s.pkg) && (s.pkg != "cmd/pim" || !strings.HasPrefix(s.name, "pom")) {
					t.Errorf("%s/%s imports %s", s.pkg, s.name, p)
				}
			}
		}
		// The log is in the store, which the API and the agents do import.
		if !isPom(s.pkg) && s.pkg != "internal/store" {
			ast.Inspect(s.file, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && (sel.Sel.Name == "UpdatePomLog" || sel.Sel.Name == "PomEntry" || sel.Sel.Name == "PomLog" || sel.Sel.Name == "SaveValidation") {
					t.Errorf("%s/%s uses what only PoM may (%s)", s.pkg, s.name, sel.Sel.Name)
				}
				return true
			})
		}
	}
	reaches := func(from string, target func(string) bool) bool {
		seen, queue := map[string]bool{from: true}, []string{from}
		for len(queue) > 0 {
			p := queue[0]
			queue = queue[1:]
			if target(p) {
				return true
			}
			for _, next := range imports[p] {
				if !seen[next] {
					seen[next] = true
					queue = append(queue, next)
				}
			}
		}
		return false
	}
	for _, pkg := range []string{"internal/scanrun", "internal/api", "internal/api/scans", "internal/api/settings", "internal/orchestrator", "internal/models", "internal/agents/verifier"} {
		if imports[pkg] == nil && pkg != "internal/models" {
			t.Errorf("%s not found: update this test", pkg)
		}
		if reaches(pkg, isPom) {
			t.Errorf("%s reaches internal/pom", pkg)
		}
	}
	for pkg := range imports {
		if isPom(pkg) && reaches(pkg, func(p string) bool {
			return p == "internal/models" || strings.HasPrefix(p, "internal/models/") || strings.HasPrefix(p, "internal/agents/")
		}) {
			t.Errorf("%s reaches a model or an agent", pkg)
		}
	}
	for _, pkg := range []string{"authz", "checks", "client", "runner", "sandbox"} {
		if !reaches("cmd/pim", func(p string) bool { return p == "internal/pom/"+pkg }) {
			t.Errorf("cmd/pim does not reach internal/pom/%s: update this test", pkg)
		}
	}
	if !reaches("cmd/pim", isPom) || !slices.Contains(imports["internal/pom/authz"], "internal/store") {
		t.Error("the import graph is incomplete, so this test proves nothing")
	}
}

// The runner takes its catalog as a parameter, and only the command gives it one.
func TestOnlyTheCommandChoosesTheCatalog(t *testing.T) {
	var users []string
	for _, s := range sources(t) {
		ast.Inspect(s.file, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Default" {
				if x, ok := sel.X.(*ast.Ident); ok && x.Name == "checks" {
					users = append(users, s.pkg+"/"+s.name)
				}
			}
			return true
		})
	}
	if !slices.Equal(users, []string{"cmd/pim/pom_run.go"}) {
		t.Errorf("the embedded catalog is used by %v", users)
	}
}

// In cmd/pim, main.go may only hand the command over to pom.go.
func TestScanCommandDoesNotUsePom(t *testing.T) {
	declared := map[string]bool{}
	var rest []source
	for _, s := range sources(t) {
		if s.pkg != "cmd/pim" {
			continue
		}
		if !strings.HasPrefix(s.name, "pom") {
			rest = append(rest, s)
			continue
		}
		for _, d := range s.file.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				declared[d.Name.Name] = true
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if v, ok := spec.(*ast.ValueSpec); ok {
						for _, n := range v.Names {
							declared[n.Name] = true
						}
					}
				}
			}
		}
	}
	if !declared["pomCommand"] || len(rest) == 0 {
		t.Fatal("cmd/pim not found")
	}
	for _, s := range rest {
		for _, d := range s.file.Decls {
			f, ok := d.(*ast.FuncDecl)
			if !ok || f.Name.Name == "run" {
				continue
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && declared[id.Name] {
					t.Errorf("%s: %s uses %s", s.name, f.Name.Name, id.Name)
				}
				return true
			})
		}
	}
}
