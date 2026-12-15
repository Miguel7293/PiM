package recon

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/graph"
)

// linkDir makes link point to target: a symlink, or a junction on Windows
// when symlinks need a privilege the test does not have.
func linkDir(t *testing.T, target, link string) {
	t.Helper()
	err := os.Symlink(target, link)
	if err == nil {
		return
	}
	if runtime.GOOS != "windows" {
		t.Skipf("symlink: %v", err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("mklink: %v: %s", err, out)
	}
}

func npmComponents(g *graph.StructureGraph) []string {
	var names []string
	for _, n := range g.Nodes() {
		if n.Kind == graph.Component {
			names = append(names, n.ID)
		}
	}
	return names
}

func TestScanRootIgnoresSwappedFolder(t *testing.T) {
	base := t.TempDir()
	project := filepath.Join(base, "project")
	writeFixture(t, project, "package.json", `{"name":"original","dependencies":{"left":"^1.0.0"}}`)
	writeFixture(t, project, "package-lock.json", `{"name":"original","lockfileVersion":2,"packages":{"":{"name":"original","dependencies":{"left":"^1.0.0"}},"node_modules/left":{"version":"1.0.0"}}}`)
	evil := filepath.Join(base, "evil")
	writeFixture(t, evil, "package.json", `{"name":"evil","dependencies":{"right":"^2.0.0"}}`)
	writeFixture(t, evil, "package-lock.json", `{"name":"evil","lockfileVersion":2,"packages":{"":{"name":"evil","dependencies":{"right":"^2.0.0"}},"node_modules/right":{"version":"2.0.0"}}}`)

	root, err := os.OpenRoot(project)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := os.Rename(project, filepath.Join(base, "moved")); err != nil {
		// Windows keeps an opened folder, and each of its parents, from being
		// moved, so the swap cannot even start there.
		if runtime.GOOS != "windows" {
			t.Fatalf("rename opened folder: %v", err)
		}
		if err := os.Rename(base, base+"-moved"); err == nil {
			t.Fatal("moved the parent of an opened folder")
		}
		g, err := ScanRoot(context.Background(), root, "")
		if err != nil {
			t.Fatal(err)
		}
		if got := npmComponents(g); len(got) != 1 || got[0] != "component:npm:original" {
			t.Fatalf("components = %v", got)
		}
		return
	}
	linkDir(t, evil, project)
	t.Cleanup(func() { _ = os.Remove(project) })

	// The path now leads to the other folder...
	swapped, err := os.OpenRoot(project)
	if err != nil {
		t.Fatal(err)
	}
	defer swapped.Close()
	if g, err := ScanRoot(context.Background(), swapped, ""); err != nil || !strings.Contains(strings.Join(npmComponents(g), ","), "evil") {
		t.Fatalf("swap not effective: %v", err)
	}
	// ...but the root opened before the swap still reads the original.
	g, err := ScanRoot(context.Background(), root, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := npmComponents(g); len(got) != 1 || got[0] != "component:npm:original" {
		t.Fatalf("components = %v", got)
	}
	requireNode(t, g, "dependency:npm:left@1.0.0", graph.Dependency, map[string]string{"version": "1.0.0"})
	if _, ok := g.Node("dependency:npm:right@2.0.0"); ok {
		t.Fatal("read the lockfile of the swapped-in folder")
	}
	g, err = ScanRoot(context.Background(), root, "package.json")
	if err != nil {
		t.Fatal(err)
	}
	if got := npmComponents(g); len(got) != 1 || got[0] != "component:npm:original" {
		t.Fatalf("single manifest components = %v", got)
	}
}

func TestScanRootUnknownManifest(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "package.json", `{"name":"x"}`)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, name := range []string{"notes.txt", "../package.json"} {
		if _, err := ScanRoot(context.Background(), root, name); err != ErrNoManifest {
			t.Fatalf("%q: %v", name, err)
		}
	}
}

// pathCalls are file system calls that take a path and so would bypass the
// root a parser receives.
var pathCalls = map[string]map[string]bool{
	"os": {"Open": true, "OpenFile": true, "ReadFile": true, "ReadDir": true, "Stat": true, "Lstat": true,
		"OpenRoot": true, "OpenInRoot": true, "DirFS": true, "Readlink": true},
	"filepath": {"Join": true, "Abs": true, "Walk": true, "WalkDir": true, "Glob": true, "EvalSymlinks": true},
}

// rootOpeners may touch paths: Scan opens the root, rootFolderName only
// names the folder it was opened from.
var rootOpeners = map[string]bool{"Scan": true, "rootFolderName": true}

func TestParsersReadOnlyThroughRoot(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && rootOpeners[fn.Name.Name] {
				continue
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); ok && pathCalls[pkg.Name][sel.Sel.Name] {
					t.Errorf("%s: %s.%s bypasses the scan root", fset.Position(sel.Pos()), pkg.Name, sel.Sel.Name)
				}
				return true
			})
		}
	}
	if checked == 0 {
		t.Fatal("no sources checked")
	}
}
