package reach

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/agents/recon"
	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/sourcescan"
	"github.com/Miguel7293/PiM/internal/vulnfuncs"
)

func folder(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func openFolder(target string) (*os.Root, string, error) {
	root, err := os.OpenRoot(target)
	return root, target, err
}

func TestMatchPath(t *testing.T) {
	for _, c := range []struct {
		pattern, dir string
		want         bool
	}{
		{"packages/*", "packages/a", true}, {"packages/*", "packages/a/b", false}, {"packages/*", "packages", false},
		{"packages/**", "packages", true}, {"packages/**", "packages/a/b", true}, {"**", "a/b", true},
		{"**/test/**", "a/test/b", true}, {"**/test/**", "a/b", false}, {"**/a/**/a", "a/a", true},
		{"**/a/**/a", "a", false}, {"a", "a/b", false}, {"[", "a", false}, {"*/b", "a/b", true},
	} {
		if got := matchPath(strings.Split(c.pattern, "/"), strings.Split(c.dir, "/")); got != c.want {
			t.Errorf("%s, %s: got %v", c.pattern, c.dir, got)
		}
	}
	start := time.Now()
	matchPath(strings.Split(strings.Repeat("**/a/", 7)+"b", "/"), strings.Split(strings.Repeat("a/", 60)+"a", "/"))
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v", d)
	}
}

func TestProjectLimits(t *testing.T) {
	load := func(files map[string]string) *project {
		root, err := os.OpenRoot(folder(t, files))
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		return loadProject(context.Background(), root, []string{"."})
	}
	p := load(map[string]string{"package.json": `{"workspaces":["a"` + strings.Repeat(`,"a"`, maxWorkspaces) + `]}`})
	if !p.unreadManifest() || p.workspaces != nil {
		t.Error("accepted too many workspaces")
	}
	// Only the lines about output folders are kept.
	p = load(map[string]string{"package.json": "{}", ".gitignore": strings.Repeat("x\n", 100_000) + "dist/\n"})
	if fmt.Sprint(p.ignored) != "map[.:[dist/]]" {
		t.Errorf("kept %d lines", len(p.ignored["."]))
	}
	p = load(map[string]string{"package.json": "{}", ".gitignore": strings.Repeat("dist\n", maxIgnoreLines+1)})
	if p.generatedFolder("dist") {
		t.Error("used a .gitignore with too many lines")
	}
}

// denseScan has a finding in each package of a graph full of cycles.
func denseScan(t *testing.T) *orchestrator.Scan {
	t.Helper()
	const packages, requires = 3000, 50
	var lock strings.Builder
	lock.WriteString(`{"lockfileVersion":3,"packages":{"":{}`)
	for i := range packages {
		fmt.Fprintf(&lock, `,"node_modules/p%d":{"version":"1.0.0","dependencies":{"p%d":"1"`, i, (i+1)%packages)
		for j := 2; j <= requires; j++ {
			fmt.Fprintf(&lock, `,"p%d":"1"`, (i+j*7)%packages)
		}
		lock.WriteString("}}")
	}
	lock.WriteString("}}")
	dir := folder(t, map[string]string{"package.json": `{"name":"r","dependencies":{"p0":"1"}}`, "package-lock.json": lock.String(), "a.js": "require('p0')"})
	g, err := recon.Scan(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	s := &orchestrator.Scan{Target: dir, Structure: g, Findings: &findings.Set{}}
	for i := range packages {
		name := fmt.Sprintf("p%d", i)
		if err := s.Findings.Add(findings.Finding{ID: name, ComponentID: "dependency:npm:" + name + "@1.0.0", Ecosystem: "npm",
			Package: name, Version: "1.0.0", VulnID: "X", Severity: findings.High, Status: findings.Candidate, Agent: "test",
			Evidence: []findings.Evidence{{Kind: findings.Manifest}}}); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestDenseGraph(t *testing.T) {
	s := denseScan(t)
	start := time.Now()
	if err := New(openFolder).Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
	for _, f := range s.Findings.All() {
		if f.ID != "p0" && f.Usage.State != findings.ViaDependency {
			t.Fatalf("%s: %+v", f.ID, f.Usage)
		}
	}
}

func TestCancelWhileComputing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	root, _, err := openFolder(folder(t, map[string]string{"package.json": "{}", "pnpm-lock.yaml": ""}))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	p := loadProject(ctx, root, []string{"."})
	if len(p.manifests) != 0 {
		t.Error("read a package.json")
	}
	s := denseScan(t)
	catalog, err := vulnfuncs.Default()
	if err != nil {
		t.Fatal(err)
	}
	res := sourcescan.Result{Usages: make([]sourcescan.Usage, 1)}
	if d, err := newDecider(ctx, catalog, newDependencies(s.Structure), p, res); d != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("newDecider: %v", err)
	}

	// Cancelled as soon as the project starts to be read.
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	open := func(target string) (*os.Root, string, error) { cancel(); return openFolder(target) }
	if err := New(open).Run(ctx, s); !errors.Is(err, context.Canceled) {
		t.Errorf("Run: %v", err)
	}
	for _, f := range s.Findings.All() {
		if f.Usage != nil {
			t.Fatal("a cancelled scan has a usage")
		}
	}
}

// Neither errors nor results may have text of the code or paths outside of the
// locations.
func TestNothingLeaks(t *testing.T) {
	const secret = "hunter2"
	for name, content := range map[string]string{
		"a.js":         "const = '" + secret + "'",
		"b.js":         "require('p0'); " + secret + "()",
		"package.json": `{"name":"r","dependencies":{"p0":"1"},"scripts":{"` + secret + `":[]}}`,
	} {
		s := denseScan(t)
		if err := os.WriteFile(filepath.Join(s.Target, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := New(openFolder).Run(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		for _, f := range s.Findings.All() {
			if text := fmt.Sprintf("%+v", *f.Usage); strings.Contains(text, secret) || strings.Contains(text, s.Target) {
				t.Fatalf("%s: %s", name, text)
			}
		}
		s.Target = filepath.Join(s.Target, secret)
		if err := New(openFolder).Run(context.Background(), s); err != nil {
			t.Fatal(err)
		}
	}
}
