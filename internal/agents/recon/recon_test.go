package recon

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/agents/osint"
	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/store"
)

func requireNode(t *testing.T, g *graph.StructureGraph, id string, kind graph.NodeKind, attrs map[string]string) {
	t.Helper()
	n, ok := g.Node(id)
	if !ok || n.Kind != kind {
		t.Fatalf("missing/wrong node %q: %+v", id, n)
	}
	for k, want := range attrs {
		if n.Attrs[k] != want {
			t.Errorf("%s attr %s = %q, want %q", id, k, n.Attrs[k], want)
		}
	}
}
func TestScanGo(t *testing.T) {
	root := filepath.Join("testdata", "gorepo")
	g, err := Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	requireNode(t, g, "component:go:example.com/demo", graph.Component, map[string]string{"ecosystem": "go", "ignored_replacements": "example.com/direct => ../local"})
	requireNode(t, g, "dependency:go:example.com/direct@v1.2.3", graph.Dependency, map[string]string{"version": "v1.2.3", "ecosystem": "go", "version_source": "manifest"})
	requireNode(t, g, "dependency:go:example.com/transitive@v0.4.0", graph.Dependency, map[string]string{"indirect": "true"})
	requireNode(t, g, "dependency:go:example.com/new@v1.1.0", graph.Dependency, map[string]string{"replaces": "example.com/old@v1.0.0"})
	requireNode(t, g, "entrypoint:go:cmd/demo", graph.Entrypoint, nil)
	requireNode(t, g, "dependency:go:stdlib@1.23.0", graph.Dependency, map[string]string{"version_source": "go_directive"})
	if len(g.Nodes()) != 6 || len(g.Edges()) != 5 {
		t.Fatalf("unexpected graph: %+v %+v", g.Nodes(), g.Edges())
	}
	for _, e := range g.Edges() {
		n, _ := g.Node(e.To)
		want := graph.DependsOn
		if n.Kind == graph.Entrypoint {
			want = graph.Exposes
		}
		if e.From != "component:go:example.com/demo" || e.Kind != want {
			t.Fatal(e)
		}
	}
	file, err := Scan(context.Background(), filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := g.MarshalJSON()
	b, _ := file.MarshalJSON()
	if !bytes.Equal(a, b) {
		t.Fatal("file and directory differ")
	}
}
func TestScanNPM(t *testing.T) {
	g, err := Scan(context.Background(), filepath.Join("testdata", "npmrepo"))
	if err != nil {
		t.Fatal(err)
	}
	requireNode(t, g, "component:npm:demo", graph.Component, nil)
	requireNode(t, g, "dependency:npm:alpha@^1.2.3", graph.Dependency, map[string]string{"ecosystem": "npm", "version": "^1.2.3", "scope": "prod", "version_source": "manifest", "declared": "^1.2.3"})
	requireNode(t, g, "dependency:npm:beta@>=3 <4", graph.Dependency, map[string]string{"scope": "dev"})
	requireNode(t, g, "dependency:npm:shared@~2.0.0", graph.Dependency, map[string]string{"scope": "prod,dev"})
	requireNode(t, g, "entrypoint:npm:src/index.js", graph.Entrypoint, nil)
	requireNode(t, g, "entrypoint:npm:bin/demo.js", graph.Entrypoint, nil)
	if len(g.Nodes()) != 6 || len(g.Edges()) != 5 {
		t.Fatalf("unexpected graph size: %d %d", len(g.Nodes()), len(g.Edges()))
	}
	first, _ := g.MarshalJSON()
	for i := 0; i < 10; i++ {
		other, err := Scan(context.Background(), filepath.Join("testdata", "npmrepo"))
		if err != nil {
			t.Fatal(err)
		}
		data, _ := other.MarshalJSON()
		if !bytes.Equal(first, data) {
			t.Fatal("unstable scan")
		}
	}
}
func writeFixture(t *testing.T, root, name, content string) string {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}
func TestBothManifests(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "go.mod", "module example/app\ngo 1.23\n")
	writeFixture(t, root, "package.json", `{"name":"app","bin":"cli\\main.js"}`)
	writeFixture(t, root, "main.go", "package main\nfunc main() {}\n")
	writeFixture(t, root, "helpers_test.go", "package main\n")
	g, err := Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	requireNode(t, g, "component:go:example/app", graph.Component, nil)
	requireNode(t, g, "component:npm:app", graph.Component, nil)
	requireNode(t, g, "entrypoint:go:.", graph.Entrypoint, nil)
	requireNode(t, g, "entrypoint:npm:cli/main.js", graph.Entrypoint, nil)
	if len(g.Nodes()) != 5 {
		t.Fatal(g.Nodes())
	}
	single, err := Scan(context.Background(), filepath.Join(root, "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(single.Nodes()) != 2 {
		t.Fatal("single manifest scanned sibling")
	}
}

func TestGoStdlibVersions(t *testing.T) {
	tests := []struct{ directives, version, source, declared string }{
		{"go 1.25\ntoolchain go1.25.3\n", "1.25.3", "toolchain", "go1.25.3"},
		{"go 1.25\n", "1.25.0", "go_directive", ""},
		{"go 1.22rc1\n", "1.22.0-rc.1", "go_directive", ""},
		{"toolchain go1.21\n", "1.21.0", "toolchain", "go1.21"},
		{"", "", "", ""},
		{"go 1.25\ntoolchain go1.22weird\n", "", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.directives, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, "go.mod", "module example/app\n"+tc.directives)
			g, err := Scan(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			if tc.version == "" {
				if len(g.Nodes()) != 1 || len(g.Edges()) != 0 {
					t.Fatal(g.Nodes(), g.Edges())
				}
				return
			}
			id := "dependency:go:stdlib@" + tc.version
			requireNode(t, g, id, graph.Dependency, map[string]string{"version": tc.version, "version_source": tc.source, "declared": tc.declared, "scope": ""})
			n, _ := g.Node(id)
			if n.Label != "stdlib" || (tc.source == "go_directive" && !strings.Contains(n.Attrs["note"], "minimum declared")) {
				t.Fatal(n)
			}
			if len(g.Edges()) != 1 || g.Edges()[0].From != "component:go:example/app" || g.Edges()[0].To != id || g.Edges()[0].Kind != graph.DependsOn {
				t.Fatal(g.Edges())
			}
			first, _ := g.MarshalJSON()
			again, err := Scan(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			second, _ := again.MarshalJSON()
			if !bytes.Equal(first, second) {
				t.Fatal("unstable scan")
			}
		})
	}
}

func TestStdlibOSINTIntegration(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	writeFixture(t, root, "go.mod", "module example/app\ngo 1.25\n")
	g, err := Scan(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "mirror.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	pkg := store.Package{Ecosystem: "Go", Name: "stdlib"}
	err = db.ReplaceOSV(ctx, "Go", func(add func(store.Vuln) error) error {
		return add(store.Vuln{ID: "GO-TEST", Affected: []store.Affected{{Package: pkg, Versions: []string{"1.25.0"}}}})
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &orchestrator.Scan{Structure: g, Findings: &findings.Set{}}
	if err := osint.New(db).Run(ctx, s); err != nil {
		t.Fatal(err)
	}
	all := s.Findings.All()
	if len(all) != 1 || all[0].VulnID != "GO-TEST" || all[0].ComponentID != "dependency:go:stdlib@1.25.0" {
		t.Fatal(all)
	}
}
func TestScanErrors(t *testing.T) {
	root := t.TempDir()
	for _, target := range []string{filepath.Join(root, "missing"), root, filepath.Join("testdata", "broken", "package.json")} {
		g, err := Scan(context.Background(), target)
		if err == nil || g != nil || !strings.Contains(err.Error(), strconv.Quote(target)) || errors.Unwrap(err) == nil {
			t.Fatalf("%q: graph=%v err=%v", target, g, err)
		}
	}
	if _, err := Scan(context.Background(), root); !errors.Is(err, ErrNoManifest) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Scan(ctx, root); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	opened, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if _, err := goEntrypoints(ctx, opened); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	writeFixture(t, root, "go.mod", "module example/app\nrequire (\n")
	if _, err := Scan(context.Background(), root); err == nil || !strings.Contains(err.Error(), "go.mod") {
		t.Fatal(err)
	}
	writeFixture(t, root, "go.mod", "module example/app\n")
	writeFixture(t, root, "main.go", "this is not Go")
	if _, err := Scan(context.Background(), root); err == nil || !strings.Contains(err.Error(), "main.go") {
		t.Fatal(err)
	}
}
func TestMalformedManifests(t *testing.T) {
	for _, input := range []string{"", "module", "module a\nmodule b", "module a\nrequire a", "module a\nrequire (\na v1.0.0", "module a\n)", "module a\nreplace a =>", "module a\nunknown b", "module \"unterminated", "module a\nrequire a latest"} {
		if _, err := parseGo([]byte(input)); err == nil {
			t.Errorf("accepted go.mod %q", input)
		}
	}
	for _, input := range []string{`null`, `{}`, `{"name":1}`, `{"name":"a","dependencies":{"a":1}}`, `{"name":"a","bin":42}`, `{"name":"a","main":"../outside.js"}`, `{"name":"a","bin":{"a":false}}`, `{"name":"a","dependencies":{"a":""}}`} {
		if _, err := parseNPM([]byte(input)); err == nil {
			t.Errorf("accepted package.json %q", input)
		}
	}
}
func TestNodeScriptFile(t *testing.T) {
	valid := map[string]string{
		"node build/app":                      "build/app",
		"node build/app.js":                   "build/app.js",
		"node --enable-source-maps build/app": "build/app",
		"node   src/server.js --port 3000":    "src/server.js",
		"npm run build && node build/app":     "build/app",
		"tsc && node dist":                    "dist",
	}
	for script, want := range valid {
		if got, ok := nodeScriptFile(script); !ok || got != want {
			t.Errorf("nodeScriptFile(%q) = %q,%v; want %q,true", script, got, ok, want)
		}
	}
	ignored := []string{
		"",
		"npm run build:server",
		"ts-node app.ts",
		"nodemon app.js",
		`concurrently --kill-others "tsx app.ts" "cd frontend && npm start"`,
		"node",
		"node --inspect",
		"NODE_ENV=production node app.js", // an env prefix hides node
	}
	for _, script := range ignored {
		if got, ok := nodeScriptFile(script); ok {
			t.Errorf("nodeScriptFile(%q) = %q,true; want ignored", script, got)
		}
	}
}

func TestNPMScriptEntrypoints(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "package.json", `{"name":"svc","dependencies":{"express":"^4"},`+
		`"scripts":{"start":"node build/app","serve":"node --watch src/server.js","test":"node test.js"}}`)
	g, err := Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	requireNode(t, g, "entrypoint:npm:build/app", graph.Entrypoint, map[string]string{"ecosystem": "npm", "source": "scripts.start"})
	requireNode(t, g, "entrypoint:npm:src/server.js", graph.Entrypoint, map[string]string{"source": "scripts.serve"})
	if _, ok := g.Node("entrypoint:npm:test.js"); ok {
		t.Fatal("only start and serve scripts become entrypoints")
	}
}

func TestNPMMainBeatsScriptEntrypoint(t *testing.T) {
	root := t.TempDir()
	// A declared main and a start script that run the same file collapse to one
	// entrypoint, and the explicit main wins (no script source attribute).
	writeFixture(t, root, "package.json", `{"name":"svc","main":"build/app","scripts":{"start":"node build/app"}}`)
	g, err := Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	n, ok := g.Node("entrypoint:npm:build/app")
	if !ok {
		t.Fatal("missing entrypoint")
	}
	if _, has := n.Attrs["source"]; has {
		t.Fatalf("main entrypoint should carry no source: %+v", n.Attrs)
	}
	count := 0
	for _, e := range g.Edges() {
		if e.Kind == graph.Exposes {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("exposes edges = %d, want 1", count)
	}
}

func TestGoQuotedPathsAndReplacements(t *testing.T) {
	input := "module \"example/app\" // comment\nrequire (\n\"example/a\" v1.0.0 // indirect\nexample/b v2.0.0\n)\nreplace (\nexample/a => example/fork v3.0.0\nexample/a v1.0.0 => example/specific v4.0.0\nexample/b v1.0.0 => example/unused v5.0.0\n)\n"
	p, err := parseGo([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	if p.name != "example/app" || len(p.deps) != 2 || p.deps[0].name != "example/specific" || p.deps[0].version != "v4.0.0" || p.deps[0].attrs["indirect"] != "true" || p.deps[1].name != "example/b" {
		t.Fatalf("%+v", p)
	}
}

func TestUnsafeManifests(t *testing.T) {
	for _, name := range []string{"go.mod", "package.json", "package-lock.json"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if name == "package-lock.json" {
				writeFixture(t, root, "package.json", `{"name":"app"}`)
			}
			destination := filepath.Join(t.TempDir(), "secret-destination")
			if err := os.WriteFile(destination, []byte("secret"), 0600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, name)
			if err := os.Symlink(destination, path); err != nil {
				t.Skipf("symlink unavailable: %v", err)
			}
			for _, target := range []string{root, path} {
				if name == "package-lock.json" && target == path {
					continue
				}
				_, err := Scan(context.Background(), target)
				if err == nil || strings.Contains(err.Error(), destination) {
					t.Fatalf("unsafe link: %v", err)
				}
			}
		})
	}
}

func TestManifestSizeLimit(t *testing.T) {
	for _, name := range []string{"go.mod", "package.json", "package-lock.json"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if name == "package-lock.json" {
				writeFixture(t, root, "package.json", `{"name":"app"}`)
			}
			limit := int64(4 << 20)
			if name == "package-lock.json" {
				limit = maxLockfileSize
			}
			f, err := os.Create(filepath.Join(root, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Truncate(limit + 1); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			_, err = Scan(context.Background(), root)
			if err == nil || !strings.Contains(err.Error(), "limit") {
				t.Fatalf("oversized file: %v", err)
			}
		})
	}
}

func TestLargeGoSourceReadsOnlyPackagePrefix(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "go.mod", "module example/app\n")
	f, err := os.Create(filepath.Join(root, "big.go"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("package main\nfunc "); err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(512 << 20); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	g, err := Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	requireNode(t, g, "entrypoint:go:.", graph.Entrypoint, nil)
}

func TestRootReadRejectsEscapingSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link.go")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := readRootFile(root, "link.go", 64<<10, false); err == nil || strings.Contains(err.Error(), outside) {
		t.Fatalf("unsafe read: %v", err)
	}
}
