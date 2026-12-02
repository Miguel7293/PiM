package recon

import (
	"bytes"
	"context"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM-/internal/graph"
)

var update = flag.Bool("update", false, "regenerate recon golden JSON")

func edgeSet(g *graph.StructureGraph) []string {
	var edges []string
	for _, e := range g.Edges() {
		edges = append(edges, e.From+" -> "+e.To)
	}
	return edges
}

func requireEdges(t *testing.T, g *graph.StructureGraph, want ...string) {
	t.Helper()
	got := edgeSet(g)
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("edges:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestScanNPMLockV3Golden(t *testing.T) {
	root := filepath.Join("testdata", "npmlock-v3")
	g, err := Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	got, err := g.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "npmlock-v3.golden.json")
	if *update {
		if err := os.WriteFile(golden, got, 0644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("golden mismatch; regenerate with go test ./internal/agents/recon -update\ngot:\n%s", got)
	}
	for i := 0; i < 10; i++ {
		again, err := Scan(context.Background(), filepath.Join(root, "package.json"))
		if err != nil {
			t.Fatal(err)
		}
		data, _ := again.MarshalJSON()
		if !bytes.Equal(got, data) {
			t.Fatal("unstable scan")
		}
	}
}

func TestScanNPMLockV3(t *testing.T) {
	g, err := Scan(context.Background(), filepath.Join("testdata", "npmlock-v3"))
	if err != nil {
		t.Fatal(err)
	}
	c := "component:npm:lockdemo"
	d := func(s string) string { return "dependency:npm:" + s }
	requireNode(t, g, d("alpha@1.2.5"), graph.Dependency, map[string]string{"version": "1.2.5", "version_source": "lockfile", "declared": "^1.2.0", "scope": "prod", "ecosystem": "npm", "indirect": ""})
	requireNode(t, g, d("beta@3.0.1"), graph.Dependency, map[string]string{"version_source": "lockfile", "declared": "^3.0.0", "scope": "dev"})
	requireNode(t, g, d("missing@^9.0.0"), graph.Dependency, map[string]string{"version": "^9.0.0", "version_source": "manifest", "declared": "^9.0.0", "scope": "prod"})
	requireNode(t, g, d("gamma@2.1.0"), graph.Dependency, map[string]string{"indirect": "true", "scope": "prod", "version_source": "lockfile", "declared": ""})
	// Installed under delta (prod) and under beta (dev): one node for both copies.
	requireNode(t, g, d("gamma@1.5.0"), graph.Dependency, map[string]string{"indirect": "true", "scope": "prod,dev"})
	requireNode(t, g, d("@scope/eps@1.0.0"), graph.Dependency, map[string]string{"indirect": "true", "scope": "dev"})
	requireNode(t, g, d("zeta@1.1.0"), graph.Dependency, map[string]string{"indirect": "true", "scope": "prod"})
	if _, ok := g.Node(d("util@0.1.0")); ok {
		t.Fatal("workspace link must be skipped")
	}
	if n := len(g.Nodes()); n != 10 {
		t.Fatalf("nodes = %d: %+v", n, g.Nodes())
	}
	requireEdges(t, g,
		c+" -> "+d("alpha@1.2.5"),
		c+" -> "+d("beta@3.0.1"),
		c+" -> "+d("missing@^9.0.0"),
		c+" -> "+d("zeta@1.1.0"), // parent is the skipped workspace
		c+" -> entrypoint:npm:index.js",
		d("alpha@1.2.5")+" -> "+d("delta@1.0.4"),
		d("alpha@1.2.5")+" -> "+d("gamma@2.1.0"),
		d("beta@3.0.1")+" -> "+d("delta@1.0.4"),
		d("beta@3.0.1")+" -> "+d("@scope/eps@1.0.0"),
		d("delta@1.0.4")+" -> "+d("gamma@1.5.0"),
		d("@scope/eps@1.0.0")+" -> "+d("gamma@1.5.0"),
	)
}

func TestScanNPMLockV2(t *testing.T) {
	g, err := Scan(context.Background(), filepath.Join("testdata", "npmlock-v2"))
	if err != nil {
		t.Fatal(err)
	}
	c := "component:npm:lockv2"
	d := func(s string) string { return "dependency:npm:" + s }
	// packages wins over the legacy dependencies tree (which says 9.9.9).
	requireNode(t, g, d("alpha@1.0.0"), graph.Dependency, map[string]string{"version_source": "lockfile", "declared": "^1.0.0"})
	requireNode(t, g, d("real@2.0.3"), graph.Dependency, map[string]string{"declared": "npm:real@^2.0.0", "scope": "prod"})
	requireNode(t, g, d("leaf@1.0.0"), graph.Dependency, map[string]string{"indirect": "true", "scope": "prod"})
	requireNode(t, g, d("leaf@2.2.0"), graph.Dependency, map[string]string{"indirect": "true", "scope": "dev"})
	if n := len(g.Nodes()); n != 6 {
		t.Fatalf("nodes = %d: %+v", n, g.Nodes())
	}
	requireEdges(t, g,
		c+" -> "+d("alpha@1.0.0"),
		c+" -> "+d("beta@1.4.0"),
		c+" -> "+d("real@2.0.3"),
		d("alpha@1.0.0")+" -> "+d("leaf@1.0.0"),
		d("beta@1.4.0")+" -> "+d("leaf@2.2.0"),
	)
}

func TestScanNPMLockV1(t *testing.T) {
	g, err := Scan(context.Background(), filepath.Join("testdata", "npmlock-v1"))
	if err != nil {
		t.Fatal(err)
	}
	c := "component:npm:lockv1"
	d := func(s string) string { return "dependency:npm:" + s }
	requireNode(t, g, d("alpha@1.3.0"), graph.Dependency, map[string]string{"version_source": "lockfile", "declared": "^1.0.0", "scope": "prod"})
	requireNode(t, g, d("beta@2.0.1"), graph.Dependency, map[string]string{"scope": "dev"})
	requireNode(t, g, d("leaf@1.0.2"), graph.Dependency, map[string]string{"indirect": "true", "scope": "prod"})
	requireNode(t, g, d("leaf@3.0.0"), graph.Dependency, map[string]string{"indirect": "true", "scope": "dev"})
	// The file: link stays a manifest declaration and adds nothing from the lockfile.
	requireNode(t, g, d("local@file:packages/local"), graph.Dependency, map[string]string{"version_source": "manifest"})
	if n := len(g.Nodes()); n != 6 {
		t.Fatalf("nodes = %d: %+v", n, g.Nodes())
	}
	requireEdges(t, g,
		c+" -> "+d("alpha@1.3.0"),
		c+" -> "+d("beta@2.0.1"),
		c+" -> "+d("local@file:packages/local"),
		d("alpha@1.3.0")+" -> "+d("leaf@1.0.2"),
		d("beta@2.0.1")+" -> "+d("leaf@3.0.0"),
	)
}

func TestNPMLockSharedDeclarations(t *testing.T) {
	root := t.TempDir()
	// Different ranges in both groups resolve to the single installed copy.
	writeFixture(t, root, "package.json", `{"name":"app","dependencies":{"x":"^1.0.0"},"devDependencies":{"x":"~1.2.0"}}`)
	writeFixture(t, root, "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.2.3","dependencies":{"x":"*"}}}}`)
	g, err := Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	requireNode(t, g, "dependency:npm:x@1.2.3", graph.Dependency, map[string]string{"scope": "prod,dev", "declared": "^1.0.0; ~1.2.0"})
	if len(g.Nodes()) != 2 || len(g.Edges()) != 1 {
		t.Fatalf("%+v %+v", g.Nodes(), g.Edges())
	}
}

func TestNPMLockErrors(t *testing.T) {
	cases := map[string]string{
		"corrupt":      `{"lockfileVersion":3,"packages":`,
		"no version":   `{"packages":{}}`,
		"unknown":      `{"lockfileVersion":4,"packages":{}}`,
		"no packages":  `{"lockfileVersion":2}`,
		"bad version":  `{"lockfileVersion":"3"}`,
		"bad entry":    `{"lockfileVersion":3,"packages":{"node_modules/a":{"dependencies":{}}}}`,
		"bad v1 tree":  `{"lockfileVersion":1,"dependencies":[]}`,
		"empty v1 pkg": `{"lockfileVersion":1,"dependencies":{"a":{}}}`,
	}
	for name, lock := range cases {
		root := t.TempDir()
		writeFixture(t, root, "package.json", `{"name":"app","dependencies":{"a":"^1.0.0"}}`)
		writeFixture(t, root, "package-lock.json", lock)
		g, err := Scan(context.Background(), root)
		if err == nil || g != nil || !strings.Contains(err.Error(), "package-lock.json") {
			t.Errorf("%s: graph=%v err=%v", name, g, err)
		}
	}
	root := t.TempDir()
	writeFixture(t, root, "package.json", `{"name":"app"}`)
	writeFixture(t, root, "package-lock.json", `{"lockfileVersion":7}`)
	if _, err := Scan(context.Background(), root); err == nil || !strings.Contains(err.Error(), "unsupported lockfileVersion 7") {
		t.Fatal(err)
	}
}

func TestNPMLockSizeLimit(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "package.json", `{"name":"app"}`)
	writeFixture(t, root, "package-lock.json", `{"lockfileVersion":3,"packages":{}}`)
	defer func(old int64) { maxLockfileSize = old }(maxLockfileSize)
	maxLockfileSize = 10
	if _, err := Scan(context.Background(), root); err == nil || !strings.Contains(err.Error(), "exceeds the 10-byte limit") {
		t.Fatal(err)
	}
	maxLockfileSize = 64
	if _, err := Scan(context.Background(), root); err != nil {
		t.Fatal(err)
	}
}

func TestResolveInstall(t *testing.T) {
	pkgs := map[string]lockPackage{
		"node_modules/a":                               {},
		"node_modules/a/node_modules/b":                {},
		"node_modules/a/node_modules/b/node_modules/c": {},
		"node_modules/c":                               {},
		"node_modules/@s/d":                            {},
	}
	for _, tc := range []struct{ from, name, want string }{
		{"", "a", "node_modules/a"},
		{"node_modules/a/node_modules/b", "c", "node_modules/a/node_modules/b/node_modules/c"},
		{"node_modules/a/node_modules/b/node_modules/c", "a", "node_modules/a"},
		{"node_modules/a", "c", "node_modules/c"},
		{"node_modules/a", "@s/d", "node_modules/@s/d"},
		{"packages/w", "c", "node_modules/c"},
		{"node_modules/a", "zz", ""},
	} {
		got, ok := resolveInstall(pkgs, tc.from, tc.name)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("resolve %q from %q = %q, %v", tc.name, tc.from, got, ok)
		}
	}
}
