package recon

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/graph"
)

// pnpm lists the supports-color peer it resolved for debug as a dependency.
const pnpmPeerEdge = "dependency:npm:debug@4.3.4 -> dependency:npm:supports-color@5.5.0"

func TestScanPNPMV6Fixture(t *testing.T) { requireNodeLockFixture(t, "pnpm-v6", pnpmPeerEdge) }

func TestScanPNPMV9Fixture(t *testing.T) { requireNodeLockFixture(t, "pnpm-v9", pnpmPeerEdge) }

func TestPNPMLockEdgeCases(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "package.json", `{"name":"app","dependencies":{"a":"^1.0.0","w":"workspace:*","t":"github:o/t"}}`)
	writeFixture(t, root, "pnpm-lock.yaml", `lockfileVersion: '6.1'
importers:
  .:
    dependencies:
      a:
        specifier: ^1.0.0
        version: 1.0.0(b@2.0.0)
      t:
        specifier: github:o/t
        version: github.com/o/t/abc123
      w:
        specifier: workspace:*
        version: link:packages/w
  packages/w:
    dependencies:
      c:
        specifier: ^3.0.0
        version: 3.0.0
packages:
  /a@1.0.0(b@2.0.0):
    resolution: {integrity: sha512-x}
    deprecated: a long message
      that wraps
    dependencies:
      b: 2.0.0
    os:
      - darwin
  /a@1.0.0(b@2.1.0):
    dependencies:
      b: 2.1.0
  /b@2.0.0:
    dev: false
  /b@2.1.0:
    dev: false
  /c@3.0.0:
    dev: false
  github.com/o/t/abc123:
    resolution: {tarball: https://codeload.github.com/o/t/tar.gz/abc123}
    name: t
    version: 0.9.0
  file:vendor/x:
    dev: false
`)
	g, err := Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	d := func(s string) string { return "dependency:npm:" + s }
	requireNode(t, g, d("a@1.0.0"), graph.Dependency, map[string]string{"declared": "^1.0.0", "scope": "prod"})
	requireNode(t, g, d("t@0.9.0"), graph.Dependency, map[string]string{"declared": "github:o/t"})
	requireNode(t, g, d("w@workspace:*"), graph.Dependency, map[string]string{"version_source": "manifest"})
	// The second peer variant of a@1.0.0 merges into the same node.
	requireNode(t, g, d("b@2.1.0"), graph.Dependency, map[string]string{"indirect": "true"})
	requireEdges(t, g,
		"component:npm:app -> "+d("a@1.0.0"),
		"component:npm:app -> "+d("t@0.9.0"),
		"component:npm:app -> "+d("w@workspace:*"),
		"component:npm:app -> "+d("c@3.0.0"), // required only by the workspace
		d("a@1.0.0")+" -> "+d("b@2.0.0"),
		d("a@1.0.0")+" -> "+d("b@2.1.0"),
	)
}

func TestPNPMLockErrors(t *testing.T) {
	cases := map[string]string{
		"no version":    "packages:\n  /a@1.0.0:\n    dev: false\n",
		"v5":            "lockfileVersion: 5.4\npackages:\n  /a/1.0.0:\n    dev: false\n",
		"bad version":   "lockfileVersion: next\n",
		"garbage":       "lockfileVersion: '9.0'\nnot yaml at all\n",
		"tab":           "lockfileVersion: '9.0'\nsnapshots:\n\ta@1.0.0: {}\n",
		"bad quote":     "lockfileVersion: '9.0'\n'a@1.0.0: {}\n",
		"empty version": "lockfileVersion: '9.0'\nsnapshots:\n  a@1.0.0:\n    version: ' '\n",
	}
	for name, lock := range cases {
		root := t.TempDir()
		writeFixture(t, root, "package.json", `{"name":"app","dependencies":{"a":"^1.0.0"}}`)
		writeFixture(t, root, "pnpm-lock.yaml", lock)
		g, err := Scan(context.Background(), root)
		if err == nil || g != nil || !strings.Contains(err.Error(), "pnpm-lock.yaml") {
			t.Errorf("%s: graph=%v err=%v", name, g, err)
		}
	}
}

func TestPNPMLockSizeLimit(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "package.json", `{"name":"app"}`)
	writeFixture(t, root, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n")
	defer func(old int64) { maxLockfileSize = old }(maxLockfileSize)
	maxLockfileSize = 10
	if _, err := Scan(context.Background(), root); err == nil || !strings.Contains(err.Error(), "exceeds the 10-byte limit") {
		t.Fatal(err)
	}
}

func FuzzParsePNPMLock(f *testing.F) {
	for _, dir := range []string{"pnpm-v6", "pnpm-v9"} {
		f.Add(readFixtureFile(f, filepath.Join(nodeFixtures, dir, "pnpm-lock.yaml")))
	}
	f.Add([]byte("lockfileVersion: '9.0'\nsnapshots:\n  '@s/a@1.0.0(p@1)':\n    dependencies:\n      x: y@1\n"))
	p := project{name: "app", ecosystem: "npm", deps: []dependency{{"lodash", "^4.17.15", map[string]string{"scope": "prod"}}}}
	f.Fuzz(func(t *testing.T, data []byte) {
		lock, err := parsePNPMLock(p, data)
		if err != nil {
			return
		}
		applyNodeLock(p, lock)
	})
}
