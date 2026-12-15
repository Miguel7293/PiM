package recon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/graph"
)

const nodeFixtures = "../../../testdata/npm"

// requireNodeLockFixture checks the graph every fixture in testdata/npm must
// produce: the same packages, scopes and parents whatever the lockfile.
func requireNodeLockFixture(t *testing.T, dir string, extraEdges ...string) {
	t.Helper()
	g, err := Scan(context.Background(), filepath.Join(nodeFixtures, dir))
	if err != nil {
		t.Fatal(err)
	}
	c := "component:npm:lockdemo-" + dir
	d := func(s string) string { return "dependency:npm:" + s }
	// The vulnerable versions listed in testdata/npm/SOURCE.md.
	requireNode(t, g, d("lodash@4.17.15"), graph.Dependency, map[string]string{"version_source": "lockfile", "declared": "^4.17.15", "scope": "prod", "indirect": ""})
	requireNode(t, g, d("minimist@1.2.5"), graph.Dependency, map[string]string{"indirect": "true", "scope": "prod"})
	requireNode(t, g, d("ansi-regex@5.0.0"), graph.Dependency, map[string]string{"indirect": "true", "scope": "prod"})
	requireNode(t, g, d("@babel/traverse@7.20.0"), graph.Dependency, map[string]string{"declared": "7.20.0", "scope": "dev"})
	requireNode(t, g, d("string-width@4.2.0"), graph.Dependency, map[string]string{"declared": "npm:string-width@^4.2.0", "scope": "prod"})
	requireNode(t, g, d("debug@4.3.4"), graph.Dependency, map[string]string{"indirect": "true", "scope": "dev"})
	requireNode(t, g, d("has-flag@3.0.0"), graph.Dependency, map[string]string{"indirect": "true", "scope": "dev"})
	if n := len(g.Nodes()); n != 13 {
		t.Fatalf("nodes = %d: %+v", n, g.Nodes())
	}
	requireEdges(t, g, append([]string{
		c + " -> entrypoint:npm:index.js",
		c + " -> " + d("lodash@4.17.15"),
		c + " -> " + d("mkdirp@0.5.5"),
		c + " -> " + d("string-width@4.2.0"),
		c + " -> " + d("@babel/traverse@7.20.0"),
		c + " -> " + d("supports-color@5.5.0"),
		d("mkdirp@0.5.5") + " -> " + d("minimist@1.2.5"),
		d("string-width@4.2.0") + " -> " + d("strip-ansi@6.0.0"),
		d("strip-ansi@6.0.0") + " -> " + d("ansi-regex@5.0.0"),
		d("@babel/traverse@7.20.0") + " -> " + d("debug@4.3.4"),
		d("debug@4.3.4") + " -> " + d("ms@2.1.2"),
		d("supports-color@5.5.0") + " -> " + d("has-flag@3.0.0"),
	}, extraEdges...)...)
}

func TestScanYarnV1Fixture(t *testing.T) { requireNodeLockFixture(t, "yarn-v1") }

func TestScanYarnBerryFixture(t *testing.T) { requireNodeLockFixture(t, "yarn-berry") }

func TestYarnLockEdgeCases(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "package.json", `{"name":"app","dependencies":{"@s/a":"^1.0.0","local":"file:./local","b":"~2.0.0"}}`)
	writeFixture(t, root, "yarn.lock", "# yarn lockfile v1\r\n\r\n"+
		"\"@s/a@^1.0.0\", \"@s/a@^1.1.0\":\r\n  version \"1.1.2\"\r\n  optionalDependencies:\r\n    b \"^2.0.0\"\r\n\r\n"+
		"b@^2.0.0:\n  version \"2.0.4\"\n\n"+
		"\"local@file:./local\":\n  version \"0.1.0\"\n  dependencies:\n    \"@s/a\" \"^1.1.0\"\n")
	g, err := Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	d := func(s string) string { return "dependency:npm:" + s }
	requireNode(t, g, d("@s/a@1.1.2"), graph.Dependency, map[string]string{"declared": "^1.0.0", "scope": "prod"})
	// "~2.0.0" is not a descriptor in the lockfile, but b has one version only.
	requireNode(t, g, d("b@2.0.4"), graph.Dependency, map[string]string{"declared": "~2.0.0", "scope": "prod"})
	requireNode(t, g, d("local@file:./local"), graph.Dependency, map[string]string{"version_source": "manifest"})
	requireEdges(t, g,
		"component:npm:app -> "+d("@s/a@1.1.2"),
		"component:npm:app -> "+d("b@2.0.4"),
		"component:npm:app -> "+d("local@file:./local"),
		d("@s/a@1.1.2")+" -> "+d("b@2.0.4"),
	)
}

func TestYarnLockErrors(t *testing.T) {
	cases := map[string]string{
		"no header":         "lodash@^4.0.0:\n  version \"4.17.21\"\n",
		"no version":        "# yarn lockfile v1\n\nlodash@^4.0.0:\n  resolved \"x\"\n",
		"orphan field":      "# yarn lockfile v1\n  version \"1.0.0\"\n",
		"bad header":        "# yarn lockfile v1\nlodash@^4.0.0\n",
		"bad descriptor":    "# yarn lockfile v1\nlodash:\n  version \"1.0.0\"\n",
		"bad dependency":    "# yarn lockfile v1\na@1:\n  version \"1.0.0\"\n  dependencies:\n    \"b\n",
		"bad resolution":    "__metadata:\n  version: 8\n\"a@npm:1\":\n  version: 1.0.0\n  resolution: \"nothing\"\n",
		"tab indentation":   "# yarn lockfile v1\na@1:\n\tversion \"1.0.0\"\n",
		"unparseable field": "__metadata:\n  version: 8\n\"a@npm:1\":\n  \"version\n",
	}
	for name, lock := range cases {
		root := t.TempDir()
		writeFixture(t, root, "package.json", `{"name":"app","dependencies":{"a":"^1.0.0"}}`)
		writeFixture(t, root, "yarn.lock", lock)
		g, err := Scan(context.Background(), root)
		if err == nil || g != nil || !strings.Contains(err.Error(), "yarn.lock") {
			t.Errorf("%s: graph=%v err=%v", name, g, err)
		}
	}
}

func TestNodeLockfilePreference(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "package.json", `{"name":"app","dependencies":{"a":"^1.0.0"}}`)
	writeFixture(t, root, "yarn.lock", "# yarn lockfile v1\na@^1.0.0:\n  version \"1.0.3\"\n")
	writeFixture(t, root, "pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        specifier: ^1.0.0\n        version: 1.0.2\nsnapshots:\n  a@1.0.2: {}\n")
	want := func(version string) {
		t.Helper()
		g, err := Scan(context.Background(), root)
		if err != nil {
			t.Fatal(err)
		}
		requireNode(t, g, "dependency:npm:a@"+version, graph.Dependency, map[string]string{"version_source": "lockfile"})
	}
	want("1.0.2")
	writeFixture(t, root, "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.1"}}}`)
	want("1.0.1")
}

func FuzzParseYarnLock(f *testing.F) {
	for _, dir := range []string{"yarn-v1", "yarn-berry"} {
		f.Add(readFixtureFile(f, filepath.Join(nodeFixtures, dir, "yarn.lock")))
	}
	f.Add([]byte("# yarn lockfile v1\n\"@s/a@npm:b@1\":\n  version \"1\"\n"))
	p := project{name: "app", ecosystem: "npm", deps: []dependency{{"lodash", "^4.17.15", map[string]string{"scope": "prod"}}}}
	f.Fuzz(func(t *testing.T, data []byte) {
		lock, err := parseYarnLock(p, data)
		if err != nil {
			return
		}
		applyNodeLock(p, lock)
	})
}

func readFixtureFile(tb testing.TB, path string) []byte {
	tb.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		tb.Fatal(err)
	}
	return data
}
