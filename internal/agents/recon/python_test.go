package recon

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/graph"
)

var pypiTestdata = filepath.Join("..", "..", "..", "testdata", "pypi")

func depIDs(g *graph.StructureGraph) []string {
	var ids []string
	for _, n := range g.Nodes() {
		if n.Kind == graph.Dependency || n.Kind == graph.Entrypoint {
			ids = append(ids, n.ID)
		}
	}
	return ids
}

func TestNormalizePyPIName(t *testing.T) {
	for in, want := range map[string]string{
		"Django":              "django",
		"Jinja2":              "jinja2",
		"zope.interface":      "zope-interface",
		"Typing_Extensions":   "typing-extensions",
		"ruamel.yaml.clib":    "ruamel-yaml-clib",
		"Foo__Bar--baz..Qux":  "foo-bar-baz-qux",
		"friendly bard":       "friendly-bard",
		"  padded  ":          "padded",
		"already-normalized1": "already-normalized1",
	} {
		if got := normalizePyPIName(in); got != want {
			t.Errorf("normalizePyPIName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScanPoetryProject(t *testing.T) {
	g, err := Scan(context.Background(), filepath.Join(pypiTestdata, "poetry"))
	if err != nil {
		t.Fatal(err)
	}
	requireNode(t, g, "component:pypi:legacy-shop", graph.Component, map[string]string{"ecosystem": "pypi"})
	requireNode(t, g, "dependency:pypi:django@3.2", graph.Dependency, map[string]string{
		"scope": "prod", "version_source": "lockfile", "manifest": "poetry.lock", "version": "3.2"})
	requireNode(t, g, "dependency:pypi:pytest@7.0.0", graph.Dependency, map[string]string{"scope": "dev"})
	requireNode(t, g, "entrypoint:pypi:manage.py", graph.Entrypoint, nil)
	requireNode(t, g, "entrypoint:pypi:legacy_shop/cli.py", graph.Entrypoint, map[string]string{"source": "tool.poetry.scripts.shop-admin"})
	want := []string{
		"dependency:pypi:asgiref@3.3.4",
		"dependency:pypi:django@3.2",
		"dependency:pypi:jinja2@2.10",
		"dependency:pypi:markupsafe@1.1.1",
		"dependency:pypi:pytest@7.0.0",
		"dependency:pypi:requests@2.19.1",
		"dependency:pypi:urllib3@1.23",
		"entrypoint:pypi:legacy_shop/cli.py",
		"entrypoint:pypi:manage.py",
	}
	// poetry.lock outranks the requirements.txt next to it.
	if got := depIDs(g); !reflect.DeepEqual(got, want) {
		t.Fatalf("nodes = %v, want %v", got, want)
	}
}

func TestScanRequirementsFileDirectly(t *testing.T) {
	g, err := Scan(context.Background(), filepath.Join(pypiTestdata, "poetry", "requirements.txt"))
	if err != nil {
		t.Fatal(err)
	}
	requireNode(t, g, "dependency:pypi:django@99.0", graph.Dependency, map[string]string{"manifest": "requirements.txt", "line": "1"})
}

func TestScanUVProject(t *testing.T) {
	g, err := Scan(context.Background(), filepath.Join(pypiTestdata, "uv"))
	if err != nil {
		t.Fatal(err)
	}
	requireNode(t, g, "component:pypi:legacy-shop", graph.Component, nil)
	requireNode(t, g, "dependency:pypi:requests@2.19.1", graph.Dependency, map[string]string{"source_type": "registry", "version_source": "lockfile"})
	if _, ok := g.Node("dependency:pypi:legacy-shop@0.1.0"); ok {
		t.Fatal("the project itself must not be a dependency")
	}
	requireNode(t, g, "entrypoint:pypi:legacy_shop/main.py", graph.Entrypoint, map[string]string{"source": "project.scripts.shop"})
}

func TestScanPipfileLock(t *testing.T) {
	g, err := Scan(context.Background(), filepath.Join(pypiTestdata, "pipenv"))
	if err != nil {
		t.Fatal(err)
	}
	// No pyproject.toml: the folder names the component.
	requireNode(t, g, "component:pypi:pipenv", graph.Component, nil)
	requireNode(t, g, "dependency:pypi:requests@2.19.1", graph.Dependency, map[string]string{"scope": "prod,dev"})
	requireNode(t, g, "dependency:pypi:pytest@7.0.0", graph.Dependency, map[string]string{"scope": "dev"})
	requireNode(t, g, "dependency:pypi:shop-plugins@*", graph.Dependency, map[string]string{"unresolved": "path"})
}

func TestScanRequirementsProject(t *testing.T) {
	g, err := Scan(context.Background(), filepath.Join(pypiTestdata, "requirements"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"dependency:pypi:dev-requirements.txt@*",
		"dependency:pypi:django@3.2",
		"dependency:pypi:flask@>=2.0,<3",
		"dependency:pypi:jinja2@2.10",
		"dependency:pypi:markupsafe@1.1.1",
		"dependency:pypi:requests@2.19.1",
		"dependency:pypi:shop-plugins@*",
		"entrypoint:pypi:wsgi.py",
	}
	if got := depIDs(g); !reflect.DeepEqual(got, want) {
		t.Fatalf("nodes = %v, want %v", got, want)
	}
	requireNode(t, g, "dependency:pypi:requests@2.19.1", graph.Dependency, map[string]string{"line": "4", "declared": "==2.19.1"})
	requireNode(t, g, "dependency:pypi:dev-requirements.txt@*", graph.Dependency, map[string]string{"unresolved": "include"})
}

func TestParseRequirementLine(t *testing.T) {
	for _, tc := range []struct {
		line, name, version, unresolved string
	}{
		{"requests==2.19.1", "requests", "2.19.1", ""},
		{"Requests == 2.19.1", "requests", "2.19.1", ""},
		{"zope.interface==5.0", "zope-interface", "5.0", ""},
		{"pkg[extra1,extra2]==1.0", "pkg", "1.0", ""},
		{"pkg (==1.0)", "pkg", "1.0", ""},
		{`pkg==1.0; python_version < "3.8"`, "pkg", "1.0", ""},
		{"pkg==1.0 --hash=sha256:abc", "pkg", "1.0", ""},
		{"pkg>=1.0", "pkg", ">=1.0", "range"},
		{"pkg~=1.4.2", "pkg", "~=1.4.2", "range"},
		{"pkg==1.0.*", "pkg", "==1.0.*", "range"},
		{"pkg===1.0", "pkg", "===1.0", "range"},
		{"pkg==1.0,!=1.0.1", "pkg", "==1.0,!=1.0.1", "range"},
		{"pkg", "pkg", "*", "no version"},
		{"pkg @ https://example.invalid/pkg.whl", "pkg", "*", "url"},
		{"https://example.invalid/x.tar.gz#egg=Some_Pkg", "some-pkg", "*", "url"},
		{"./local/pkg", "./local/pkg", "*", "url"},
		{"-e ./local", "./local", "*", "editable"},
		{"--editable=git+https://example.invalid/r.git#egg=Thing", "thing", "*", "editable"},
		{"-r other.txt", "other.txt", "*", "include"},
		{"--requirement=base.txt", "base.txt", "*", "include"},
		{"-c constraints.txt", "constraints.txt", "*", "constraint"},
	} {
		d, ok, err := parseRequirementLine(tc.line)
		if err != nil || !ok {
			t.Errorf("%q: ok=%v err=%v", tc.line, ok, err)
			continue
		}
		if d.name != tc.name || d.version != tc.version || d.attrs["unresolved"] != tc.unresolved {
			t.Errorf("%q = %s@%s (%q), want %s@%s (%q)", tc.line, d.name, d.version, d.attrs["unresolved"], tc.name, tc.version, tc.unresolved)
		}
	}
	for _, line := range []string{"--index-url https://pypi.org/simple", "--pre", "-i https://x", "--hash=sha256:00"} {
		if _, ok, err := parseRequirementLine(line); ok || err != nil {
			t.Errorf("%q: ok=%v err=%v, want ignored", line, ok, err)
		}
	}
	for _, line := range []string{"=1.0", "pkg[extra", "pkg 1.0", "-r", "%%%"} {
		if _, _, err := parseRequirementLine(line); err == nil {
			t.Errorf("%q: want error", line)
		}
	}
}

func TestParseRequirementsContinuationAndComments(t *testing.T) {
	data := "# header\r\nalpha==1.0 \\\r\n  --hash=sha256:00 \\\r\n  --hash=sha256:11\r\n\r\nbeta==2.0  # trailing comment\n"
	deps, err := parseRequirements(context.Background(), []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range deps {
		got = append(got, d.name+"@"+d.version+"#"+d.attrs["line"])
	}
	if want := []string{"alpha@1.0#2", "beta@2.0#6"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("deps = %v, want %v", got, want)
	}
	if _, err := parseRequirements(context.Background(), []byte("ok==1\n???\n")); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("err = %v, want line 2", err)
	}
}

func TestParseTOML(t *testing.T) {
	doc, err := parseTOML([]byte(`# comment
title = "basic \"q\" \u00e9" # trailing
literal = 'C:\path'
multi = """
one \
   two"""
raw = '''
keep \n'''
"quoted key" = 1
a.b.c = true
dates = 1979-05-27T07:32:00Z
list = [
  1, 2, # comment
  "three",
]
inline = { name = "x", nested = { deep = [1, [2]] } }

[table]
key = false

[[package]]
name = "first"
[package.dependencies]
dep = "1"

[[package]]
name = "second"
[package.dependencies]
dep = "2"
`))
	if err != nil {
		t.Fatal(err)
	}
	want := tomlTable{
		"title":      `basic "q" é`,
		"literal":    `C:\path`,
		"multi":      "one two",
		"raw":        `keep \n`,
		"quoted key": tomlScalar("1"),
		"a":          tomlTable{"b": tomlTable{"c": true}},
		"dates":      tomlScalar("1979-05-27T07:32:00Z"),
		"list":       []any{tomlScalar("1"), tomlScalar("2"), "three"},
		"inline":     tomlTable{"name": "x", "nested": tomlTable{"deep": []any{tomlScalar("1"), []any{tomlScalar("2")}}}},
		"table":      tomlTable{"key": false},
		"package": []any{
			tomlTable{"name": "first", "dependencies": tomlTable{"dep": "1"}},
			tomlTable{"name": "second", "dependencies": tomlTable{"dep": "2"}},
		},
	}
	if !reflect.DeepEqual(doc, want) {
		t.Fatalf("doc = %#v\nwant %#v", doc, want)
	}
}

func TestParseTOMLErrors(t *testing.T) {
	for _, tc := range []struct{ doc, line string }{
		{"a = 1\na = 2", "line 2"},
		{"[t]\n[t]", "line 2"},
		{"a = \"open", "line 1"},
		{"a = 1979-05-27 07:32:00", "line 1"},
		{"a = [1, 2", "line 1"},
		{"a = { b = 1", "line 1"},
		{"\n\n= 1", "line 3"},
		{"a = 1 b = 2", "line 1"},
		{"[a\n", "line 1"},
		{"a = 1\n[a]\n", "line 2"},
		{"x = \"\\q\"", "line 1"},
		{"x = \"\"\"never closed", "line 1"},
		{"x = " + strings.Repeat("[", maxTOMLDepth+1), "line 1"},
		{"x = \xff", "invalid UTF-8"},
	} {
		_, err := parseTOML([]byte(tc.doc))
		if err == nil || !strings.Contains(err.Error(), tc.line) {
			t.Errorf("parseTOML(%q) err = %v, want %q", tc.doc, err, tc.line)
		}
	}
}

func TestPythonLockErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		parse func([]byte) error
		data  string
		want  string
	}{
		{"poetry no version", func(b []byte) error { _, err := parsePoetryLock(context.Background(), b); return err }, "[[package]]\nname = \"x\"\n", "no version"},
		{"poetry bad name", func(b []byte) error { _, err := parsePoetryLock(context.Background(), b); return err }, "[[package]]\nname = \"-x-\"\nversion = \"1\"\n", "invalid or missing name"},
		{"poetry package not array", func(b []byte) error { _, err := parsePoetryLock(context.Background(), b); return err }, "[package]\nname = \"x\"\n", "array of tables"},
		{"poetry bad toml", func(b []byte) error { _, err := parsePoetryLock(context.Background(), b); return err }, "[[package]\n", "parse poetry.lock"},
		{"uv bad toml", func(b []byte) error { _, _, err := parseUVLock(context.Background(), b); return err }, "version = \n", "parse uv.lock"},
		{"pipfile not json", func(b []byte) error { _, err := parsePipfileLock(b); return err }, "{", "parse Pipfile.lock"},
		{"pipfile no meta", func(b []byte) error { _, err := parsePipfileLock(b); return err }, `{"default": {}}`, "missing _meta"},
		{"pipfile bad name", func(b []byte) error { _, err := parsePipfileLock(b); return err }, `{"_meta": {}, "default": {"a b": {"version": "==1"}}}`, "invalid package name"},
	} {
		if err := tc.parse([]byte(tc.data)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestUVLockWithoutVersion(t *testing.T) {
	root, deps, err := parseUVLock(context.Background(), []byte("[[package]]\nname = \"app\"\nsource = { virtual = \".\" }\n\n[[package]]\nname = \"lib\"\nsource = { directory = \"../lib\" }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if root != "app" || len(deps) != 1 || deps[0].version != unpinnedVersion || deps[0].attrs["source_type"] != "directory" {
		t.Fatalf("root = %q, deps = %+v", root, deps)
	}
}

func TestScanPythonMalformedAndOversized(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for name, data := range map[string]string{
		"poetry.lock":      "[[package]]\nname = \"x\"\nversion = 1979-05-27 07:00\n",
		"uv.lock":          "[[package]\n",
		"Pipfile.lock":     "[]",
		"requirements.txt": "ok==1\n<bad>\n",
	} {
		path := write(name, data)
		_, err := Scan(context.Background(), path)
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: err = %v", name, err)
		}
		os.Remove(path)
	}
	path := write("requirements.txt", strings.Repeat("a==1\n", int(defaultManifestLimit)/5+1))
	if _, err := Scan(context.Background(), path); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("oversized requirements.txt: err = %v", err)
	}
	os.Remove(path)
	write("requirements.txt", "ok==1\n")
	write("pyproject.toml", "[project\n")
	if _, err := Scan(context.Background(), dir); err == nil || !strings.Contains(err.Error(), "pyproject.toml") {
		t.Errorf("bad pyproject.toml: err = %v", err)
	}
	for _, name := range []string{"poetry.lock", "uv.lock", "Pipfile.lock"} {
		if k, ok := lookupManifest(name); !ok || k.limit != maxPythonLockSize || k.ecosystem != "pypi" {
			t.Errorf("%s registration = %+v", name, k)
		}
	}
	if k, _ := lookupManifest("requirements.txt"); k.limit != defaultManifestLimit {
		t.Errorf("requirements.txt limit = %d", k.limit)
	}
}

func TestPythonManifestPreference(t *testing.T) {
	var found []manifestKind
	for _, name := range []string{"Pipfile.lock", "poetry.lock", "requirements.txt", "uv.lock", "go.mod"} {
		k, ok := lookupManifest(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		found = append(found, k)
	}
	var kept []string
	for _, k := range selectManifests(found) {
		kept = append(kept, k.name)
	}
	if want := []string{"poetry.lock", "go.mod"}; !reflect.DeepEqual(kept, want) {
		t.Fatalf("kept = %v, want %v", kept, want)
	}
	for i, pair := range [][2]string{{"uv.lock", "Pipfile.lock"}, {"Pipfile.lock", "requirements.txt"}} {
		a, _ := lookupManifest(pair[0])
		b, _ := lookupManifest(pair[1])
		if got := selectManifests([]manifestKind{b, a}); len(got) != 1 || got[0].name != pair[0] {
			t.Errorf("case %d: kept %+v, want %s", i, got, pair[0])
		}
	}
}

func TestScriptModuleFile(t *testing.T) {
	existing := map[string]bool{filepath.FromSlash("src/app/cli.py"): true, filepath.FromSlash("tool/__init__.py"): true}
	exists := func(name string) bool { return existing[name] }
	for target, want := range map[string]string{
		"app.cli:main":     "src/app/cli.py",
		"tool:run":         "tool/__init__.py",
		"missing.mod:main": "missing/mod.py",
		" spaced : main ":  "spaced.py",
	} {
		if got, ok := scriptModuleFile(target, exists); !ok || got != want {
			t.Errorf("scriptModuleFile(%q) = %q, %v; want %q", target, got, ok, want)
		}
	}
	for _, target := range []string{"../evil:main", "a/b:main", "", "1bad:main", "a..b:c"} {
		if got, ok := scriptModuleFile(target, exists); ok {
			t.Errorf("scriptModuleFile(%q) = %q, want rejected", target, got)
		}
	}
}
