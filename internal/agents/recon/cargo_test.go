package recon

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseCargoManifest(t *testing.T) {
	m, err := parseCargoManifest(context.Background(), []byte("[package]\nname = \"demo\"\n[[bin]]\nname = \"cli\"\npath = \"tools/cli.rs\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m.name != "demo" || !reflect.DeepEqual(m.bins, []cargoBin{{"cli", "tools/cli.rs"}}) {
		t.Fatalf("manifest = %+v", m)
	}
	if m, err = parseCargoManifest(context.Background(), []byte("[workspace]\nmembers = [\"a\"]\n")); err != nil || !m.workspace || m.name != "" {
		t.Fatalf("workspace manifest = %+v, %v", m, err)
	}
	for _, doc := range []string{"[dependencies]\nserde = \"1\"\n", "[package]\nversion = \"1.0.0\"\n", "[package\n", "package = \"demo\"\n", "bin = \"x\"\n[package]\nname = \"demo\"\n"} {
		if _, err := parseCargoManifest(context.Background(), []byte(doc)); err == nil {
			t.Errorf("parseCargoManifest(context.Background(), %q) succeeded", doc)
		}
	}
}

const cratesIO = "registry+https://github.com/rust-lang/crates.io-index"

func TestCargoDependencies(t *testing.T) {
	pkgs, err := parseCargoLock(context.Background(), []byte(`version = 3
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["helper", "log 0.4.20", "mine"]
[[package]]
name = "helper"
version = "0.1.0"
dependencies = ["log 0.3.9"]
[[package]]
name = "log"
version = "0.3.9"
source = "sparse+https://index.crates.io/"
[[package]]
name = "log"
version = "0.4.20"
source = "`+cratesIO+`"
[[package]]
name = "mine"
version = "1.0.0"
source = "git+https://example.invalid/mine#abc"
[[package]]
name = "corp"
version = "2.0.0"
source = "registry+https://corp.invalid/index"
`))
	if err != nil {
		t.Fatal(err)
	}
	got := cargoDependencies("app", pkgs)
	want := []dependency{
		{"corp", "registry:2.0.0", map[string]string{"version_source": "lockfile", "source": "registry+https://corp.invalid/index", "locked_version": "2.0.0", "indirect": "true"}},
		{"helper", "path:0.1.0", map[string]string{"version_source": "lockfile", "locked_version": "0.1.0"}},
		{"log", "0.3.9", map[string]string{"version_source": "lockfile", "indirect": "true"}},
		{"log", "0.4.20", map[string]string{"version_source": "lockfile"}},
		{"mine", "git:1.0.0", map[string]string{"version_source": "lockfile", "source": "git+https://example.invalid/mine#abc", "locked_version": "1.0.0"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("deps =\n%+v\nwant\n%+v", got, want)
	}
}

func TestParseCargoLockErrors(t *testing.T) {
	for _, doc := range []string{
		"[[package]]\nname = \"a\"\n",
		"[[package]]\nversion = \"1.0.0\"\n",
		"[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = 3\n",
		"[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = \"b\"\n",
		"[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [\" \"]\n",
		"[[package]\n",
	} {
		if _, err := parseCargoLock(context.Background(), []byte(doc)); err == nil {
			t.Errorf("parseCargoLock(context.Background(), %q) succeeded", doc)
		}
	}
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestScanCargoEntrypointsAndMissingLock(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"Cargo.toml":       "[package]\nname = \"demo\"\n[[bin]]\nname = \"extra\"\n[[bin]]\nname = \"gone\"\n[[bin]]\nname = \"cli\"\npath = \"tools\\\\cli.rs\"\n",
		"src/main.rs":      "fn main() {}\n",
		"src/bin/extra.rs": "fn main() {}\n",
	})
	g, err := Scan(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	component, ok := g.Node("component:cargo:demo")
	if !ok || component.Attrs["lockfile"] != "missing" {
		t.Fatalf("component = %+v", component)
	}
	for _, entry := range []string{"src/main.rs", "src/bin/extra.rs", "tools/cli.rs"} {
		if _, ok := g.Node("entrypoint:cargo:" + entry); !ok {
			t.Errorf("missing entrypoint %s", entry)
		}
	}
	if _, ok := g.Node("entrypoint:cargo:src/bin/gone.rs"); ok {
		t.Error("entrypoint for a missing bin file")
	}
}

func TestScanCargoRejectsEscapingBinPath(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"Cargo.toml": "[package]\nname = \"demo\"\n[[bin]]\nname = \"x\"\npath = \"../x.rs\"\n"})
	if _, err := Scan(context.Background(), dir); err == nil || !strings.Contains(err.Error(), "relative file path") {
		t.Fatalf("err = %v", err)
	}
}

func TestScanCargoWorkspace(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ws")
	writeFiles(t, dir, map[string]string{
		"Cargo.toml": "[workspace]\nmembers = [\"a\"]\n",
		"Cargo.lock": "version = 3\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\ndependencies = [\"log\"]\n[[package]]\nname = \"log\"\nversion = \"0.4.20\"\nsource = \"" + cratesIO + "\"\n",
	})
	g, err := Scan(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := g.Node("component:cargo:ws"); !ok || n.Attrs["workspace"] != "true" {
		t.Fatalf("component = %+v", n)
	}
	if n, ok := g.Node("dependency:cargo:log@0.4.20"); !ok || n.Attrs["indirect"] != "" || n.Attrs["manifest"] != "Cargo.toml" {
		t.Fatalf("log = %+v", n)
	}
	if _, ok := g.Node("dependency:cargo:a@path:0.1.0"); !ok {
		t.Fatal("workspace member is not reported")
	}
}

func TestScanCargoLockLimit(t *testing.T) {
	old := cargoLockLimit
	cargoLockLimit = 16
	defer func() { cargoLockLimit = old }()
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"Cargo.toml": "[package]\nname = \"demo\"\n",
		"Cargo.lock": "version = 3\n# padding past the limit\n",
	})
	if _, err := Scan(context.Background(), dir); err == nil || !strings.Contains(err.Error(), "Cargo.lock") || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("err = %v", err)
	}
}

func FuzzParseCargoLock(f *testing.F) {
	f.Add([]byte("version = 3\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"" + cratesIO + "\"\ndependencies = [\n \"b 1.0.0 (" + cratesIO + ")\",\n]\n"))
	f.Add([]byte("a = { b = [1, {c = 'd'}] }\nm = '''x'''\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		pkgs, err := parseCargoLock(context.Background(), data)
		if err != nil {
			return
		}
		for _, d := range cargoDependencies("a", pkgs) {
			if d.name == "" || d.version == "" {
				t.Fatalf("empty dependency %+v", d)
			}
		}
	})
}

func FuzzParseCargoManifest(f *testing.F) {
	f.Add([]byte("[package]\nname = \"demo\"\ndescription = \"\"\"\n[x]\n\"\"\"\n[[bin]]\nname = \"cli\"\npath = \"src/cli.rs\"\n"))
	f.Add([]byte("[workspace]\nmembers = [\"a\", \"b\"]\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := parseCargoManifest(context.Background(), data)
		if err == nil && m.name == "" && !m.workspace {
			t.Fatal("manifest without name or workspace accepted")
		}
	})
}
