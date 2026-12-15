package recon

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseComposerLock(t *testing.T) {
	got, err := parseComposerLock([]byte(`{
		"packages": [
			{"name": "symfony/console", "version": "v5.4.1"},
			{"name": "acme/lib", "version": "dev-main"},
			{"name": "vendor/vtag", "version": "vfinal"}
		],
		"packages-dev": [{"name": "phpunit/phpunit", "version": "9.5.10"}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []dependency{
		{"acme/lib", "dev-main", map[string]string{"scope": "prod", "version_source": "lockfile"}},
		{"phpunit/phpunit", "9.5.10", map[string]string{"scope": "dev", "version_source": "lockfile"}},
		{"symfony/console", "5.4.1", map[string]string{"scope": "prod", "version_source": "lockfile", "locked_version": "v5.4.1"}},
		{"vendor/vtag", "vfinal", map[string]string{"scope": "prod", "version_source": "lockfile"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("deps =\n%+v\nwant\n%+v", got, want)
	}
}

func TestParseComposerLockErrors(t *testing.T) {
	for _, doc := range []string{
		`{}`,
		`{"packages": [{"name": "a/b"}]}`,
		`{"packages": [{"version": "1.0.0"}]}`,
		`{"packages": [{"name": "nobody", "version": "1.0.0"}]}`,
		`{"packages": [{"name": "a/b", "version": "1.0.0"}], "packages-dev": [{"name": "a/b", "version": "1.0.0"}]}`,
		`{"packages": {}}`,
		`not json`,
	} {
		if _, err := parseComposerLock([]byte(doc)); err == nil {
			t.Errorf("parseComposerLock(%s) succeeded", doc)
		}
	}
}

func TestScanComposerWithoutLock(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "site")
	writeFiles(t, dir, map[string]string{"composer.json": `{
		"require": {"php": ">=8.1", "ext-json": "*", "monolog/monolog": "^2.0", "Acme/Lib": "1.0.0"},
		"require-dev": {"monolog/monolog": "^2.0", "phpunit/phpunit": "^9.5"}
	}`})
	g, err := Scan(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := g.Node("component:composer:site"); !ok || n.Attrs["lockfile"] != "missing" {
		t.Fatalf("component = %+v", n)
	}
	var ids []string
	for _, n := range g.Nodes() {
		if strings.HasPrefix(n.ID, "dependency:") {
			ids = append(ids, n.ID+" "+n.Attrs["scope"])
			if !strings.HasPrefix(n.Attrs["note"], "unresolvable version") {
				t.Errorf("%s note = %q", n.ID, n.Attrs["note"])
			}
		}
	}
	want := []string{
		"dependency:composer:Acme/Lib@1.0.0 prod",
		"dependency:composer:monolog/monolog@^2.0 prod",
		"dependency:composer:phpunit/phpunit@^9.5 dev",
	}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("dependencies = %v", ids)
	}
}

func TestScanComposerMarksIndirect(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"composer.json": `{"name": "acme/app", "require": {"Guzzlehttp/Guzzle": "^7.4"}}`,
		"composer.lock": `{"packages": [{"name": "guzzlehttp/guzzle", "version": "7.4.4"}, {"name": "guzzlehttp/psr7", "version": "2.4.0"}]}`,
	})
	g, err := Scan(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := g.Node("dependency:composer:guzzlehttp/guzzle@7.4.4"); n.Attrs["indirect"] != "" || n.Attrs["manifest"] != "composer.json" {
		t.Fatalf("guzzle = %+v", n)
	}
	if n, _ := g.Node("dependency:composer:guzzlehttp/psr7@2.4.0"); n.Attrs["indirect"] != "true" {
		t.Fatalf("psr7 = %+v", n)
	}
}

func TestScanComposerErrors(t *testing.T) {
	old := composerLockLimit
	composerLockLimit = 8
	defer func() { composerLockLimit = old }()
	for name, files := range map[string]map[string]string{
		"bad manifest": {"composer.json": `{"name": 1}`},
		"bad lock":     {"composer.json": `{}`, "composer.lock": `[]`},
		"big lock":     {"composer.json": `{}`, "composer.lock": `{"packages": []}`},
		"blank req":    {"composer.json": `{"require": {"a/b": " "}}`},
	} {
		dir := t.TempDir()
		writeFiles(t, dir, files)
		if _, err := Scan(context.Background(), dir); err == nil {
			t.Errorf("%s: scan succeeded", name)
		}
	}
}

func FuzzParseComposerLock(f *testing.F) {
	f.Add([]byte(`{"packages": [{"name": "a/b", "version": "v1.2.3"}], "packages-dev": null}`))
	f.Add([]byte(`{"packages": [{"name": "a/b", "version": "dev-main"}], "packages-dev": [{"name": "c/d", "version": "1.0.0-RC1"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		deps, err := parseComposerLock(data)
		if err != nil {
			return
		}
		for _, d := range deps {
			if !strings.Contains(d.name, "/") || d.version == "" || (d.attrs["scope"] != "prod" && d.attrs["scope"] != "dev") {
				t.Fatalf("invalid dependency %+v", d)
			}
		}
	})
}
