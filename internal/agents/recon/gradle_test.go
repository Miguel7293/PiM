package recon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanGradleFixture(t *testing.T) {
	g, err := Scan(context.Background(), filepath.Join(javaFixtures, "gradle"))
	if err != nil {
		t.Fatal(err)
	}
	depAttrs(t, g, "component:maven:inventory-service")
	for id, scope := range map[string]string{
		"dependency:maven:org.apache.logging.log4j:log4j-core@2.14.1":           "prod",
		"dependency:maven:com.fasterxml.jackson.core:jackson-databind@2.9.8":    "prod",
		"dependency:maven:com.fasterxml.jackson.core:jackson-annotations@2.9.0": "prod",
		"dependency:maven:junit:junit@4.12":                                     "test",
		"dependency:maven:org.hamcrest:hamcrest-core@1.3":                       "test",
	} {
		attrs := depAttrs(t, g, id)
		if attrs["scope"] != scope || attrs["version_source"] != "lockfile" || attrs["manifest"] != "gradle.lockfile" {
			t.Errorf("%s attrs = %v", id, attrs)
		}
	}
	if n := len(g.Nodes()); n != 9 { // component, 7 dependencies, 1 entrypoint
		t.Errorf("nodes = %d", n)
	}
	if entry := depAttrs(t, g, "entrypoint:maven:."); entry["source"] != "org.springframework.boot plugin" {
		t.Errorf("entrypoint attrs = %v", entry)
	}
}

func TestGradleLockfileSupersedesPOM(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("pom.xml", string(pomWith(`<dependencies><dependency><groupId>x</groupId><artifactId>from-pom</artifactId><version>1</version></dependency></dependencies>`)))
	write("gradle.lockfile", "x:from-lock:2=runtimeClasspath\n")
	write("build.gradle.kts", "plugins {\n    war\n}\n")
	g, err := Scan(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	depAttrs(t, g, "component:maven:"+filepath.Base(dir))
	depAttrs(t, g, "dependency:maven:x:from-lock@2")
	if _, ok := g.Node("dependency:maven:x:from-pom@1"); ok {
		t.Error("pom.xml was not superseded by gradle.lockfile")
	}
	if entry := depAttrs(t, g, "entrypoint:maven:."); entry["source"] != "war plugin" {
		t.Errorf("entrypoint attrs = %v", entry)
	}
}

func TestParseGradleLockfileErrors(t *testing.T) {
	for _, tc := range []struct{ data, want string }{
		{"a:b:1\n", "missing '='"},
		{"a:b=compileClasspath\n", "group:artifact:version"},
		{"a:b:c:d=compileClasspath\n", "group:artifact:version"},
		{"a:b:1=\n", "no configurations"},
		{"a:b:1=x\na:b:1=y\n", "duplicate"},
	} {
		if _, err := parseGradleLockfile([]byte(tc.data)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("parse %q: err = %v, want %q", tc.data, err, tc.want)
		}
	}
}

func TestGradleWarDetection(t *testing.T) {
	for script, want := range map[string]bool{
		"plugins { id 'war' }":            true,
		`plugins { id("war") }`:           true,
		"apply plugin: 'war'":             true,
		"plugins {\n  war\n}":             true,
		"plugins { id 'java' }":           false,
		"// software\ntasks.named('jar')": false,
	} {
		if got := gradleWar.MatchString(script); got != want {
			t.Errorf("gradleWar(%q) = %v, want %v", script, got, want)
		}
	}
}
