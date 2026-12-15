package recon

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/graph"
)

const javaFixtures = "../../../testdata"

func depAttrs(t *testing.T, g *graph.StructureGraph, id string) map[string]string {
	t.Helper()
	n, ok := g.Node(id)
	if !ok {
		var ids []string
		for _, n := range g.Nodes() {
			ids = append(ids, n.ID)
		}
		t.Fatalf("missing node %s; have %v", id, ids)
	}
	return n.Attrs
}

func TestScanMavenFixture(t *testing.T) {
	g, err := Scan(context.Background(), filepath.Join(javaFixtures, "maven"))
	if err != nil {
		t.Fatal(err)
	}
	comp := depAttrs(t, g, "component:maven:com.example:legacy-shop")
	if comp["version"] != "1.4.0" || comp["parent"] != "org.springframework.boot:spring-boot-starter-parent:2.5.0" ||
		comp["imported_boms"] != "com.example:platform-bom:3.1.0" {
		t.Fatalf("component attrs = %v", comp)
	}
	for _, tc := range []struct {
		id, source, scope, gap string
	}{
		{"dependency:maven:org.apache.logging.log4j:log4j-core@2.14.1", "manifest", "prod", ""},
		{"dependency:maven:com.fasterxml.jackson.core:jackson-databind@2.9.8", "manifest", "prod", ""},
		{"dependency:maven:org.apache.commons:commons-text@1.9", "dependencyManagement", "prod", ""},
		{"dependency:maven:com.google.guava:guava@32.1.3-jre", "manifest", "prod", ""},
		{"dependency:maven:org.springframework.boot:spring-boot-starter-web@", "manifest", "prod", managedOutsidePOM},
		{"dependency:maven:commons-io:commons-io@[2.0,3.0)", "manifest", "prod", "version is a range, not an exact version"},
		{"dependency:maven:junit:junit@4.12", "manifest", "test", ""},
	} {
		attrs := depAttrs(t, g, tc.id)
		if attrs["version_source"] != tc.source || attrs["scope"] != tc.scope || attrs["version_gap"] != tc.gap ||
			attrs["manifest"] != "pom.xml" || attrs["ecosystem"] != "maven" {
			t.Errorf("%s attrs = %v", tc.id, attrs)
		}
	}
	if got := depAttrs(t, g, "dependency:maven:com.fasterxml.jackson.core:jackson-databind@2.9.8")["declared"]; got != "${jackson.version}" {
		t.Errorf("declared = %q", got)
	}
	entry := depAttrs(t, g, "entrypoint:maven:.")
	if entry["source"] != "spring-boot-maven-plugin" {
		t.Errorf("entrypoint attrs = %v", entry)
	}
}

func pomWith(body string) []byte {
	return []byte(`<?xml version="1.0"?><project xmlns="http://maven.apache.org/POM/4.0.0">` +
		`<groupId>g</groupId><artifactId>a</artifactId><version>1.0</version>` + body + `</project>`)
}

func findDep(t *testing.T, p project, name string) dependency {
	t.Helper()
	for _, d := range p.deps {
		if d.name == name {
			return d
		}
	}
	t.Fatalf("no dependency %s in %+v", name, p.deps)
	return dependency{}
}

func TestPOMProperties(t *testing.T) {
	p, err := parsePOM(pomWith(`
		<properties><base>2</base><minor>${base}.5</minor><full>${minor}.1</full>
			<loop.a>${loop.b}</loop.a><loop.b>${loop.a}</loop.b></properties>
		<dependencies>
			<dependency><groupId>x</groupId><artifactId>nested</artifactId><version>${full}</version></dependency>
			<dependency><groupId>x</groupId><artifactId>self</artifactId><version>${project.version}</version></dependency>
			<dependency><groupId>${project.groupId}</groupId><artifactId>sibling</artifactId><version>${version}</version></dependency>
			<dependency><groupId>x</groupId><artifactId>missing</artifactId><version>${nowhere}</version></dependency>
			<dependency><groupId>x</groupId><artifactId>cycle</artifactId><version>${loop.a}</version></dependency>
		</dependencies>`))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"x:nested": "2.5.1", "x:self": "1.0", "g:sibling": "1.0"} {
		if d := findDep(t, p, name); d.version != want || d.attrs["version_gap"] != "" {
			t.Errorf("%s = %q %v, want %q", name, d.version, d.attrs, want)
		}
	}
	for _, name := range []string{"x:missing", "x:cycle"} {
		d := findDep(t, p, name)
		if !strings.HasPrefix(d.version, "${") || d.attrs["version_gap"] != managedOutsidePOM {
			t.Errorf("%s = %q %v", name, d.version, d.attrs)
		}
	}
}

func TestPOMPropertyExpansionIsBounded(t *testing.T) {
	var props strings.Builder
	props.WriteString("<p0>xxxxxxxxxxxxxxxx</p0>")
	for i := 1; i < 20; i++ {
		props.WriteString("<p" + strconv.Itoa(i) + ">${p" + strconv.Itoa(i-1) + "}${p" + strconv.Itoa(i-1) + "}</p" + strconv.Itoa(i) + ">")
	}
	p, err := parsePOM(pomWith("<properties>" + props.String() + `</properties><dependencies>
		<dependency><groupId>x</groupId><artifactId>bomb</artifactId><version>${p19}</version></dependency></dependencies>`))
	if err != nil {
		t.Fatal(err)
	}
	if d := findDep(t, p, "x:bomb"); d.version != "${p19}" || d.attrs["version_gap"] != managedOutsidePOM {
		t.Fatalf("bomb = %q %v", d.version, d.attrs)
	}
}

func TestPOMDependencyManagement(t *testing.T) {
	p, err := parsePOM(pomWith(`
		<parent><groupId>org.acme</groupId><artifactId>parent</artifactId><version>7</version></parent>
		<properties><lib.version>3.2.1</lib.version></properties>
		<dependencyManagement><dependencies>
			<dependency><groupId>x</groupId><artifactId>managed</artifactId><version>${lib.version}</version><scope>test</scope></dependency>
			<dependency><groupId>x</groupId><artifactId>override</artifactId><version>1.0</version></dependency>
			<dependency><groupId>x</groupId><artifactId>bom</artifactId><version>5</version><type>pom</type><scope>import</scope></dependency>
		</dependencies></dependencyManagement>
		<dependencies>
			<dependency><groupId>x</groupId><artifactId>managed</artifactId></dependency>
			<dependency><groupId>x</groupId><artifactId>override</artifactId><version>2.0</version></dependency>
			<dependency><groupId>x</groupId><artifactId>from-parent</artifactId></dependency>
			<dependency><groupId>x</groupId><artifactId>runtime</artifactId><version>1</version><scope>runtime</scope></dependency>
		</dependencies>
		<packaging>war</packaging>`))
	if err != nil {
		t.Fatal(err)
	}
	managed := findDep(t, p, "x:managed")
	if managed.version != "3.2.1" || managed.attrs["version_source"] != "dependencyManagement" || managed.attrs["scope"] != "test" {
		t.Errorf("managed = %q %v", managed.version, managed.attrs)
	}
	if d := findDep(t, p, "x:override"); d.version != "2.0" || d.attrs["version_source"] != "manifest" {
		t.Errorf("override = %q %v", d.version, d.attrs)
	}
	if d := findDep(t, p, "x:from-parent"); d.version != "" || d.attrs["version_gap"] != managedOutsidePOM {
		t.Errorf("from-parent = %q %v", d.version, d.attrs)
	}
	if d := findDep(t, p, "x:runtime"); d.attrs["scope"] != "prod" || d.attrs["maven_scope"] != "runtime" {
		t.Errorf("runtime = %v", d.attrs)
	}
	for _, d := range p.deps {
		if d.name == "x:bom" {
			t.Errorf("imported BOM listed as dependency: %+v", d)
		}
	}
	if p.attrs["imported_boms"] != "x:bom:5" || p.attrs["parent"] != "org.acme:parent:7" {
		t.Errorf("attrs = %v", p.attrs)
	}
	if len(p.entries) != 1 || p.entries[0].source != "packaging=war" {
		t.Errorf("entries = %+v", p.entries)
	}
}

func TestPOMInheritsParentCoordinates(t *testing.T) {
	p, err := parsePOM([]byte(`<project><parent><groupId>org.acme</groupId><artifactId>parent</artifactId><version>7</version></parent>
		<artifactId>child</artifactId></project>`))
	if err != nil {
		t.Fatal(err)
	}
	if p.name != "org.acme:child" || p.attrs["version"] != "7" {
		t.Fatalf("name = %q, attrs = %v", p.name, p.attrs)
	}
}

func TestPOMLatin1(t *testing.T) {
	data := []byte("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><project><groupId>g</groupId><artifactId>a</artifactId><name>caf\xe9</name></project>")
	if _, err := parsePOM(data); err != nil {
		t.Fatal(err)
	}
}

func TestHostilePOM(t *testing.T) {
	deep := strings.Repeat("<a>", maxPOMDepth+1) + strings.Repeat("</a>", maxPOMDepth+1)
	for name, tc := range map[string]struct {
		data []byte
		want string
	}{
		"internal entity":  {[]byte(`<?xml version="1.0"?><!DOCTYPE project [<!ENTITY v "2.14.1">]><project><groupId>g</groupId><artifactId>a</artifactId></project>`), "entities"},
		"billion laughs":   {[]byte(`<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;">]><project>&lol2;</project>`), "entities"},
		"external entity":  {[]byte(`<!DOCTYPE project [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><project><groupId>&xxe;</groupId></project>`), "entities"},
		"undefined entity": {[]byte(`<project><groupId>&xxe;</groupId><artifactId>a</artifactId></project>`), "parse pom.xml"},
		"deep nesting":     {[]byte(`<project>` + deep + `</project>`), "deeper than"},
		"oversized":        {append(pomWith(""), make([]byte, maxPOMSize)...), "limit"},
		"not a pom":        {[]byte(`<settings><groupId>g</groupId></settings>`), "parse pom.xml"},
		"malformed":        {[]byte(`<project><groupId>g</project>`), "parse pom.xml"},
		"no coordinates":   {[]byte(`<project></project>`), "missing groupId"},
		"bad encoding":     {[]byte(`<?xml version="1.0" encoding="EBCDIC"?><project/>`), "encoding"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parsePOM(tc.data)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestScanRejectsOversizedPOM(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pom.xml"), append(pomWith(""), make([]byte, maxPOMSize)...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Scan(context.Background(), dir); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("err = %v", err)
	}
}

func FuzzParsePOM(f *testing.F) {
	f.Add(pomWith(`<dependencies><dependency><groupId>x</groupId><artifactId>y</artifactId><version>${v}</version></dependency></dependencies>`))
	f.Add([]byte(`<!DOCTYPE p [<!ENTITY e "x">]><project/>`))
	f.Add([]byte(`<project><properties><a>${b}</a><b>${a}</b></properties></project>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := parsePOM(data)
		if err != nil {
			return
		}
		if p.name == "" {
			t.Fatal("parsed pom without a name")
		}
		for _, d := range p.deps {
			if d.name == "" || d.attrs["scope"] == "" {
				t.Fatalf("incomplete dependency %+v", d)
			}
		}
	})
}
