package main

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/golden.json")

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func zipOf(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func fixtureServer(t *testing.T) *httptest.Server {
	t.Helper()
	routes := map[string][]byte{
		"/cwe.zip":     zipOf(t, map[string][]byte{"cwec_v9.9.xml": readFixture(t, "cwe.xml")}),
		"/capec.xml":   readFixture(t, "capec.xml"),
		"/attack.json": readFixture(t, "attack.json"),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func fixtureConfig(srv *httptest.Server, out string) config {
	return config{
		cweURL:    srv.URL + "/cwe.zip",
		capecURL:  srv.URL + "/capec.xml",
		attackURL: srv.URL + "/attack.json",
		out:       out,
		client:    srv.Client(),
	}
}

func TestRunGolden(t *testing.T) {
	srv := fixtureServer(t)
	out := filepath.Join(t.TempDir(), "data.json")
	var logs bytes.Buffer
	if err := run(context.Background(), fixtureConfig(srv, out), &logs); err != nil {
		t.Fatalf("run: %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	// URLs depend on the test server's port; pin them before comparing.
	got = bytes.ReplaceAll(got, []byte(srv.URL), []byte("http://fixtures"))

	golden := filepath.Join("testdata", "golden.json")
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want := readFixture(t, "golden.json")
	if !bytes.Equal(got, want) {
		t.Errorf("output differs from %s (run with -update to inspect):\n%s", golden, got)
	}
	if !strings.Contains(logs.String(), "CAPEC-63→T1562.003") {
		t.Errorf("expected dropped mapping to be reported, logs:\n%s", logs.String())
	}
}

func TestRunIsDeterministic(t *testing.T) {
	srv := fixtureServer(t)
	dir := t.TempDir()
	var outs [2][]byte
	for i := range outs {
		out := filepath.Join(dir, "data.json")
		if err := run(context.Background(), fixtureConfig(srv, out), io.Discard); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		outs[i] = b
	}
	if !bytes.Equal(outs[0], outs[1]) {
		t.Error("two runs over the same input produced different output")
	}
}

func TestFetchErrors(t *testing.T) {
	srv := fixtureServer(t)
	ctx := context.Background()

	if _, err := fetch(ctx, srv.Client(), srv.URL+"/missing", 1<<20); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("missing file: got %v, want status error", err)
	}
	if _, err := fetch(ctx, srv.Client(), srv.URL+"/capec.xml", 10); !errors.Is(err, errTooLarge) {
		t.Errorf("oversized body: got %v, want errTooLarge", err)
	}
}

func TestUnzipSingleXML(t *testing.T) {
	if _, err := unzipSingleXML(zipOf(t, map[string][]byte{"readme.txt": []byte("x")}), 1<<20); err == nil {
		t.Error("zip without xml: want error")
	}
	two := zipOf(t, map[string][]byte{"a.xml": []byte("<a/>"), "b.xml": []byte("<b/>")})
	if _, err := unzipSingleXML(two, 1<<20); err == nil {
		t.Error("zip with two xml entries: want error")
	}
	big := zipOf(t, map[string][]byte{"a.xml": bytes.Repeat([]byte("x"), 100)})
	if _, err := unzipSingleXML(big, 10); !errors.Is(err, errTooLarge) {
		t.Errorf("oversized entry: got %v, want errTooLarge", err)
	}
	if _, err := unzipSingleXML([]byte("not a zip"), 1<<20); err == nil {
		t.Error("invalid zip: want error")
	}
}

func TestParseCWERequiresOWASPView(t *testing.T) {
	doc := `<Weakness_Catalog Version="1" Date="2020-01-01"><Weaknesses/></Weakness_Catalog>`
	if _, err := parseCWE(strings.NewReader(doc)); err == nil {
		t.Error("want error when view 1344 is missing")
	}
	if _, err := parseCWE(strings.NewReader(`<Other/>`)); err == nil {
		t.Error("want error when root is missing")
	}
}

func TestParseCWERejectsUnexpectedCategoryName(t *testing.T) {
	doc := `<Weakness_Catalog Version="1" Date="2020-01-01">
		<Categories><Category ID="1347" Name="Something else"/></Categories>
		<Views><View ID="1344"><Members><Has_Member CWE_ID="1347" View_ID="1344"/></Members></View></Views>
	</Weakness_Catalog>`
	if _, err := parseCWE(strings.NewReader(doc)); err == nil {
		t.Error("want error for a category name without an OWASP id")
	}
}

func TestParseCWEAcceptsLegacyCategories(t *testing.T) {
	doc := `<Weakness_Catalog Version="4.9" Date="2022-10-13">
		<Categories><Category ID="1347" Name="OWASP Top Ten 2021 Category A03:2021 - Injection">
			<Relationships><Has_Member CWE_ID="89" View_ID="1344"/></Relationships>
		</Category></Categories>
		<Views><View ID="1344"><Members><Has_Member CWE_ID="1347" View_ID="1344"/></Members></View></Views>
	</Weakness_Catalog>`
	res, err := parseCWE(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.owasp) != 1 || res.owasp[0].ID != "A03" || res.owasp[0].CWEs[0] != "CWE-89" {
		t.Errorf("got %+v", res.owasp)
	}
}

func TestParseATTACKRejectsUnknownTactic(t *testing.T) {
	doc := `{"type":"bundle","objects":[
		{"type":"x-mitre-collection","x_mitre_version":"1"},
		{"type":"x-mitre-matrix","id":"m","external_references":[{"source_name":"mitre-attack","external_id":"enterprise-attack"}],"tactic_refs":[]},
		{"type":"attack-pattern","id":"a","name":"x","external_references":[{"source_name":"mitre-attack","external_id":"T1001"}],
		 "kill_chain_phases":[{"kill_chain_name":"mitre-attack","phase_name":"nope"}]}]}`
	if _, err := parseATTACK(strings.NewReader(doc)); err == nil {
		t.Error("want error for a technique in a tactic outside the matrix")
	}
	if _, err := parseATTACK(strings.NewReader(`{"type":"bundle","objects":[]}`)); err == nil {
		t.Error("want error when the matrix is missing")
	}
}

func TestNormalizeTechniqueID(t *testing.T) {
	for in, want := range map[string]string{"1190": "T1190", " t1059.007 ": "T1059.007", "T1003": "T1003"} {
		got, err := normalizeTechniqueID(in)
		if err != nil || got != want {
			t.Errorf("normalizeTechniqueID(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "T12", "1059.7", "TA0001"} {
		if _, err := normalizeTechniqueID(in); err == nil {
			t.Errorf("normalizeTechniqueID(%q): want error", in)
		}
	}
}
