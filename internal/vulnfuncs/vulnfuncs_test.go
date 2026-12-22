package vulnfuncs

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const mirrorPath = "../../testdata/e2e/mirror/mirror.json"

func defaultCatalog(t *testing.T) *Catalog {
	t.Helper()
	c, err := Default()
	if err != nil {
		t.Fatalf("embedded catalog: %v", err)
	}
	return c
}

func functionNames(e Entry) []string {
	var names []string
	for _, f := range e.Functions {
		names = append(names, f.Name)
	}
	return names
}

func TestEmbeddedCatalog(t *testing.T) {
	c := defaultCatalog(t)
	tests := []struct {
		pkg, id   string
		functions []string
	}{
		{"lodash", "GHSA-4xc9-xhrj-v574", []string{"defaultsDeep", "defaultsDeepAll", "merge", "mergeAll", "mergeAllWith", "mergeWith"}},
		{"sanitize-html", "GHSA-qhxp-v273-g94h", []string{DefaultExport}},
		{"express-jwt", "CVE-2020-15084", []string{DefaultExport}},
		{"jsonwebtoken", "GHSA-8cf7-32gw-wr33", []string{"sign", "verify"}},
		{"js-yaml", "GHSA-5p4m-2wfm-xmqj", []string{"load", "loadAll", "safeLoad", "safeLoadAll"}},
	}
	for _, tt := range tests {
		e, ok := c.Lookup("npm", tt.pkg, tt.id)
		if !ok {
			t.Errorf("no entry for %s in %s", tt.id, tt.pkg)
			continue
		}
		if got := functionNames(e); !slices.Equal(got, tt.functions) {
			t.Errorf("%s: functions = %v, want %v", tt.id, got, tt.functions)
		}
	}
}

func TestEmbeddedCatalogMatchesMirror(t *testing.T) {
	data, err := os.ReadFile(mirrorPath)
	if err != nil {
		t.Fatal(err)
	}
	type advisory struct {
		ID       string   `json:"id"`
		Aliases  []string `json:"aliases"`
		Affected []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
		} `json:"affected"`
	}
	var mirror struct {
		OSV []advisory `json:"osv"`
	}
	if err := json.Unmarshal(data, &mirror); err != nil {
		t.Fatal(err)
	}
	advisories := map[string]advisory{}
	for _, a := range mirror.OSV {
		advisories[a.ID] = a
	}

	for _, e := range defaultCatalog(t).entries {
		a, ok := advisories[e.ID]
		if !ok {
			t.Errorf("%s is not in the mirror", e.ID)
			continue
		}
		affects := false
		for _, affected := range a.Affected {
			if affected.Package.Ecosystem == e.Ecosystem && affected.Package.Name == e.Package {
				affects = true
			}
		}
		if !affects {
			t.Errorf("%s does not affect %s package %s", e.ID, e.Ecosystem, e.Package)
		}
		for _, alias := range e.Aliases {
			if !slices.Contains(a.Aliases, alias) {
				t.Errorf("%s: %s is not an alias in the mirror", e.ID, alias)
			}
		}
	}
}

func TestLookup(t *testing.T) {
	c := defaultCatalog(t)
	byID, ok := c.Lookup("npm", "lodash", "GHSA-4xc9-xhrj-v574")
	if !ok {
		t.Fatal("no entry by ID")
	}
	for _, id := range []string{"CVE-2018-16487", "cve-2018-16487", "ghsa-4xc9-xhrj-v574"} {
		if e, ok := c.Lookup("npm", "lodash", id); !ok || !reflect.DeepEqual(e, byID) {
			t.Errorf("Lookup(%s) = %+v, %v, want the entry found by ID", id, e, ok)
		}
	}
	for _, q := range [][3]string{
		{"npm", "lodash", "GHSA-35jh-r3h4-6jhm"},
		{"npm", "lodash-es", "GHSA-4xc9-xhrj-v574"},
		{"PyPI", "lodash", "GHSA-4xc9-xhrj-v574"},
		{"npm", "lodash", ""},
	} {
		if e, ok := c.Lookup(q[0], q[1], q[2]); ok || !reflect.DeepEqual(e, Entry{}) {
			t.Errorf("Lookup%q = %+v, %v, want no entry", q, e, ok)
		}
	}
}

func TestLookupReturnsCopy(t *testing.T) {
	c := defaultCatalog(t)
	get := func() Entry {
		e, ok := c.Lookup("npm", "lodash", "GHSA-4xc9-xhrj-v574")
		if !ok {
			t.Fatal("no entry")
		}
		return e
	}
	e := get()
	e.Aliases[0], e.Sources[0] = "changed", "changed"
	e.Functions[0].Subpaths[0] = "changed"
	e.Functions[0].Name = "changed"

	e = get()
	if e.Aliases[0] == "changed" || e.Sources[0] == "changed" ||
		e.Functions[0].Name == "changed" || e.Functions[0].Subpaths[0] == "changed" {
		t.Errorf("a caller changed the catalog: %+v", e)
	}
}

const validEntry = `{"id":"GHSA-4xc9-xhrj-v574","aliases":["CVE-2018-16487"],"ecosystem":"npm","package":"lodash",` +
	`"functions":[{"name":"merge","subpaths":["lodash/merge"]}],"condition":"some-option",` +
	`"sources":["https://example.com/a"],"reviewed":"2026-12-21"}`

func TestParseValid(t *testing.T) {
	// The same advisory may affect several packages.
	other := strings.NewReplacer(`"lodash"`, `"@scope/pkg.js"`, `"lodash/merge"`, `"@scope/pkg.js/a/merge"`).Replace(validEntry)
	c, err := Parse([]byte("[" + validEntry + "," + other + "]"))
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range []string{"lodash", "@scope/pkg.js"} {
		if e, ok := c.Lookup("npm", pkg, "CVE-2018-16487"); !ok || e.Package != pkg {
			t.Errorf("Lookup(%s) = %+v, %v", pkg, e, ok)
		}
	}
}

func TestParseRejects(t *testing.T) {
	tests := []struct{ name, old, new, want string }{
		{"unknown field", `"id"`, `"severity":"high","id"`, "unknown field"},
		{"unknown function field", `"name"`, `"line":1,"name"`, "unknown field"},
		{"empty ID", `GHSA-4xc9-xhrj-v574`, ``, "malformed advisory ID"},
		{"short ID", `GHSA-4xc9-xhrj-v574`, `GHSA-4xc9-xhrj`, "malformed advisory ID"},
		{"ID with invalid letters", `GHSA-4xc9-xhrj-v574`, `GHSA-aaaa-xhrj-v574`, "malformed advisory ID"},
		{"CVE as ID", `GHSA-4xc9-xhrj-v574`, `CVE-2018-16487`, "malformed advisory ID"},
		{"malformed alias", `CVE-2018-16487`, `CVE-18-1`, "malformed alias"},
		{"repeated alias", `["CVE-2018-16487"]`, `["CVE-2018-16487","CVE-2018-16487"]`, "duplicate CVE"},
		{"unsupported ecosystem", `"npm"`, `"Go"`, "unsupported ecosystem"},
		{"empty package", `"package":"lodash"`, `"package":""`, "malformed package"},
		{"no functions", `[{"name":"merge","subpaths":["lodash/merge"]}]`, `[]`, "no functions"},
		{"empty function name", `"merge"`, `""`, "malformed function name"},
		{"path as function name", `"merge"`, `"lodash/merge"`, "malformed function name"},
		{"repeated function", `[{"name"`, `[{"name":"merge"},{"name"`, "duplicate function"},
		{"subpath of another package", `"lodash/merge"`, `"lodash-es/merge"`, "not a module of lodash"},
		{"package as subpath", `"lodash/merge"`, `"lodash"`, "not a module of lodash"},
		{"subpath that goes up", `"lodash/merge"`, `"lodash/../merge"`, "not a module of lodash"},
		{"subpath with extension", `"lodash/merge"`, `"lodash/merge.js"`, "file extension"},
		{"repeated subpath", `["lodash/merge"]`, `["lodash/merge","lodash/merge"]`, "duplicate subpath"},
		{"condition that is prose", `some-option`, `Only with some option`, "malformed condition"},
		{"no sources", `["https://example.com/a"]`, `[]`, "no sources"},
		{"http source", `https://`, `http://`, "not a plain https URL"},
		{"source without host", `https://example.com/a`, `https:///a`, "not a plain https URL"},
		{"source that does not parse", `https://example.com/a`, `https://exa mple.com`, "malformed source"},
		{"repeated source", `["https://example.com/a"]`, `["https://example.com/a","https://example.com/a"]`, "duplicate source"},
		{"no date", `2026-12-21`, ``, "malformed review date"},
		{"date in another format", `2026-12-21`, `21/12/2026`, "malformed review date"},
		{"impossible date", `2026-12-21`, `2026-02-30`, "malformed review date"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry := strings.Replace(validEntry, tt.old, tt.new, 1)
			if entry == validEntry {
				t.Fatalf("%q is not in the valid entry", tt.old)
			}
			c, err := Parse([]byte("[" + entry + "]"))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want one with %q", err, tt.want)
			}
			if c != nil {
				t.Error("a rejected catalog was returned")
			}
		})
	}
}

func TestParseRejectsDocument(t *testing.T) {
	sameCVE := strings.Replace(validEntry, "GHSA-4xc9-xhrj-v574", "GHSA-jf85-cpcp-j695", 1)
	tests := []struct{ name, data, want string }{
		{"empty input", ``, "decode"},
		{"no entries", `[]`, "empty"},
		{"null", `null`, "empty"},
		{"not a list", validEntry, "decode"},
		{"trailing data", `[` + validEntry + `] []`, "unexpected data"},
		{"repeated advisory", `[` + validEntry + `,` + validEntry + `]`, "duplicate GHSA"},
		{"alias of another entry", `[` + validEntry + `,` + sameCVE + `]`, "duplicate CVE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse([]byte(tt.data)); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want one with %q", err, tt.want)
			}
		})
	}
}
