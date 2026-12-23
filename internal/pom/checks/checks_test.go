package checks

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	examplePath     = "testdata/example.json"
	examplePackage  = "pim-example-echo"
	exampleAdvisory = "GHSA-xxxx-xxxx-xxxx"
)

var today = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

// exampleEntry returns the example as compact JSON, without the outer list.
func exampleEntry(t testing.TB) string {
	t.Helper()
	data, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatal(err)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil || len(entries) != 1 {
		t.Fatalf("%d entries, error %v", len(entries), err)
	}
	var compact strings.Builder
	inString := false
	for i, c := range string(entries[0]) {
		if c == '"' && entries[0][i-1] != '\\' {
			inString = !inString
		}
		if inString || !strings.ContainsRune(" \n", c) {
			compact.WriteRune(c)
		}
	}
	return compact.String()
}

func example(t testing.TB) Entry {
	t.Helper()
	c, err := parse([]byte("["+exampleEntry(t)+"]"), today)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := c.Lookup("npm", examplePackage, exampleAdvisory)
	if !ok {
		t.Fatal("the example is not in its catalog")
	}
	return e
}

// Removing this test is part of approving the first entry: see README.md.
func TestEmbeddedCatalogIsEmpty(t *testing.T) {
	c, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.entries) != 0 || strings.TrimSpace(string(embedded)) != "[]" {
		t.Errorf("the embedded catalog has %d entries, want none", len(c.entries))
	}
}

func TestLookup(t *testing.T) {
	c, err := parse([]byte("["+exampleEntry(t)+"]"), today)
	if err != nil {
		t.Fatal(err)
	}
	want := example(t)
	if e, ok := c.Lookup("npm", examplePackage, "ghsa-XXXX-xxxx-xxxx"); !ok || !reflect.DeepEqual(e, want) {
		t.Errorf("Lookup = %+v, %v", e, ok)
	}
	for _, q := range [][3]string{
		{"PyPI", examplePackage, exampleAdvisory},
		{"npm", "pim-example-other", exampleAdvisory},
		{"npm", examplePackage, "GHSA-xxxx-xxxx-xxx2"},
		{"npm", examplePackage, ""},
	} {
		if e, ok := c.Lookup(q[0], q[1], q[2]); ok || !reflect.DeepEqual(e, Entry{}) {
			t.Errorf("Lookup%q = %+v, %v, want no entry", q, e, ok)
		}
	}

	e, _ := c.Lookup("npm", examplePackage, exampleAdvisory)
	e.Versions[0], e.Sources[0] = "changed", "changed"
	for _, s := range []Step{e.Control, e.Check} {
		s.Request.Headers[0].Value, s.Expect.Statuses[0] = "changed", 500
	}
	if e, _ := c.Lookup("npm", examplePackage, exampleAdvisory); !reflect.DeepEqual(e, want) {
		t.Errorf("a caller changed the catalog: %+v", e)
	}
}

func TestAppliesTo(t *testing.T) {
	e := example(t)
	for version, want := range map[string]bool{"0.0.1": true, "0.0.2": true, "0.0.3": false, "0.0": false, "": false} {
		if got := e.AppliesTo(version); got != want {
			t.Errorf("AppliesTo(%q) = %v", version, got)
		}
	}
}

func TestParseAccepts(t *testing.T) {
	entry := exampleEntry(t)
	second := strings.NewReplacer(`"example-echo"`, `"example-echo-2"`, `"`+examplePackage+`"`, `"@pim/example.echo"`,
		`"0.0.2"`, `"0.0.2-rc.1"`).Replace(entry)
	c, err := parse([]byte("["+entry+","+second+"]"), today)
	if err != nil || len(c.entries) != 2 {
		t.Fatalf("catalog = %+v, error = %v", c, err)
	}

	get := strings.Replace(entry, `"method":"POST","headers":[{"name":"Accept","value":"application/json"}],`+
		`"content_type":"application/json","body":"{\"text\":\"{{marker}}\"}"`,
		`"method":"GET","headers":[{"name":"User-Agent","value":"pim {{marker}}"}]`, 1)
	if get == entry {
		t.Fatal("the control request was not replaced")
	}
	if _, err := parse([]byte("["+get+"]"), today); err != nil {
		t.Errorf("GET with the marker in a header: %v", err)
	}
}

func TestParseRejects(t *testing.T) {
	const (
		accept  = `{"name":"Accept","value":"application/json"}`
		source  = `"https://example.com/pim-example-echo"`
		control = `"{\"text\":\"{{marker}}\"}"`
		check   = `"{\"text\":\"hello\",\"note\":\"{{marker}}\"}"`
		expect  = `{"statuses":[200],"marker":"present"}`
	)
	long := func(n int) string { return strings.Repeat("a", n) }
	list := func(n int, element func(i int) string) string {
		var all []string
		for i := range n {
			all = append(all, element(i))
		}
		return "[" + strings.Join(all, ",") + "]"
	}
	tests := []struct{ name, old, new, want string }{
		{"unknown field", `{"id"`, `{"severity":"high","id"`, "unknown field"},
		{"url", `"method"`, `"url":"https://example.com","method"`, "unknown field"},
		{"host", `"method"`, `"host":"example.com","method"`, "unknown field"},
		{"path", `"method"`, `"path":"/a","method"`, "unknown field"},
		{"route", `"method"`, `"route":"/a","method"`, "unknown field"},
		{"command", `"method"`, `"command":"a","method"`, "unknown field"},
		{"field in another case", `"harmless"`, `"Harmless"`, "unknown field"},
		{"repeated field", `{"id"`, `{"id":"other","id"`, `repeated field "id"`},
		{"repeated inner field", `"method"`, `"method":"GET","method"`, `repeated field "method"`},
		{"repeated escaped field", `{"id"`, `{"\u0069d":"other","id"`, `repeated field "id"`},
		{"null", `"npm"`, `null`, "ecosystem is empty"},
		{"wrong type", `"npm"`, `1`, "cannot unmarshal"},

		{"empty ID", `"example-echo"`, `""`, "id is empty"},
		{"missing ID", `"id":"example-echo",`, ``, "malformed ID"},
		{"ID in upper case", `"example-echo"`, `"Example-Echo"`, "malformed ID"},
		{"long ID", `"example-echo"`, `"` + long(65) + `"`, "malformed ID"},
		{"empty advisory", exampleAdvisory, ``, "advisory is empty"},
		{"missing advisory", `"advisory":"` + exampleAdvisory + `",`, ``, "malformed advisory"},
		{"malformed advisory", exampleAdvisory, `GHSA-aaaa-xxxx-xxxx`, "malformed advisory"},
		{"unsupported ecosystem", `"npm"`, `"PyPI"`, "unsupported ecosystem"},
		{"malformed package", `"package":"`, `"package":"../`, "malformed package"},
		{"long package", `"package":"`, `"package":"` + long(214), "malformed package"},
		{"no versions", `["0.0.1","0.0.2"]`, `[]`, "versions is empty"},
		{"missing versions", `"versions":["0.0.1","0.0.2"],`, ``, "versions must have"},
		{"version range", `"0.0.1"`, `"<0.0.1"`, "malformed version"},
		{"long version", `"0.0.1"`, `"0.0.1-` + long(64) + `"`, "malformed version"},
		{"repeated version", `"0.0.2"`, `"0.0.1"`, "duplicate version"},
		{"too many versions", `["0.0.1","0.0.2"]`, list(201, func(i int) string { return `"0.0.` + strconv.Itoa(i) + `"` }), "versions must have"},

		{"method", `"POST"`, `"PUT"`, "method must be"},
		{"missing method", `"method":"POST",`, ``, "method must be"},
		{"GET with body", `"POST"`, `"GET"`, "no content type or body"},
		{"no headers", `[` + accept + `]`, `[]`, "headers is empty"},
		{"header not allowed", `"Accept"`, `"Host"`, "not allowed"},
		{"header in another case", `"Accept"`, `"accept"`, "not allowed"},
		{"repeated header", accept, accept + `,` + accept, "duplicate header"},
		{"missing header value", accept, `{"name":"Accept"}`, "empty text"},
		{"header with a line break", `"value":"application/json"`, `"value":"a\r\nHost: b"`, "one line"},
		{"header not in ASCII", `"value":"application/json"`, `"value":"\u00f1"`, "only ASCII"},
		{"long header", `"value":"application/json"`, `"value":"` + long(257) + `"`, "longer than"},
		{"content type not allowed", `"content_type":"application/json"`, `"content_type":"text/html"`, "content type"},
		{"missing content type", `"content_type":"application/json",`, ``, "content type"},
		{"empty body", control, `""`, "body is empty"},
		{"missing body", `,"body":` + control, ``, "body must have"},
		{"long body", control, `"{{marker}}` + long(4<<10) + `"`, "body must have"},
		{"hidden character in body", control, `"{{marker}}\u202e"`, "cannot see"},
		{"broken escape in body", control, `"{{marker}}\ud800"`, "cannot see"},
		{"two markers", control, `"{{marker}}{{marker}}"`, "more than one marker"},
		{"other placeholder", control, `"{{marker}}{{host}}"`, "unknown placeholder"},

		{"no statuses", `[200]`, `[]`, "statuses is empty"},
		{"missing statuses", `"statuses":[200],`, ``, "statuses must have"},
		{"low status", `[200]`, `[100]`, "invalid status"},
		{"high status", `[200]`, `[600]`, "invalid status"},
		{"repeated status", `[200]`, `[200,200]`, "duplicate status"},
		{"too many statuses", `[200]`, list(9, func(i int) string { return strconv.Itoa(200 + i) }), "statuses must have"},
		{"other expectation", `"present"`, `"maybe"`, "present or absent"},
		{"missing expectation", `,"marker":"present"`, ``, "present or absent"},
		{"control without the expected marker", control, `"text"`, "does not carry"},
		{"check without the marker", check + `},"expect":` + expect, `"text"},"expect":{"statuses":[200],"marker":"absent"}`, "does not carry the marker"},
		{"same requests", check, control, "same request"},
		{"proof without the marker", expect, `{"statuses":[200],"marker":"absent"}`, "proves_reached requires"},
		{"missing proves_reached", `"proves_reached":true,`, ``, "proves_reached is missing"},

		{"empty explanation", `"harmless":"`, `"harmless":"","x":"`, "harmless is empty"},
		{"missing explanation", `"harmless":"The package does not exist. The request only asks for a short text to be returned as it was sent.",`, ``, "harmless: empty text"},
		{"blank explanation", `"harmless":"The package does not exist. The request only asks for a short text to be returned as it was sent."`, `"harmless":"  "`, "harmless: empty text"},
		{"long explanation", `"harmless":"`, `"harmless":"` + long(1000), "harmless: longer"},
		{"no sources", `[` + source + `]`, `[]`, "sources is empty"},
		{"missing sources", `"sources":[` + source + `],`, ``, "sources must have"},
		{"http source", `https://`, `http://`, "plain https URL"},
		{"source without host", `https://example.com/`, `https:///`, "plain https URL"},
		{"source with a user", `https://`, `https://a@`, "plain https URL"},
		{"long source", source, `"https://example.com/` + long(500) + `"`, "source: longer"},
		{"repeated source", source, source + `,` + source, "duplicate source"},
		{"too many sources", `[` + source + `]`, list(11, func(i int) string { return `"https://example.com/` + strconv.Itoa(i) + `"` }), "sources must have"},
		{"empty reviewer", `"Example Reviewer"`, `""`, "reviewed_by is empty"},
		{"missing reviewer", `"reviewed_by":"Example Reviewer",`, ``, "reviewed_by: empty text"},
		{"blank reviewer", `"Example Reviewer"`, `" "`, "reviewed_by: empty text"},
		{"long reviewer", `"Example Reviewer"`, `"` + long(101) + `"`, "reviewed_by: longer"},
		{"empty date", `"2026-12-21"`, `""`, "reviewed is empty"},
		{"missing date", `,"reviewed":"2026-12-21"`, ``, "malformed review date"},
		{"date in another format", `2026-12-21`, `21/12/2026`, "malformed review date"},
		{"impossible date", `2026-12-21`, `2026-02-30`, "malformed review date"},
		{"future date", `2026-12-21`, `2026-12-22`, "in the future"},
	}
	valid := exampleEntry(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry := strings.Replace(valid, tt.old, tt.new, 1)
			if entry == valid {
				t.Fatalf("%q is not in the valid entry", tt.old)
			}
			c, err := parse([]byte("["+entry+"]"), today)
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
	entry := exampleEntry(t)
	otherID := strings.Replace(entry, `"example-echo"`, `"example-echo-2"`, 1)
	otherPackage := strings.Replace(entry, `"`+examplePackage+`"`, `"pim-example-other"`, 1)
	bothAbsent := strings.NewReplacer(`"present"`, `"absent"`, `"proves_reached":true`, `"proves_reached":false`).Replace(entry)
	tests := []struct{ name, data, want string }{
		{"empty input", ``, "decode"},
		{"null", `null`, "empty"},
		{"not a list", entry, "cannot unmarshal"},
		{"empty entry", `[{}]`, "empty"},
		{"cut", `[` + entry, "decode"},
		{"trailing data", `[] []`, "unexpected data"},
		{"invalid UTF-8", "[\"\xff\"]", "invalid UTF-8"},
		{"too large", `[]` + strings.Repeat(" ", maxCatalog), "larger than"},
		{"too deep", strings.Repeat("[", 100), "nested"},
		{"repeated ID", `[` + entry + `,` + otherPackage + `]`, "duplicate ID"},
		{"repeated advisory and package", `[` + entry + `,` + otherID + `]`, "duplicate GHSA"},
		{"no marker expected at all", `[` + bothAbsent + `]`, "both expect no marker"},
		{"one bad entry among good ones", `[` + entry + `,{"id":"other"}]`, "entry 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := parse([]byte(tt.data), today)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want one with %q", err, tt.want)
			}
			if c != nil {
				t.Error("a rejected catalog was returned")
			}
		})
	}
}

func TestFill(t *testing.T) {
	markers, err := NewMarkers()
	if err != nil {
		t.Fatal(err)
	}
	marker := markers.Control
	if other, err := NewMarkers(); err != nil || markers.Check == marker || other.Control == marker || other.Check == markers.Check {
		t.Errorf("markers = %+v and %+v, %v", markers, other, err)
	}
	r := Request{Method: "POST", Headers: []Header{{"User-Agent", "a " + Placeholder}}, Body: "b " + Placeholder}
	got, err := r.Fill(marker)
	if err != nil || got.Headers[0].Value != "a "+marker || got.Body != "b "+marker {
		t.Errorf("Fill = %+v, %v", got, err)
	}
	if r.Headers[0].Value != "a "+Placeholder || r.Body != "b "+Placeholder {
		t.Errorf("Fill changed the original: %+v", r)
	}
	for _, bad := range []string{"", "pim", marker + "0", marker + "\n", strings.ToUpper(marker), Placeholder} {
		if got, err := r.Fill(bad); err == nil || !reflect.DeepEqual(got, Request{}) {
			t.Errorf("Fill(%q) = %+v, %v, want an error", bad, got, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	entry := exampleEntry(f)
	for _, seed := range []string{``, `null`, `[]`, `[{}]`, `[[[`, `[{"id":`, `[` + entry + `]`, `[` + entry + `,` + entry + `]`} {
		f.Add([]byte(seed))
	}
	markers := Markers{Control: "pim" + strings.Repeat("0", 32), Check: "pim" + strings.Repeat("1", 32)}
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := parse(data, today)
		if (c == nil) == (err == nil) {
			t.Fatalf("catalog = %v, error = %v", c, err)
		}
		if err != nil {
			return
		}
		for _, e := range c.entries {
			if _, err := e.Check.Request.Fill(markers.Check); err != nil {
				t.Error(err)
			}
			v := Decide(e, markers, &Response{Status: 200}, &Response{Status: 200})
			if err := v.Validate(); err != nil || v.Check != e.ID {
				t.Errorf("Decide = %+v, %v", v, err)
			}
		}
	})
}

// The package can neither send, run nor open anything, and no other code can
// give it a catalog.
func TestNoWayOut(t *testing.T) {
	const self = "github.com/Miguel7293/PiM/internal/pom/checks"
	allowed := []string{
		"bytes", "crypto/rand", "embed", "encoding/hex", "encoding/json", "errors", "fmt", "io", "net/url", "reflect",
		"regexp", "slices", "strings", "sync", "time", "unicode", "unicode/utf8", "github.com/Miguel7293/PiM/internal/findings",
	}
	root := filepath.Join("..", "..", "..")
	own := 0
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
			if err != nil {
				return err
			}
			inside := filepath.ToSlash(filepath.Dir(p)) == "../../../internal/pom/checks"
			if inside {
				own++
			}
			for _, i := range file.Imports {
				imported, err := strconv.Unquote(i.Path.Value)
				if err != nil {
					return err
				}
				if inside && !slices.Contains(allowed, imported) {
					t.Errorf("%s imports %s", p, imported)
				}
				if imported != self {
					continue
				}
				name := "checks"
				if i.Name != nil {
					name = i.Name.Name
				}
				if name == "." {
					t.Errorf("%s imports the catalog without a name", p)
				}
				ast.Inspect(file, func(n ast.Node) bool {
					if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Parse" {
						if x, ok := sel.X.(*ast.Ident); ok && x.Name == name {
							t.Errorf("%s loads another catalog", p)
						}
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if own == 0 {
		t.Error("the files of the package were not found, so this test proves nothing")
	}
}
