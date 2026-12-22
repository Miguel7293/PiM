package sourcescan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func search(t *testing.T, dir string, names ...string) Result {
	t.Helper()
	res, err := Search(context.Background(), openRoot(t, dir), Limits{}, func([]string) []string { return names })
	if err != nil {
		t.Fatal(err)
	}
	requireStorable(t, res)
	return res
}

func mentions(res Result) []string {
	var out []string
	for _, m := range res.Mentions {
		s := fmt.Sprintf("%s %s x%d", m.File, m.Name, m.Count)
		if m.Test {
			s += " test"
		}
		out = append(out, s)
	}
	return out
}

func TestMatcher(t *testing.T) {
	m := newMatcher([]string{"hbs", "lodash", "lodash.merge", "@babel/core", "socket.io", "@", "", "hbs"})
	for text, want := range map[string]string{
		`app.set("view engine", "hbs")`:                      "map[hbs:1]",
		"lodash lodash/get":                                  "map[lodash:2]",
		"lodash-es my-lodash _lodash lodash2 $lodash Lodash": "map[]",
		"'lodash.merge'":                                     "map[lodash:1 lodash.merge:1]",
		"lodash.mergeWith":                                   "map[lodash:1]",
		"@babel/core/lib":                                    "map[@babel/core:1]",
		"@babel/core-js":                                     "map[]",
		`"a\nlodash"`:                                        "map[lodash:1]",
		`node_modules\hbs\x`:                                 "map[hbs:1]",
		"socket.io":                                          "map[socket.io:1]",
		"socket.i":                                           "map[]",
		"@hbs @":                                             "map[hbs:1]",
		"élodash":                                            "map[lodash:1]",
	} {
		if got := fmt.Sprint(m.count(context.Background(), []byte(text))); got != want {
			t.Errorf("%s: got %s, want %s", text, got, want)
		}
	}
}

func TestSearch(t *testing.T) {
	dir := write(t, map[string]string{
		"package.json": `{"name":"hbs","dependencies":{"hbs":"1","ms":"2"},"overrides":{"ms":"3"},` +
			`"scripts":{"start":"node -r dotenv x"}}`,
		"package-lock.json":       `"ms"`,
		".babelrc":                `{"plugins":["ms"]}`,
		".eslintrc":               "plugins: [dotenv]",
		"a.js":                    "// hbs\nrequire('ms')",
		"bad.js":                  "ms ms (",
		"a.test.js":               "'ms'",
		"notes.txt":               "ms",
		"config/x.json":           `"ms"`,
		"views/index.mustache":    "",
		"packages/b/package.json": `{}`,
		"packages/b/.swcrc":       `ms`,
	})
	res := search(t, dir, "hbs", "ms", "dotenv", "mustache")
	requireEqual(t, "mentions", mentions(res), []string{
		".babelrc ms x1", ".eslintrc dotenv x1", "a.js hbs x1", "a.js ms x1", "a.test.js ms x1 test", "bad.js ms x2",
		"package.json dotenv x1", "packages/b/.swcrc ms x1", "views/index.mustache mustache x0",
	})
	requireEqual(t, "package folders", res.PackageDirs, []string{".", "packages/b"})
	requireEqual(t, "product files", res.ProductFiles, 1)
	requireEqual(t, "gaps", gaps(res), []string{"bad.js:0 syntax_error"})

	plain := scan(t, dir, Limits{})
	requireEqual(t, "mentions without names", mentions(plain), nil)
	requireEqual(t, "totals", plain.Totals, res.Totals)
}

func TestSearchReportsUnreadConfig(t *testing.T) {
	dir := write(t, map[string]string{
		"package.json": "[]",
		"big.json":     strings.Repeat(" ", maxConfigBytes+1),
		"utf16.yml":    "\xff\xfea\x00",
		"a.js":         "",
	})
	want := []string{"big.json:0 file_too_large", "package.json:0 parse_failed", "utf16.yml:0 unsupported_encoding"}
	if err := os.Symlink("a.js", filepath.Join(dir, ".babelrc")); err == nil {
		want = append([]string{".babelrc:0 link_not_followed"}, want...)
	}
	requireEqual(t, "gaps", gaps(search(t, dir, "ms")), want)
}

func TestHTMLThatOnlyLoadsCode(t *testing.T) {
	for html, ok := range map[string]bool{
		`<script src="a.js"></script>`:                               true,
		`<SCRIPT type="module" defer SRC='./src/b.ts'> </SCRIPT>`:    true,
		`<script src=/a.js></script><script src="/lib.js"></script>`: true,
		`<script src="a.js">x()</script>`:                            false,
		`<script src="a.js"></script><script>x()</script>`:           false,
		`<script src="missing.js"></script>`:                         false,
		`<script src="node_modules/x/x.js"></script>`:                false,
		`<script src="dist/out.js"></script>`:                        false,
		`<script src="https://cdn.example/a.js"></script>`:           false,
		`<script src="//cdn.example/a.js"></script>`:                 false,
		`<script src="../a.js"></script>`:                            false,
		`<script src="a.js" onload="x()"></script>`:                  false,
		`<script src="a.js" src="b.js"></script>`:                    false,
		`<script type="importmap" src="a.js"></script>`:              false,
		`<script src="a.js"/>`:                                       false,
		`<script src="a.js">`:                                        false,
		`<script src="%PUBLIC_URL%/a.js"></script>`:                  false,
		`<ſcript src="a.js"></script><script>x()</script>`:           false,
		`<script></script>`:                                          false,
		`<base href="/x/"><script src="a.js"></script>`:              false,
		`<svg><script href="a.js"></script></svg>`:                   false,
	} {
		res := scan(t, write(t, map[string]string{
			"package.json": "{}", "index.html": html, "a.js": "", "src/b.ts": "", "public/lib.js": "", "dist/out.js": "",
		}), Limits{})
		if got := len(res.Gaps) == 0; got != ok {
			t.Errorf("%s: gaps %v", html, gaps(res))
		}
	}
}
