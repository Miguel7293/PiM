package sourcescan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/jsimports"
)

func openRoot(t testing.TB, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

func scan(t *testing.T, dir string, limits Limits) Result {
	t.Helper()
	res, err := Scan(context.Background(), openRoot(t, dir), limits)
	if err != nil {
		t.Fatal(err)
	}
	requireStorable(t, res)
	return res
}

// requireStorable checks that findings accepts every place and reason.
func requireStorable(t *testing.T, res Result) {
	t.Helper()
	for _, u := range res.Usages {
		usage := findings.Usage{State: findings.PackageUsed, Locations: []findings.UsageLocation{{File: u.File, Line: u.Line}}}
		if err := usage.Validate(); err != nil {
			t.Errorf("usage in %q: %v", u.File, err)
		}
	}
	for _, g := range res.Gaps {
		usage := findings.Usage{State: findings.PackageUsed, Reason: g.Reason, Locations: []findings.UsageLocation{{File: g.File, Line: max(g.Line, 1)}}}
		if err := usage.Validate(); err != nil {
			t.Errorf("gap %q in %q: %v", g.Reason, g.File, err)
		}
	}
}

// write creates a project from file names and contents.
func write(t testing.TB, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func usages(res Result) []string {
	var out []string
	for _, u := range res.Usages {
		s := fmt.Sprintf("%s:%d %s [%s]", u.File, u.Line, u.Specifier, u.PackageDir)
		if u.Test {
			s += " test"
		}
		out = append(out, s)
	}
	return out
}

func gaps(res Result) []string {
	var out []string
	for _, g := range res.Gaps {
		out = append(out, fmt.Sprintf("%s:%d %s", g.File, g.Line, g.Reason))
	}
	return out
}

func requireEqual[T any](t *testing.T, what string, got, want T) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s:\n got %q\nwant %q", what, fmt.Sprint(got), fmt.Sprint(want))
	}
}

func TestProjects(t *testing.T) {
	for _, c := range []struct {
		dir     string
		usages  []string
		gaps    []string
		skipped []string
		totals  Totals
	}{
		{
			dir: "js",
			usages: []string{
				"index.js:2 lodash/merge [.]",
				"lib/old.cjs:1 ./index.js [.]",
				"lib/read.mjs:1 js-yaml [.]",
				"lib/read.test.js:1 vitest [.] test",
				"lib/view.jsx:1 react [.]",
			},
			gaps:    []string{"index.html:0 html_script", "index.js:4 dynamic_require"},
			skipped: []string{"dist"},
			totals:  Totals{Analyzed: 5, Skipped: 1, WithGaps: 2},
		},
		{
			dir: "ts",
			usages: []string{
				"src/a.ts:1 express [.]",
				"src/a.ts:2 qs [.]",
				"src/b.tsx:1 react [.]",
				"src/c.mts:1 semver [.]",
				"src/d.cts:1 fs [.]",
			},
			totals: Totals{Analyzed: 4, Skipped: 3},
		},
		{
			dir: "monorepo",
			usages: []string{
				"packages/a/src/deep/a.ts:1 dep-a [packages/a]",
				"packages/a/src/test/page.ts:1 product-a [packages/a]",
				"packages/a/test/a.ts:1 test-a [packages/a] test",
				"packages/b/index.js:1 dep-b [packages/b]",
				"scripts/loose.js:1 loose [.]",
				"tool.js:1 root-dep [.]",
			},
			totals: Totals{Analyzed: 6},
		},
		{
			dir: "distonly",
			usages: []string{
				"dist/build/more.js:1 nested [.]",
				"dist/index.js:1 left-pad [.]",
			},
			totals: Totals{Analyzed: 2},
		},
		{
			dir:    "vue",
			usages: []string{"src/main.js:1 vue [.]", "src/main.js:2 ./App.vue [.]"},
			gaps: []string{
				"src/App.vue:0 unsupported_file_type",
				"src/Old.svelte:0 unsupported_file_type",
				"src/Page.astro:0 unsupported_file_type",
			},
			totals: Totals{Analyzed: 1, WithGaps: 3},
		},
		{
			dir:    "broken",
			usages: []string{"good.js:1 good []"},
			gaps:   []string{"bad.js:0 syntax_error"},
			totals: Totals{Analyzed: 1, WithGaps: 1},
		},
	} {
		t.Run(c.dir, func(t *testing.T) {
			res := scan(t, filepath.Join("testdata", c.dir), Limits{})
			requireEqual(t, "usages", usages(res), c.usages)
			requireEqual(t, "gaps", gaps(res), c.gaps)
			requireEqual(t, "skipped folders", res.SkippedDirs, c.skipped)
			requireEqual(t, "totals", res.Totals, c.totals)
			if strings.Contains(fmt.Sprintf("%+v", res), "hunter2") {
				t.Error("the result has source code")
			}
		})
	}
}

func TestIgnoredDirs(t *testing.T) {
	res := scan(t, write(t, map[string]string{
		"node_modules/x/index.js":       "require('a')",
		"src/node_modules/x/index.js":   "require('b')",
		".git/hooks/x.js":               "require('c')",
		"bower_components/x/index.js":   "require('d')",
		"dist/node_modules/x/bundle.js": "require('e')",
	}), Limits{})
	requireEqual(t, "result", res, Result{})
}

func TestOutputDirs(t *testing.T) {
	res := scan(t, write(t, map[string]string{
		"packages/a/dist/a.js":  "require('a')",
		"packages/a/build/b.js": "require('b')",
		".next/c.js":            "require('c')",
		"src/d.ts":              "import 'd'",
	}), Limits{})
	requireEqual(t, "usages", usages(res), []string{"src/d.ts:1 d []"})
	requireEqual(t, "skipped", res.SkippedDirs, []string{".next", "packages/a/build", "packages/a/dist"})

	// Neither declarations nor formats that are not analysed count as code.
	res = scan(t, write(t, map[string]string{
		"index.d.ts": "", "App.vue": "", "dist/a.js": "require('a')",
	}), Limits{})
	requireEqual(t, "usages", usages(res), []string{"dist/a.js:1 a []"})
	requireEqual(t, "skipped", res.SkippedDirs, nil)
}

func TestKindOf(t *testing.T) {
	for name, want := range map[string]fileKind{
		"a.js": codeFile, "A.JS": codeFile, "a.min.js": codeFile, "d.ts": codeFile, "a.tsx": codeFile,
		"a.d.ts": declarationFile, "a.d.mts": declarationFile, "a.D.CTS": declarationFile, "a.d.js": codeFile,
		"a.json": otherFile, "js": noExtension, ".env": noExtension, ".env.local": otherFile,
		"a.HTM": htmlFile, "a.hbs": templateFile, "a.handlebars": templateFile, "a.Vue": unsupportedFile,
		"a.es6": unsupportedFile, "a.es": unsupportedFile, "a.jsm": unsupportedFile, "a.ejs": unsupportedFile,
		"a.pug": unsupportedFile, "a.marko": unsupportedFile, "a.litcoffee": unsupportedFile,
		"a.ls": unsupportedFile, "a.iced": unsupportedFile,
	} {
		if got := kindOf(name); got != want {
			t.Errorf("kindOf(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestClassifiesTests(t *testing.T) {
	want := map[string]bool{
		"a.test.js":                    true,
		"src/a.spec.tsx":               true,
		"src/deep/__tests__/x/a.js":    true,
		"test/a.js":                    true,
		"tests/fixtures/app/src/a.js":  true,
		"e2e/a.ts":                     true,
		"cypress/a.ts":                 true,
		"pkg/e2e/a.ts":                 true,
		"src/test/a.js":                false,
		"src/tests.js":                 false,
		"testing/a.js":                 false,
		"Test/a.js":                    false,
		"src/latest.js":                false,
		"src/test.js":                  false,
		"src/api.spec.generated.ts":    false,
		"src/contest/a.js":             false,
		"packages/cypress/src/main.js": false,
	}
	files := map[string]string{"pkg/package.json": "{}", "package.json": "{}"}
	for name := range want {
		if name == "Test/a.js" && runtime.GOOS != "linux" {
			delete(want, name) // the same folder as test/
			continue
		}
		files[name] = "import 'x'"
	}
	got := map[string]bool{}
	for _, u := range scan(t, write(t, files), Limits{}).Usages {
		got[u.File] = u.Test
	}
	requireEqual(t, "tests", got, want)
}

func TestFileLimits(t *testing.T) {
	dir := write(t, map[string]string{
		"a.js":   "import 'a'",
		"b.js":   "import 'b' // " + strings.Repeat("x", 100),
		"c/c.js": "import 'c'",
		"d/d.js": "import 'd'",
	})
	for _, c := range []struct {
		name   string
		limits Limits
		usages []string
		gaps   []string
	}{
		{"file size", Limits{MaxFileBytes: 50}, []string{"a.js:1 a []", "c/c.js:1 c []", "d/d.js:1 d []"}, []string{"b.js:0 file_too_large"}},
		{"files", Limits{MaxFiles: 2}, []string{"a.js:1 a []", "b.js:1 b []"}, []string{"c/c.js:0 too_many_files"}},
		{"total size", Limits{MaxTotalBytes: 25}, []string{"a.js:1 a []", "c/c.js:1 c []"}, []string{"b.js:0 too_many_bytes", "d/d.js:0 too_many_bytes"}},
		{"entries", Limits{MaxEntries: 4}, []string{"a.js:1 a []", "b.js:1 b []"}, []string{"c:0 too_many_entries"}},
		{"entries of the root", Limits{MaxEntries: 3}, nil, []string{".:0 too_many_entries"}},
		{"exact", Limits{MaxFiles: 4, MaxEntries: 6, MaxDepth: 1, MaxTotalBytes: 144}, []string{"a.js:1 a []", "b.js:1 b []", "c/c.js:1 c []", "d/d.js:1 d []"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := scan(t, dir, c.limits)
			requireEqual(t, "usages", usages(res), c.usages)
			requireEqual(t, "gaps", gaps(res), c.gaps)
		})
	}
}

func TestLargeFiles(t *testing.T) {
	pad := strings.Repeat("// padding\n", largeFile/10)
	files := map[string]string{"huge.js": strings.Repeat(" ", jsimports.MaxSize+1)}
	for i := range 5 {
		files[fmt.Sprintf("large%d.js", i)] = pad + "import 'x'"
	}
	// A limit over what the parser takes is lowered.
	res := scan(t, write(t, files), Limits{MaxFileBytes: 1 << 40})
	requireEqual(t, "gaps", gaps(res), []string{"huge.js:0 file_too_large"})
	requireEqual(t, "totals", res.Totals, Totals{Analyzed: 5, WithGaps: 1})
}

func TestDepthLimit(t *testing.T) {
	res := scan(t, write(t, map[string]string{"a/a.js": "import 'a'", "a/b/c/x.js": "import 'b'"}), Limits{MaxDepth: 1})
	requireEqual(t, "usages", usages(res), []string{"a/a.js:1 a []"})
	requireEqual(t, "gaps", gaps(res), []string{"a/b:0 folder_too_deep"})
}

func TestTimeouts(t *testing.T) {
	// Contexts that expire at once: a tiny timeout may still let a file finish.
	root := openRoot(t, filepath.Join("testdata", "broken"))
	expired, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	limits := Limits{}.withDefaults()

	w := &walker{ctx: expired, root: root, limits: limits}
	w.walk()
	requireEqual(t, "gaps", gaps(Result{Gaps: w.gaps}), []string{".:0 scan_timeout"})

	w = &walker{ctx: context.Background(), root: root, limits: limits}
	w.walk()
	// Files already listed when the time ends are named.
	requireEqual(t, "after the scan time", (&analyzer{root: root, limits: limits}).all(expired, w.files),
		[]outcome{failed(ScanTimeout), failed(ScanTimeout)})

	limits.FileTimeout = 0
	requireEqual(t, "after the file time", (&analyzer{root: root, limits: limits}).all(context.Background(), w.files),
		[]outcome{failed(FileTimeout), failed(FileTimeout)})
}

func TestScanTimeoutIsNotAnError(t *testing.T) {
	res := scan(t, write(t, map[string]string{
		"slow.js": strings.Repeat("a(b,{c:[1]});", jsimports.MaxSize/13),
	}), Limits{Timeout: 50 * time.Millisecond})
	if len(res.Gaps) == 0 || res.Gaps[0].Reason != ScanTimeout || res.Totals.Analyzed != 0 {
		t.Errorf("gaps = %v, totals = %+v", gaps(res), res.Totals)
	}
}

func TestSlowFileDoesNotStopOthers(t *testing.T) {
	res := scan(t, write(t, map[string]string{
		"slow.js": strings.Repeat("a(b,{c:[1]});", jsimports.MaxSize/13),
		"z.js":    "import 'z'",
	}), Limits{FileTimeout: 100 * time.Millisecond})
	if !slices.Contains(gaps(res), "slow.js:0 file_timeout") {
		t.Errorf("gaps = %v", gaps(res))
	}
	if len(res.Usages)+len(res.Gaps) != 2 {
		t.Errorf("a file is missing: %v %v", usages(res), gaps(res))
	}
}

func TestCancel(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	for want, ctx := range map[error]context.Context{context.Canceled: cancelled, context.DeadlineExceeded: expired} {
		res, err := Scan(ctx, openRoot(t, "testdata/js"), Limits{})
		if !errors.Is(err, want) {
			t.Errorf("err = %v, want %v", err, want)
		}
		requireEqual(t, "result", res, Result{})
	}
}

func TestSameResultEveryTime(t *testing.T) {
	want := scan(t, "testdata", Limits{Workers: 1})
	if len(want.Usages) == 0 || len(want.Gaps) == 0 {
		t.Fatal("nothing to compare")
	}
	for i := range 10 {
		requireEqual(t, "result", scan(t, "testdata", Limits{Workers: i + 1}), want)
	}
}

func TestHTML(t *testing.T) {
	res := scan(t, write(t, map[string]string{
		"a.html": "<p>script</p>",
		"b.htm":  "<ScRiPt>x()</script>",
		"c.html": "\xff\xfe<\x00s\x00c\x00r\x00i\x00p\x00t\x00",
	}), Limits{})
	requireEqual(t, "gaps", gaps(res), []string{"b.htm:0 html_script", "c.html:0 unsupported_encoding"})
	requireEqual(t, "totals", res.Totals, Totals{Skipped: 1, WithGaps: 2})
}

func TestScriptsWithoutExtension(t *testing.T) {
	dir := write(t, map[string]string{
		"package.json":     "{}",
		"bin/cli":          "#!/usr/bin/env node\nrequire('lodash')\n",
		"bin/crlf":         "#!/usr/bin/env node\r\nrequire('crlf')\r\n",
		"bin/typed":        "#!/usr/bin/env -S npx tsx\nimport a from 'typed'; const b: number = a;\n",
		"bin/bad":          "#!/usr/bin/node\nconst = 1\n",
		"bin/shell":        "#!/bin/sh\necho \"require('no')\"\n",
		"bin/long":         "#!" + strings.Repeat("x", maxShebang),
		"LICENSE":          "require('no')",
		"empty":            "",
		".hook":            "#!/usr/bin/env node\nrequire('hook')\n",
		"test/run":         "#!/usr/bin/env node\nrequire('in-test')\n",
		"dist/index.js":    "require('no')",
		"node_modules/cli": "#!/usr/bin/env node\nrequire('no')\n",
	})
	res := scan(t, dir, Limits{})
	requireEqual(t, "usages", usages(res), []string{
		".hook:2 hook [.]", "bin/cli:2 lodash [.]", "bin/crlf:2 crlf [.]", "bin/typed:2 typed [.]", "test/run:2 in-test [.] test"})
	requireEqual(t, "gaps", gaps(res), []string{"bin/bad:0 syntax_error", "bin/long:0 unsupported_file_type"})
	requireEqual(t, "skipped", res.SkippedDirs, []string{"dist"})
	requireEqual(t, "totals", res.Totals, Totals{Analyzed: 5, WithGaps: 2})

	// Scripts count against the limits; other files without extension do not.
	dir = write(t, map[string]string{
		"LICENSE": "just text", "a": "#!/usr/bin/env node\nrequire('a')", "b": "#!/usr/bin/env node\nrequire('b')"})
	res = scan(t, dir, Limits{MaxFiles: 1})
	requireEqual(t, "usages", usages(res), []string{"a:2 a []"})
	requireEqual(t, "gaps", gaps(res), []string{"b:0 too_many_files"})
	res = scan(t, dir, Limits{MaxFileBytes: 10})
	requireEqual(t, "gaps", gaps(res), []string{"a:0 file_too_large", "b:0 file_too_large"})
}

func TestShebangLanguage(t *testing.T) {
	for command, want := range map[string]string{
		"/usr/bin/env node":                        ".js",
		" /usr/local/bin/node --harmony":           ".js",
		"/usr/bin/env -S node --no-warnings":       ".js",
		"/usr/bin/env -Snode --no-warnings":        ".js",
		"/usr/bin/env -S 'node' -r dotenv/config":  ".js",
		"/usr/bin/env NODE_ENV=production node":    ".js",
		"/usr/bin/nodejs":                          ".js",
		"/usr/bin/node22":                          ".js",
		`C:\nodejs\node.exe`:                       ".js",
		"/usr/bin/env bun":                         ".js",
		"/usr/bin/env tsx":                         ".ts",
		"/usr/bin/env ts-node":                     ".ts",
		"/usr/bin/env -S npx -y tsx@4":             ".ts",
		"/usr/bin/env -S node --import=tsx":        ".ts",
		"/usr/bin/env -S node -r ts-node/register": ".ts",
		"/usr/bin/env -S deno run --allow-net":     ".ts",
		"/bin/sh":                                  "",
		"/usr/bin/env python3":                     "",
		"/opt/node/bin/python":                     "",
		"/usr/bin/env nodemon-like":                "",
		"":                                         "",
	} {
		if got := shebangLanguage(command); got != want {
			t.Errorf("shebangLanguage(%q) = %q, want %q", command, got, want)
		}
	}
}

func TestTemplatesAndOtherLanguages(t *testing.T) {
	files := map[string]string{
		"plain.hbs":         "<p>{{name}}</p>",
		"script.hbs":        "<script>require('x')</script>",
		"script.handlebars": "<SCRIPT src='x'></SCRIPT>",
	}
	want := []string{"script.handlebars:0 unsupported_file_type", "script.hbs:0 unsupported_file_type"}
	for _, ext := range []string{"es6", "es", "jsm", "ejs", "pug", "marko", "litcoffee", "ls", "iced"} {
		files["a."+ext] = "p text"
		want = append(want, "a."+ext+":0 unsupported_file_type")
	}
	slices.Sort(want)
	res := scan(t, write(t, files), Limits{})
	got := gaps(res)
	slices.Sort(got) // "a.es:0" and "a.es6:0" sort differently from their files
	requireEqual(t, "gaps", got, want)
	requireEqual(t, "totals", res.Totals, Totals{Skipped: 1, WithGaps: len(want)})
}

// This is a documented limit: callers have to look at the scripts themselves.
func TestPackageScriptsAreNotAnalyzed(t *testing.T) {
	res := scan(t, write(t, map[string]string{
		"package.json": `{"scripts":{"a":"node -e \"require('lodash')\"","b":"node -r some-package x"}}`,
	}), Limits{})
	requireEqual(t, "result", res, Result{PackageDirs: []string{"."}})
}

func TestConvertDropsEmbeddedText(t *testing.T) {
	long := strings.Repeat("s", maxNameLength+1)
	res := scan(t, write(t, map[string]string{"a.js": "import 'data:text/javascript,hunter2'\n" +
		"import '" + long + "'\n" +
		"import * as m from 'm'; m.ok; m['" + long + "']\n"}), Limits{})
	requireEqual(t, "gaps", gaps(res), []string{"a.js:1 embedded_module", "a.js:2 specifier_too_long"})
	if len(res.Usages) != 1 {
		t.Fatalf("usages = %d, want 1", len(res.Usages))
	}
	if u := res.Usages[0]; !u.WholeUse || len(u.Members) != 1 || u.Members[0].Name != "ok" {
		t.Errorf("whole use %v, %d members", u.WholeUse, len(u.Members))
	}
}

// Every reason of jsimports must turn into a valid code.
func TestIncompleteReasons(t *testing.T) {
	kinds := []jsimports.ReasonKind{jsimports.DynamicRequire, jsimports.DynamicImport, jsimports.RequireEscapes,
		jsimports.AMDDefine, jsimports.CodeEval, jsimports.FileLoad}
	var in jsimports.Result
	for i, k := range kinds {
		in.Incomplete = append(in.Incomplete, jsimports.Reason{Kind: k, Line: i + 1})
	}
	var res Result
	for _, g := range convert(in).gaps {
		res.Gaps = append(res.Gaps, Gap{Place{File: "a.js"}, g.line, g.reason})
	}
	requireStorable(t, res)
	requireEqual(t, "gaps", gaps(res), []string{"a.js:1 dynamic_require", "a.js:2 dynamic_import",
		"a.js:3 require_escapes", "a.js:4 amd_define", "a.js:5 code_eval", "a.js:6 file_load"})
}

func TestReportable(t *testing.T) {
	for _, c := range []struct {
		dir, name string
		want      bool
	}{
		{".", "a.js", true}, {".", "ñ 日本.js", true}, {"a", "c:x.js", true},
		{".", "c:x.js", false}, {"a", "a\nb.js", false}, {"a", "a\u0085.js", false},
		{"a", `a\b.js`, false}, {"a", "a\xff.js", false},
	} {
		if got := reportable(c.dir, c.name); got != c.want {
			t.Errorf("reportable(%q, %q) = %v", c.dir, c.name, got)
		}
	}
}

func TestReadNoticesChanges(t *testing.T) {
	for name, change := range map[string]func(path string) error{
		"grown": func(p string) error { return os.WriteFile(p, []byte("import 'other'"), 0o600) },
		"replaced": func(p string) error {
			// The old file is kept so that its inode is not used again.
			if err := os.Rename(p, p+".old"); err != nil {
				return err
			}
			return os.WriteFile(p, []byte("import 'b'"), 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := write(t, map[string]string{"a.js": "import 'a'"})
			root := openRoot(t, dir)
			w := &walker{ctx: context.Background(), root: root, limits: Limits{}.withDefaults()}
			w.walk()
			if err := change(filepath.Join(dir, "a.js")); err != nil {
				t.Fatal(err)
			}
			requireEqual(t, "outcome", (&analyzer{root: root, limits: w.limits}).all(w.ctx, w.files), []outcome{failed(Changed)})
		})
	}
}

// linkDir makes link point to target: a symlink, or a junction on Windows when
// symlinks need a privilege the test does not have.
func linkDir(t *testing.T, target, link string) {
	t.Helper()
	err := os.Symlink(target, link)
	if err == nil {
		return
	}
	if runtime.GOOS != "windows" {
		t.Skipf("symlink: %v", err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("mklink: %v: %s", err, out)
	}
}

func TestFolderLinks(t *testing.T) {
	outside := write(t, map[string]string{"evil.js": "import 'evil'"})
	dir := write(t, map[string]string{"src/a.js": "import 'a'"})
	linkDir(t, outside, filepath.Join(dir, "outside"))
	linkDir(t, filepath.Join(dir, "src"), filepath.Join(dir, "inside"))
	linkDir(t, outside, filepath.Join(dir, "node_modules"))
	linkDir(t, dir, filepath.Join(dir, "src", "loop"))
	res := scan(t, dir, Limits{})
	requireEqual(t, "usages", usages(res), []string{"src/a.js:1 a []"})
	requireEqual(t, "gaps", gaps(res), []string{
		"inside:0 link_not_followed", "outside:0 link_not_followed", "src/loop:0 link_not_followed"})
	requireEqual(t, "totals", res.Totals, Totals{Analyzed: 1})
}

func TestFileLinks(t *testing.T) {
	dir := write(t, map[string]string{"a.js": "import 'a'", "notes.txt": "", "cli": "just text", "types.d.ts": "",
		"script": "#!/usr/bin/env node\nrequire('s')"})
	for link, target := range map[string]string{
		"b.js":     "a.js",
		"tool":     "a.js",
		"chain":    "tool",
		"c.js":     "missing.js",
		"readme":   "notes.txt",
		"gone":     "missing",
		"b.d.ts":   "types.d.ts",
		"run":      "script",
		"license":  "cli",
		"escape":   filepath.Join("..", "x"),
		"escape.x": t.TempDir(),
	} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Skipf("symlink: %v", err)
		}
	}
	res := scan(t, dir, Limits{})
	requireEqual(t, "usages", usages(res), []string{"a.js:1 a []", "script:2 s []"})
	requireEqual(t, "gaps", gaps(res), []string{
		"b.js:0 link_not_followed", "c.js:0 link_not_followed", "chain:0 link_not_followed",
		"escape:0 link_not_followed", "escape.x:0 link_not_followed", "run:0 link_not_followed", "tool:0 link_not_followed"})
}

// The scan must not reach the file system except through the root.
func TestReadsOnlyThroughRoot(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil || len(names) == 0 {
		t.Fatal(names, err)
	}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		// FileInfo from a listing may be read by path.
		for _, call := range []string{"os.Open", "os.Read", "os.Stat", "os.Lstat", "os.DirFS", `"path/filepath"`, ".Info()"} {
			if bytes.Contains(src, []byte(call)) {
				t.Errorf("%s uses %s", name, call)
			}
		}
	}
}

// PIM_SCAN_DIR=path go test -run TestMeasure -v ./internal/sourcescan
func TestMeasure(t *testing.T) {
	dir := os.Getenv("PIM_SCAN_DIR")
	if dir == "" {
		t.Skip("PIM_SCAN_DIR is not set")
	}
	start := time.Now()
	res := scan(t, dir, Limits{})
	t.Logf("%v: %+v, %d imports, skipped %v", time.Since(start), res.Totals, len(res.Usages), res.SkippedDirs)
	for _, g := range gaps(res) {
		t.Log(g)
	}
}
