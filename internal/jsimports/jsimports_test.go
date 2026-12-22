package jsimports

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// render writes a result in a compact form:
// "line specifier flags name@line ..." for each import and "?kind@line" for
// each reason.
func render(r Result) []string {
	var out []string
	for _, imp := range r.Imports {
		s := fmt.Sprintf("%d %s", imp.Line, imp.Specifier)
		if imp.TypeOnly {
			s += " type"
		}
		if imp.WholeUse {
			s += " whole"
		}
		for _, m := range imp.Members {
			s += fmt.Sprintf(" %s@%d", m.Name, m.Line)
		}
		out = append(out, s)
	}
	for _, reason := range r.Incomplete {
		out = append(out, fmt.Sprintf("?%s@%d", reason.Kind, reason.Line))
	}
	return out
}

func check(t *testing.T, name, src string, want ...string) {
	t.Helper()
	res, err := Parse(context.Background(), name, []byte(src))
	if err != nil {
		t.Fatalf("Parse: %v\nsource:\n%s", err, src)
	}
	if got := render(res); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q\nsource:\n%s", got, want, src)
	}
}

type parseCase struct {
	name, file, src string
	want            []string
}

func runCases(t *testing.T, cases []parseCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			file := c.file
			if file == "" {
				file = "a.js"
			}
			check(t, file, c.src, c.want...)
		})
	}
}

func TestImportForms(t *testing.T) {
	runCases(t, []parseCase{
		{"default", "", `import a from "x"; a.b()`, []string{"1 x b@1"}},
		{"named", "", "import { a } from 'x';\na()", []string{"1 x a@2"}},
		{"renamed", "", "import { a as b } from 'x';\nb()", []string{"1 x a@2"}},
		{"string name", "", "import { 'a-b' as b } from 'x';\nb()", []string{"1 x a-b@2"}},
		{"default as", "", "import { default as d } from 'x';\nd.a()", []string{"1 x a@2"}},
		{"namespace", "", "import * as ns from 'x';\nns.a()", []string{"1 x a@2"}},
		{"default and named", "", "import d, { a } from 'x';\nd.b(a)", []string{"1 x a@2 b@2"}},
		{"default and namespace", "", "import d, * as ns from 'x';\nd.b(ns.c)", []string{"1 x b@2 c@2"}},
		{"side effect", "", `import "x/register"`, []string{"1 x/register"}},
		{"attributes", "", `import a from "./x.json" with { type: "json" }; a.b`, []string{"1 ./x.json b@1"}},
		{"export named", "", `export { a, b as c } from "x"`, []string{"1 x a@1 b@1"}},
		{"export default", "", `export { default } from "x"`, []string{"1 x default@1"}},
		{"export all", "", `export * from "x"`, []string{"1 x whole"}},
		{"export namespace", "", `export * as ns from "x"`, []string{"1 x whole"}},
		{"require", "", "const a = require('x');\na.b()", []string{"1 x b@2"}},
		{"require template", "", "const a = require(`x`);\na.b()", []string{"1 x b@2"}},
		{"require member", "", "const b = require('x').a;\nb()", []string{"1 x a@1"}},
		{"require subscript", "", "require('x')['a']()", []string{"1 x a@1"}},
		{"require side effect", "", "require('x')", []string{"1 x"}},
		{"require destructured", "", "const { a, b: c, d = 1, e: f = 2 } = require('x');\na(c, d, f)",
			[]string{"1 x a@2 b@2 d@2 e@2"}},
		{"require nested pattern", "", "const { a: { b } } = require('x')", []string{"1 x a@1"}},
		{"require assigned pattern", "", "let a;\n({ a } = require('x'))", []string{"2 x a@2"}},
		{"require string key", "", "const { 'a-b': c } = require('x'); c()", []string{"1 x a-b@1"}},
		{"module.require", "", "module.require('x').a", []string{"1 x a@1"}},
		{"createRequire", "", "import { createRequire } from 'node:module';\nconst load = createRequire(import.meta.url);\nload('x').a",
			[]string{"1 node:module createRequire@2", "3 x a@3"}},
		{"dead code", "", "if (false) { require('x') }", []string{"1 x"}},
		{"import call", "", "import('x')", []string{"1 x"}},
		{"import call awaited", "", "async () => (await import('x')).a", []string{"1 x a@1"}},
		{"import call bound", "", "const m = await import('x');\nm.a()", []string{"1 x a@2"}},
		{"import call destructured", "", "const { a } = await import('x');\na()", []string{"1 x a@2"}},
		{"import call then", "", "import('x').then(m => m.a)", []string{"1 x a@1"}},
		{"import call then pattern", "", "import('x').then(({ a }) =>\na())", []string{"1 x a@2"}},
		{"import call returned", "", "lazy(() => import('x'))", []string{"1 x whole"}},
		{"import equals", "a.ts", "import a = require('x');\na.b()", []string{"1 x b@2"}},
		{"escaped", "", `r\u0065quire("\x78/\u{79}").\u0061`, []string{"1 x/y a@1"}},
		{"byte order mark", "", "\ufeffimport 'x'", []string{"1 x"}},
		{"crlf", "", "// c\r\nimport a from 'x'\r\n\r\na.b\r\n", []string{"2 x b@4"}},
	})
}

func TestMemberUse(t *testing.T) {
	const head = "import _ from 'lodash';\n"
	runCases(t, []parseCase{
		{"call", "", head + "_.merge({}, x)", []string{"1 lodash merge@2"}},
		{"optional", "", head + "_?.merge?.({}, x)", []string{"1 lodash merge@2"}},
		{"subscript", "", head + "_['merge']()", []string{"1 lodash merge@2"}},
		{"variable subscript", "", head + "_[name]()", []string{"1 lodash whole"}},
		{"deep", "", head + "_.fp.merge()", []string{"1 lodash fp@2"}},
		{"line of the member", "", head + "_\n  // why\n  .merge()", []string{"1 lodash merge@4"}},
		{"several", "", head + "_.b(_.a);\n_.a;_.a", []string{"1 lodash a@2 b@2 a@3"}},
		{"interop default", "", "var a = require('x');\na.default.b()", []string{"1 x b@2 default@2"}},
		{"required default", "", "var a = require('x').default;\na.b()", []string{"1 x default@1 b@2"}},
		{"destructured", "", head + "const { merge, get: g } = _", []string{"1 lodash get@2 merge@2"}},
		{"destructured rest", "", head + "const { merge, ...rest } = _", []string{"1 lodash whole merge@2"}},
		{"destructured variable", "", head + "const { [k]: v } = _", []string{"1 lodash whole"}},
		{"passed", "", head + "use(_)", []string{"1 lodash whole"}},
		{"aliased", "", head + "const l = _", []string{"1 lodash whole"}},
		{"called", "", head + "_(list).merge()", []string{"1 lodash whole default@2"}},
		{"constructed", "", head + "new _()", []string{"1 lodash whole default@2"}},
		{"extended", "", head + "class A extends _ {}", []string{"1 lodash whole default@2"}},
		{"in object", "", head + "x = { _ }", []string{"1 lodash whole"}},
		{"named in object", "", "import { a } from 'x';\ny = { a }", []string{"1 x a@2"}},
		{"re-exported", "", head + "export { _ as lodash }", []string{"1 lodash whole"}},
		{"named re-exported", "", "import { a } from 'x';\nexport { a as b }", []string{"1 x a@2"}},
		{"default export", "", head + "export default _", []string{"1 lodash whole"}},
		{"exported require", "", "export const a = require('x')", []string{"1 x whole"}},
		{"exports property", "", "exports.a = require('x')", []string{"1 x whole"}},
		{"typeof", "", head + "typeof _", []string{"1 lodash"}},
		{"unused named", "", "import { a } from 'x'", []string{"1 x"}},
		{"unused destructured", "", "const { a } = require('x')", []string{"1 x"}},
		{"extends member", "a.ts", head + "class A extends _.B<T> {}", []string{"1 lodash B@2"}},
		{"alias", "a.ts", head + "import B = _.B", []string{"1 lodash B@2"}},
		{"cast", "a.ts", head + "(_ as any).merge(); (<any>_)!.get()", []string{"1 lodash get@2 merge@2"}},
		{"jsx", "a.jsx", "import A, { B } from 'x';\n<A.C b={B}><b/></A.C>", []string{"1 x B@2 C@2"}},
		{"jsx component", "a.tsx", "import A, { B } from 'x';\n<B/>;\n<A/>", []string{"1 x whole B@2 default@3"}},
		{"redeclared", "", "var a = require('x');\nvar a = require('y');\na.b", []string{"1 x b@3", "2 y b@3"}},
	})
}

func TestNotFooled(t *testing.T) {
	runCases(t, []parseCase{
		{"comments and strings", "", "// require('a')\n/* import 'b' */ 'require(\"c\")'; `import('d')`; /require('e')/", nil},
		{"inside template", "", "`${require('x').a} require('y')`", []string{"1 x a@1"}},
		{"shadowed by parameter", "", "import _ from 'x';\nfunction f(_) { _.a() }\n_.b()", []string{"1 x b@3"}},
		{"shadowed by arrow", "", "import _ from 'x';\nl.map(_ => _.a)", []string{"1 x"}},
		{"shadowed by block", "", "import _ from 'x';\n{ _.a(); const _ = 1 }\n_.b()", []string{"1 x b@3"}},
		{"shadowed by hoisted var", "", "import _ from 'x';\nfunction f() { _.a(); if (y) { var _ = 1 } }", []string{"1 x"}},
		{"shadowed by catch", "", "import _ from 'x';\ntry {} catch (_) { _.a }", []string{"1 x"}},
		{"shadowed by loop", "", "import _ from 'x';\nfor (const _ of l) { _.a }\n_.b", []string{"1 x b@3"}},
		{"shadowed by pattern", "", "import _ from 'x';\nfunction f({ a: [_ = 1] }) { _.a }", []string{"1 x"}},
		{"shadowed by class name", "", "import _ from 'x';\nx = class _ { m() { _.a } }", []string{"1 x"}},
		{"default value", "", "import _ from 'x';\nfunction f(a = _.b) {}", []string{"1 x b@2"}},
		{"property named like import", "", "import _ from 'x';\na._.b; x = { _: 1 }; _: for (;;) break _", []string{"1 x"}},
		{"local require function", "", "function require(a) {}\nrequire('x'); require(y)", nil},
		{"hoisted local require", "", "require('x');\nfunction require(a) {}", nil},
		{"local require arrow", "", "const require = a => a;\nrequire('x')", nil},
		{"require parameter", "", "(function (require) { require('x') })(f);\nrequire('y')", []string{"2 y"}},
		{"require method", "", "a.require('x')", nil},
		{"import.meta", "", "import.meta.url", nil},
		{"declared require", "a.ts", "declare function require(a: string): any;\nrequire('x').a", []string{"2 x a@2"}},
		{"type shares name", "a.ts", "import { type A } from 'x';\nA.b", []string{"1 x"}},
	})
}

func TestTypes(t *testing.T) {
	runCases(t, []parseCase{
		{"import type", "a.ts", "import type { A } from 'x'", []string{"1 x type"}},
		{"import type default", "a.ts", "import type A from 'x'", []string{"1 x type"}},
		{"import named type", "a.ts", "import type from 'x';\ntype.a", []string{"1 x a@2"}},
		{"import type equals", "a.ts", "import type A = require('x')", []string{"1 x type"}},
		{"export type", "a.ts", "export type { A } from 'x'", []string{"1 x type"}},
		{"type query", "a.ts", "let a: typeof import('x');\ntype B = import('y').B<import('z').C>",
			[]string{"1 x type", "2 y type", "2 z type"}},
		// Under verbatimModuleSyntax this still loads the module.
		{"inline type", "a.ts", "import { type A } from 'x'", []string{"1 x"}},
		{"used as type", "a.ts", "import * as x from 'x';\nlet a: x.A = b as x.B;\nfunction f<T extends x.C>(c: x.D): x.E {}\nclass G implements x.H {}",
			[]string{"1 x"}},
		{"unused", "a.ts", "import a from 'x'; import { b } from 'y'; import c = require('z')", []string{"1 x", "1 y", "1 z"}},
		{"decorator", "a.ts", "import { D } from 'x';\n@D() class A { @D p = 1 }", []string{"1 x D@2"}},
	})
}

func TestIncomplete(t *testing.T) {
	runCases(t, []parseCase{
		{"require variable", "", "\nrequire(a)", []string{"?dynamic-require@2"}},
		{"require concatenation", "", "require('./' + a)", []string{"?dynamic-require@1"}},
		{"require template", "", "require(`./${a}`)", []string{"?dynamic-require@1"}},
		{"module.require variable", "", "module.require(a)", []string{"?dynamic-require@1"}},
		{"import variable", "", "\n\nimport(a)", []string{"?dynamic-import@3"}},
		{"require aliased", "", "const r = require;\nr('x')", []string{"?require-escapes@1"}},
		{"require passed", "", "f(require)", []string{"?require-escapes@1"}},
		{"require replaced", "", "var require = g(1);\nrequire('x')", []string{"?require-escapes@2"}},
		{"require.context", "", "require.context('./a')", []string{"?require-escapes@1"}},
		{"amd", "", "define(['x'], function (x) {})", []string{"?amd-define@1"}},
		{"eval", "", "eval(a); new Function(b)", []string{"?code-eval@1"}},
		{"local eval", "", "import { eval as Function } from 'x'; Function(1)", []string{"1 x eval@1"}},
	})
}

func TestLoadersNotFollowed(t *testing.T) {
	const esm = "import { createRequire } from 'module';\n"
	runCases(t, []parseCase{
		{"createRequire called", "", esm + "createRequire(import.meta.url)('x')", []string{"1 module createRequire@2", "?require-escapes@2"}},
		{"createRequire renamed", "", "import { createRequire as cr } from 'module';\nconst r = cr(import.meta.url); r('x')",
			[]string{"1 module createRequire@2", "?require-escapes@2"}},
		{"createRequire assigned", "", esm + "let r; r = createRequire(import.meta.url); r('x')", []string{"1 module createRequire@2", "?require-escapes@2"}},
		{"createRequire exported", "", esm + "export const r = createRequire(import.meta.url)", []string{"1 module createRequire@2", "?require-escapes@2"}},
		{"createRequire twice", "", esm + "const r = createRequire(a), q = f(createRequire(a)); r('x').b",
			[]string{"1 module createRequire@2", "2 x b@2", "?require-escapes@2"}},
		{"createRequire of a namespace", "", "import * as m from 'node:module';\nm['createRequire'](a)('x')",
			[]string{"1 node:module createRequire@2", "?require-escapes@2"}},
		{"createRequire required", "", "const r = require('module').createRequire(a);\nr('x').b", []string{"1 module createRequire@1", "2 x b@2"}},
		{"loader used before", "", esm + "const f = () => r('x');\nconst r = createRequire(a)", []string{"1 module createRequire@3", "?require-escapes@2"}},
		{"loader passed", "", esm + "const r = createRequire(a);\nf(r)", []string{"1 module createRequire@2", "?require-escapes@3"}},
		{"node:module passed", "", "f(require('module'))", []string{"1 module whole", "?require-escapes@1"}},
		{"node:module internals", "", "require('module')._load('x')", []string{"1 module _load@1", "?require-escapes@1"}},
		{"node:module harmless", "", "require('module').builtinModules", []string{"1 module builtinModules@1"}},

		{"module subscript", "", "module['require']('x').a", []string{"1 x a@1"}},
		{"module variable subscript", "", "module[a]('x')", []string{"?require-escapes@1"}},
		{"module aliased", "", "const m = module; m.require('x')", []string{"?require-escapes@1"}},
		{"module destructured", "", "const { require: r } = module; r('x')", []string{"?require-escapes@1"}},
		{"module.require as value", "", "const r = module.require; r('x')", []string{"?require-escapes@1"}},
		{"module.constructor", "", "module.constructor._load('x')", []string{"?require-escapes@1"}},
		{"module.parent.require", "", "module.parent.require('x')", []string{"?require-escapes@1"}},
		{"module replaced", "", "var module = f(); module.require('x')", []string{"?require-escapes@1"}},
		{"module exported", "", "export { module }", []string{"?require-escapes@1"}},
		{"process.mainModule", "", "process.mainModule.require('x')", []string{"?require-escapes@1"}},
		{"mainModule destructured", "", "const { mainModule } = process", []string{"?require-escapes@1"}},
		{"mainModule renamed", "", "const { mainModule: m } = process", []string{"?require-escapes@1"}},
		{"process.getBuiltinModule", "", "process.getBuiltinModule('module')", []string{"?require-escapes@1"}},
		{"require.main.require", "", "require.main.require('x')", []string{"?require-escapes@1"}},
		{"globalThis.require", "", "globalThis.require('x')", []string{"?require-escapes@1"}},
		{"global.require", "", "global['require']('x')", []string{"?require-escapes@1"}},
		{"nested global", "", "globalThis.global.require('x')", []string{"?require-escapes@1"}},
		{"global destructured", "", "const { require: r } = globalThis; r('x')", []string{"?require-escapes@1"}},
		{"require.call", "", "require.call(null, 'x')", []string{"?require-escapes@1"}},
		{"require.apply", "", "require.apply(null, ['x'])", []string{"?require-escapes@1"}},
		{"require.bind", "", "require.bind(null)('x')", []string{"?require-escapes@1"}},
		{"require in sequence", "", "(0, require)('x')", []string{"?require-escapes@1"}},
		{"require in parentheses", "", "(require)('x')", []string{"1 x"}},
		{"require as tag", "", "require`x`", []string{"?dynamic-require@1"}},
		{"require overwritten", "", "require = f", []string{"?require-escapes@1"}},
		{"require exported", "", "export { require }", []string{"?require-escapes@1"}},
		{"require.cache read", "", "require.cache[a].require('x')", []string{"?require-escapes@1"}},

		{"globalThis.eval", "", "globalThis.eval('a')", []string{"?code-eval@1"}},
		{"eval in sequence", "", "(0, eval)('a')", []string{"?code-eval@1"}},
		{"eval aliased", "", "const e = eval; e('a')", []string{"?code-eval@1"}},
		{"global Function", "", "globalThis.Function('a')", []string{"?code-eval@1"}},

		{"require.resolve", "", "require.resolve('x/y')", []string{"1 x/y whole"}},
		{"require.resolve variable", "", "require.resolve(a)", []string{"?dynamic-require@1"}},
		{"require.resolve as value", "", "f(require.resolve)", []string{"?require-escapes@1"}},
		{"import.meta.resolve", "", "import.meta.resolve('x')", []string{"1 x whole"}},
		{"import.meta.resolve variable", "", "import.meta.resolve(a)", []string{"?dynamic-import@1"}},
		{"import.meta.resolve as value", "", "f(import.meta.resolve)", []string{"?dynamic-import@1"}},
		{"import.meta passed", "", "f(import.meta)", []string{"?dynamic-import@1"}},

		{"web worker", "", "new Worker(new URL('./w.js', import.meta.url))", []string{"?file-load@1"}},
		{"thread", "", "import { Worker as W } from 'worker_threads';\nnew W('./w.js')", []string{"1 worker_threads Worker@2", "?file-load@2"}},
		{"fork", "", "const cp = require('child_process');\ncp.fork('./w.js')", []string{"1 child_process fork@2", "?file-load@2"}},
		{"fork destructured", "", "import { fork } from 'node:child_process';\nfork(a)", []string{"1 node:child_process fork@2", "?file-load@2"}},
	})
}

func TestLoadersCommonUse(t *testing.T) {
	for _, src := range []string{
		"module.exports = a; module.exports.b = c; exports.d = e",
		"module['exports'] = a",
		"if (require.main === module) f()",
		"if (!module.parent) f()",
		"if (module.hot) module.hot.accept('./a', f)",
		"typeof require; typeof module; typeof eval",
		"typeof module === 'object' && module.exports ? a : b",
		"module && module.exports",
		"f(module.id, module.filename, module.paths, require.main.filename)",
		"delete require.cache[a]",
		"function f(module) { return g(module) }",
		"const module = f(); g(module)",
		"function f(global) { global.require('x') }",
		"process.env.A; global.b = 1; window.location; self[a]",
		"import.meta.url; import.meta.env.MODE; import.meta?.dirname; function F() { new.target }",
		"a instanceof Function; b = { type: Function }",
		"x = { require: 1, module: 2, eval: 3 }; x.require; x.module",
		"class Worker {} new Worker()",
	} {
		check(t, "a.js", src)
	}
	check(t, "a.js", "const cp = require('child_process');\ncp.spawn(a)", "1 child_process spawn@2")
}

func TestFixtures(t *testing.T) {
	for name, want := range map[string][]string{
		"component.tsx": {
			"4 react useState@29 useMemo@32",
			"9 @scope/config/types type",
			"10 unused",
			"11 @scope/icons Arrow@46",
			"12 lodash sortBy@34",
		},
		"server.cjs": {
			"4 express whole default@19",
			"5 lodash merge@21 get@23",
			"8 lodash/fp template@26",
			"?dynamic-require@11",
		},
	} {
		src, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) { check(t, name, string(src), want...) })
	}
}

func TestExtensions(t *testing.T) {
	for _, ext := range []string{".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".JS"} {
		check(t, "dir.d/a"+ext, "import a from 'x'; a.b", "1 x b@1")
	}
	for _, name := range []string{"a.vue", "a", "js"} {
		if _, err := Parse(context.Background(), name, nil); !errors.Is(err, ErrUnsupported) {
			t.Errorf("Parse(%q) = %v, want ErrUnsupported", name, err)
		}
	}
}

func TestPackageName(t *testing.T) {
	for spec, want := range map[string]string{
		"lodash":             "lodash",
		"lodash/merge":       "lodash",
		"@scope/pkg":         "@scope/pkg",
		"@scope/pkg/a/b":     "@scope/pkg",
		"pkg/a.svg?raw":      "pkg",
		"fs":                 "fs",
		"@/components":       "",
		"@scope":             "",
		"node:fs":            "",
		"https://a.example/": "",
		"./util":             "",
		"..":                 "",
		"/abs":               "",
		"#internal":          "",
		"":                   "",
	} {
		if got := packageName(spec); got != want {
			t.Errorf("packageName(%q) = %q, want %q", spec, got, want)
		}
	}
}

func TestUnescape(t *testing.T) {
	for in, want := range map[string]string{
		`a\nb`: "a\nb", `\x41\u0042\u{43}`: "ABC", "a\\\r\nb": "ab", `\101\0`: "A\x00",
		`\'\\`: `'\`, `\777`: "?7", `\u{`: "{", `\x4`: "4", `a\`: `a\`,
	} {
		if got := unescape(in); got != want {
			t.Errorf("unescape(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSyntaxErrors(t *testing.T) {
	for _, src := range []string{
		"import { from 'x'",
		"import a from 'x';\nconst = 1",
		"require('x'",
		"/* open",
		"\x00\x01\x02",
	} {
		res, err := Parse(context.Background(), "a.js", []byte(src))
		if !errors.Is(err, ErrSyntax) {
			t.Errorf("Parse(%q) = %v, %v, want ErrSyntax", src, render(res), err)
		}
	}
	_, err := Parse(context.Background(), "a.js", []byte("a;\nb;\nconst = 1;\n"))
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("error %v does not name line 3", err)
	}
}

func TestTooLarge(t *testing.T) {
	if _, err := Parse(context.Background(), "a.js", make([]byte, MaxSize+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("got %v, want ErrTooLarge", err)
	}
}

// Every use of a name declared many times may be of any of its values.
func TestRepeatedDeclarations(t *testing.T) {
	src := strings.Repeat("var a = require('x')\n", 1500) + strings.Repeat("a.b\n", 1000)
	if _, err := Parse(context.Background(), "a.js", []byte(src)); !errors.Is(err, ErrTooComplex) {
		t.Errorf("got %v, want ErrTooComplex", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	w := &walker{ctx: ctx}
	cancel()
	if !w.stopped(1<<20) || !errors.Is(w.err, context.Canceled) {
		t.Errorf("got %v, want Canceled", w.err)
	}
}

func TestDeepNesting(t *testing.T) {
	for _, c := range []struct{ open, middle, end string }{
		{"(", "a", ")"},
		{"[", "", "]"},
		{"{", "", "}"},
		{"!", "a", ""},
		{"a+", "a", ""},
		{"a.", "a", ""},
		{"a=>", "a", ""},
		{"f(", "", ")"},
		{"`${", "a", "}`"},
		{"if(a)", ";", ""},
	} {
		t.Run(c.open, func(t *testing.T) {
			n := MaxSize / (len(c.open) + len(c.end) + 1)
			src := strings.Repeat(c.open, n) + c.middle + strings.Repeat(c.end, n)
			if _, err := Parse(context.Background(), "a.ts", []byte(src)); !errors.Is(err, ErrTooDeep) {
				t.Errorf("closed: got %v, want ErrTooDeep", err)
			}
			if _, err := Parse(context.Background(), "a.ts", []byte(strings.Repeat(c.open, n))); err == nil {
				t.Error("unclosed: want an error")
			}
		})
	}
	// Generated code does have long chains.
	src := "import a from 'x'; b = " + strings.Repeat("'s' + ", 5000) + "a.c"
	check(t, "a.js", src, "1 x c@1")
}

func TestWideNodes(t *testing.T) {
	check(t, "a.js", "import a from 'x'; b = ["+strings.Repeat("1,", 400_000)+"a.c]", "1 x c@1")
	_, err := Parse(context.Background(), "a.js", []byte(strings.Repeat("{", 5000)+strings.Repeat("a;", 400_000)+strings.Repeat("}", 5000)))
	if err != nil {
		t.Error(err)
	}
}

func TestCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Parse(ctx, "a.js", nil); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled before: got %v", err)
	}

	src := []byte(strings.Repeat("a(b,{c:[1]});", MaxSize/13))
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := Parse(ctx, "a.js", src); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("cancelled during: got %v", err)
	}
	t.Logf("stopped after %v", time.Since(start))
}

func FuzzParse(f *testing.F) {
	for _, name := range []string{"component.tsx", "server.cjs"} {
		src, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(len(name)), src)
	}
	for i, src := range []string{
		"import a, * as b from 'x'; a.b; export * from 'y'",
		"const { a: { b = 1 }, ...c } = require(`x`); c[a]",
		"import('x').then(function ({ a }) { a() })",
		"import a = require('x'); export import b = a.c; declare module 'd' { import 'e' }",
		"<a.b c={d}>e</a.b>",
		"for (var [a] of b) try { } catch { }",
	} {
		f.Add(uint8(i), []byte(src))
	}
	names := []string{"a.js", "a.ts", "a.tsx"}
	f.Fuzz(func(t *testing.T, lang uint8, src []byte) {
		res, err := Parse(context.Background(), names[int(lang)%len(names)], src)
		if err != nil {
			if strings.Contains(err.Error(), "internal error") {
				t.Fatal(err)
			}
			if res.Imports != nil || res.Incomplete != nil {
				t.Fatal("error with a partial result")
			}
			return
		}
		lines := strings.Count(string(src), "\n") + 1
		for _, imp := range res.Imports {
			if imp.Line < 1 || imp.Line > lines {
				t.Fatalf("import line %d out of %d", imp.Line, lines)
			}
			for _, m := range imp.Members {
				if m.Line < 1 || m.Line > lines {
					t.Fatalf("member line %d out of %d", m.Line, lines)
				}
			}
		}
	})
}
