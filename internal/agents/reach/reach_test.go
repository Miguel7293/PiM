package reach_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/agents/reach"
	"github.com/Miguel7293/PiM/internal/agents/recon"
	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/scanrun"
)

type files map[string]string

// with returns a copy of f with more files.
func (f files) with(more files) files {
	out := files{}
	for _, m := range []files{f, more} {
		for name, content := range m {
			out[name] = content
		}
	}
	return out
}

func write(t *testing.T, f files) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range f {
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

// advisories are entries of the catalog.
var advisories = map[string]string{
	"lodash": "GHSA-4xc9-xhrj-v574", "jsonwebtoken": "GHSA-c7hr-j4mj-j2w6", "compression": "GHSA-vc2v-76pw-4v95",
}

func newScan(t *testing.T, dir string, packages ...string) *orchestrator.Scan {
	t.Helper()
	g, err := recon.Scan(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	s := &orchestrator.Scan{Target: dir, Structure: g, Findings: &findings.Set{}}
	for _, p := range packages {
		at := strings.LastIndex(p, "@")
		id := advisories[p[:at]]
		if id == "" {
			id = "TEST-1"
		}
		if _, ok := g.Node("dependency:npm:" + p); !ok {
			t.Fatalf("the graph has no %s", p)
		}
		if err := s.Findings.Add(findings.Finding{ID: p, ComponentID: "dependency:npm:" + p, Ecosystem: "npm", Package: p[:at],
			Version: p[at+1:], VulnID: "X", Aliases: []string{id}, Severity: findings.High, Status: findings.Candidate, Agent: "test",
			Evidence: []findings.Evidence{{Kind: findings.Manifest}}}); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func describe(u *findings.Usage) string {
	if u == nil {
		return "nil"
	}
	out := string(u.State)
	for _, s := range []string{u.Function, u.Via, u.Reason} {
		if s != "" {
			out += " " + s
		}
	}
	for _, l := range u.Locations {
		out += fmt.Sprintf(" %s:%d", l.File, l.Line)
	}
	return out
}

// check runs the agent and compares the usage of each package.
func check(t *testing.T, f files, want map[string]string) {
	t.Helper()
	var packages []string
	for p := range want {
		packages = append(packages, p)
	}
	s := newScan(t, write(t, f), packages...)
	if err := reach.New(scanrun.OpenTarget).Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	for _, f := range s.Findings.All() {
		if got := describe(f.Usage); got != want[f.ID] {
			t.Errorf("%s:\n got %s\nwant %s", f.ID, got, want[f.ID])
		}
	}
}

// app declares lodash, jsonwebtoken and express-jwt, which brings an older
// jsonwebtoken and, in a cycle, ms.
var app = files{
	"package.json": `{"name":"app","dependencies":{"lodash":"^4.0.0","jsonwebtoken":"0.4.0","express-jwt":"0.1.3"}}`,
	"package-lock.json": `{"lockfileVersion":3,"packages":{
		"":{"name":"app"},
		"node_modules/lodash":{"version":"4.17.4"},
		"node_modules/jsonwebtoken":{"version":"0.4.0"},
		"node_modules/express-jwt":{"version":"0.1.3","dependencies":{"jsonwebtoken":"~0.1.0"}},
		"node_modules/express-jwt/node_modules/jsonwebtoken":{"version":"0.1.0","dependencies":{"ms":"1"}},
		"node_modules/ms":{"version":"1.0.0","bin":{"millis":"x.js"},"dependencies":{"express-jwt":"0.1.3"}}}}`,
}

func TestStates(t *testing.T) {
	const functions = "defaultsDeep, defaultsDeepAll, merge, mergeAll, mergeAllWith, mergeWith"
	for name, c := range map[string]struct {
		files files
		want  map[string]string
	}{
		"direct and nested versions": {files{"a.js": "\nconst jwt = require('jsonwebtoken')\njwt.verify(x)\nrequire('express-jwt')()"}, map[string]string{
			"jsonwebtoken@0.4.0": "function_used verify a.js:3",
			"jsonwebtoken@0.1.0": "via_dependency express-jwt a.js:4",
			"ms@1.0.0":           "via_dependency express-jwt a.js:4",
			"express-jwt@0.1.3":  "package_used a.js:4",
			"lodash@4.17.4":      "not_found " + functions,
		}},
		"only the direct version": {files{"a.js": "require('jsonwebtoken').verify(x)"}, map[string]string{
			"jsonwebtoken@0.4.0": "function_used verify a.js:1",
			"jsonwebtoken@0.1.0": "unknown name_mentioned",
		}},
		"undeclared but installed": {files{"a.js": "require('ms')"}, map[string]string{
			"ms@1.0.0": "package_used a.js:1", "express-jwt@0.1.3": "unknown undeclared_import",
		}},
		"function by subpath":   {files{"a.js": "const m = require('lodash/merge.js')"}, map[string]string{"lodash@4.17.4": "function_used merge a.js:1"}},
		"function of fp":        {files{"a.js": "import {merge} from 'lodash/fp'\nmerge(a)"}, map[string]string{"lodash@4.17.4": "function_used merge a.js:2"}},
		"other members":         {files{"a.js": "require('lodash').get(a)\nrequire('lodash/set')(a)"}, map[string]string{"lodash@4.17.4": "package_used " + functions + " function_not_seen a.js:1 a.js:2"}},
		"whole use":             {files{"a.js": "f(require('lodash'))"}, map[string]string{"lodash@4.17.4": "package_used " + functions + " function_not_traceable a.js:1"}},
		"chain":                 {files{"a.js": "require('lodash').chain(a).merge(b)"}, map[string]string{"lodash@4.17.4": "package_used " + functions + " function_not_traceable a.js:1"}},
		"noConflict":            {files{"a.js": "require('lodash').noConflict().merge(b)"}, map[string]string{"lodash@4.17.4": "package_used " + functions + " function_not_traceable a.js:1"}},
		"whole module by path":  {files{"a.js": "f(require('lodash/lodash.min.js'))"}, map[string]string{"lodash@4.17.4": "package_used " + functions + " function_not_traceable a.js:1"}},
		"name in a comment":     {files{"a.js": "// lodash"}, map[string]string{"lodash@4.17.4": "unknown name_mentioned"}},
		"variable":              {files{"a.js": "const lodash = {}; lodash.merge()"}, map[string]string{"lodash@4.17.4": "unknown name_mentioned"}},
		"another package":       {files{"a.js": "require('lodash-es').merge()"}, map[string]string{"lodash@4.17.4": "not_found " + functions}},
		"engine by name":        {files{"a.js": "app.set('view engine', 'ms')"}, map[string]string{"ms@1.0.0": "unknown name_mentioned"}},
		"engine by extension":   {files{"a.js": "", "views/a.ms": ""}, map[string]string{"ms@1.0.0": "unknown name_mentioned"}},
		"configuration":         {files{"a.js": "", ".babelrc": `{"plugins":["express-jwt"]}`}, map[string]string{"ms@1.0.0": "unknown dependency_mentioned"}},
		"command":               {files{"a.js": "", "ci.yml": "run: millis 3"}, map[string]string{"ms@1.0.0": "unknown name_mentioned"}},
		"tests only":            {files{"a.js": "", "a.test.js": "require('lodash').merge()\nrequire('express-jwt')"}, map[string]string{"lodash@4.17.4": "not_found " + functions + " tests_only", "ms@1.0.0": "not_found tests_only"}},
		"types only":            {files{"a.ts": "import type { Dictionary } from 'lodash'"}, map[string]string{"lodash@4.17.4": "not_found " + functions + " types_only"}},
		"tests and types":       {files{"a.ts": "import type { D } from 'lodash'", "a.test.ts": "import 'lodash'"}, map[string]string{"lodash@4.17.4": "not_found " + functions + " tests_and_types_only"}},
		"types and mention":     {files{"a.ts": "import type { D } from 'lodash'\nload('lodash')"}, map[string]string{"lodash@4.17.4": "unknown name_mentioned"}},
		"tests with a gap":      {files{"a.js": "require(x)", "a.test.js": "require('lodash')"}, map[string]string{"lodash@4.17.4": "unknown dynamic_loading"}},
		"gap only in tests":     {files{"a.js": "", "a.test.js": "require(x)"}, map[string]string{"lodash@4.17.4": "not_found " + functions}},
		"use despite a gap":     {files{"a.js": "require(x); require('lodash').merge()"}, map[string]string{"lodash@4.17.4": "function_used merge a.js:1"}},
		"syntax error":          {files{"a.js": "", "b.js": "("}, map[string]string{"lodash@4.17.4": "unknown code_unreadable"}},
		"unsupported":           {files{"a.js": "", "b.vue": ""}, map[string]string{"lodash@4.17.4": "unknown code_unsupported"}},
		"page with a script":    {files{"a.js": "", "i.html": "<script>x()</script>"}, map[string]string{"lodash@4.17.4": "unknown code_unsupported"}},
		"page that loads a.js":  {files{"a.js": "", "i.html": "<script src='a.js'></script>"}, map[string]string{"lodash@4.17.4": "not_found " + functions}},
		"no code":               {files{}, map[string]string{"lodash@4.17.4": "unknown no_source_code"}},
		"only tests":            {files{"a.test.js": ""}, map[string]string{"lodash@4.17.4": "unknown no_source_code"}},
		"output folder":         {files{"a.js": "", "build/b.js": ""}, map[string]string{"lodash@4.17.4": "unknown output_folder"}},
		"ignored output folder": {files{"a.js": "", "build/b.js": "", ".gitignore": "/build/\n"}, map[string]string{"lodash@4.17.4": "not_found " + functions}},
		"kept output folder":    {files{"a.js": "", "build/b.js": "", ".gitignore": "build\n!build/b.js"}, map[string]string{"lodash@4.17.4": "unknown output_folder"}},
		"folder of a tool":      {files{"a.js": "", "coverage/b.js": ""}, map[string]string{"lodash@4.17.4": "not_found " + functions}},
		"another installation": {files{"a.js": "", "front/package.json": `{"dependencies":{"lodash":"3"}}`, "front/b.js": "require('lodash').merge()"},
			map[string]string{"lodash@4.17.4": "unknown version_unresolved"}},
		"package.json without dependencies": {files{"esm/package.json": `{"type":"module"}`, "esm/b.js": "import 'lodash/merge'"},
			map[string]string{"lodash@4.17.4": "function_used merge esm/b.js:1"}},
		"unreadable package.json": {files{"a.js": "", "x/package.json": `{"dependencies":[1]}`}, map[string]string{"lodash@4.17.4": "unknown manifest_unreadable"}},
	} {
		t.Run(name, func(t *testing.T) { check(t, app.with(c.files), c.want) })
	}
}

func TestOneVersionPerPackageJSON(t *testing.T) {
	base := files{
		"package.json": `{"name":"root","workspaces":["packages/*"],"dependencies":{"lodash":"4.17.4","old":"npm:lodash@^3.0.0"}}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{"":{},
			"packages/a":{},"packages/b":{},
			"node_modules/a":{"resolved":"packages/a","link":true},
			"node_modules/b":{"resolved":"packages/b","link":true},
			"node_modules/lodash":{"version":"4.17.4"},
			"node_modules/old":{"name":"lodash","version":"3.0.0"},
			"packages/a/node_modules/lodash":{"version":"2.0.0"}}}`,
		"packages/a/package.json": `{"name":"a","dependencies":{"lodash":"2"}}`,
		"packages/b/package.json": `{"name":"b","dependencies":{"a":"*"}}`,
	}
	check(t, base.with(files{
		"packages/a/x.js": "require('lodash').merge()",
		"packages/b/x.js": "require('a'); require('lodash/defaultsDeep')",
		"x.js":            "require('old/object/merge')",
	}), map[string]string{
		"lodash@2.0.0":  "function_used merge packages/a/x.js:1",
		"lodash@4.17.4": "function_used defaultsDeep packages/b/x.js:1",
		"lodash@3.0.0":  "function_used merge x.js:1",
	})
	check(t, base.with(files{"x.js": "load('old')"}), map[string]string{"lodash@3.0.0": "unknown name_mentioned"})
	outside := strings.Replace(base["package-lock.json"], `"resolved":"packages/a"`, `"resolved":"../a"`, 1)
	check(t, base.with(files{"x.js": "", "package-lock.json": outside}), map[string]string{
		"lodash@3.0.0": "unknown local_package"})
}

func TestOtherLockfiles(t *testing.T) {
	yarn := files{
		"package.json": `{"name":"root","workspaces":{"packages":["packages/**"]},"dependencies":{"lodash":"^4.0.0","old":"npm:lodash@^3.0.0"}}`,
		"yarn.lock": "# yarn lockfile v1\n\n" + `lodash@^4.0.0:
  version "4.17.4"

"old@npm:lodash@^3.0.0":
  version "3.0.0"

lodash@^2.0.0:
  version "2.0.0"

ms@1:
  version "1.0.0"
`,
		"packages/a/package.json": `{"name":"a","dependencies":{"lodash":"^2.0.0","ms":"1"}}`,
	}
	check(t, yarn.with(files{"x.js": "require('lodash').merge()\nrequire('old').merge()", "packages/a/x.js": "require('ms')"}), map[string]string{
		"lodash@4.17.4": "function_used merge x.js:1",
		"lodash@3.0.0":  "function_used merge x.js:2",
		"lodash@2.0.0":  "unknown name_mentioned",
		"ms@1.0.0":      "package_used packages/a/x.js:1",
	})
	// Which of the three versions a workspace gets is not known.
	check(t, yarn.with(files{"packages/a/x.js": "require('lodash').merge()"}), map[string]string{
		"lodash@4.17.4": "unknown version_unresolved", "lodash@2.0.0": "unknown version_unresolved",
	})

	single := files{"package.json": `{"name":"r","dependencies":{"ms":"1.0.0"},"scripts":{"build":"tsc -p ."}}`, "x.js": ""}
	check(t, single, map[string]string{"ms@1.0.0": "unknown script_command"})
	single["package.json"] = `{"name":"r","dependencies":{"ms":"1.0.0"},"scripts":{"start":"node x.js"}}`
	check(t, single, map[string]string{"ms@1.0.0": "not_found"})
	single["x.js"] = "require('ms')"
	check(t, single, map[string]string{"ms@1.0.0": "package_used x.js:1"})
}

func TestSpecialPackages(t *testing.T) {
	base := files{"package.json": `{"name":"r","dependencies":{"punycode":"1.0.0","sqlite3":"5.0.0","eslint-plugin-foo":"1.0.0","compression":"1.0.0"}}`}
	check(t, base.with(files{"x.js": "require('punycode')"}), map[string]string{
		"punycode@1.0.0": "unknown builtin_name", "sqlite3@5.0.0": "unknown implicit_use", "eslint-plugin-foo@1.0.0": "not_found"})
	check(t, base.with(files{"x.js": "require('punycode/')\nuse(require('compression')())", ".eslintrc": "plugins: [foo]"}), map[string]string{
		"punycode@1.0.0": "package_used x.js:1", "compression@1.0.0": "function_used default x.js:2",
		"eslint-plugin-foo@1.0.0": "unknown name_mentioned"})
}

// With several direct dependencies the closest is chosen, and then by name.
func TestViaIsStable(t *testing.T) {
	f := files{
		"package.json": `{"name":"r","dependencies":{"a":"1","b":"1","c":"1"}}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0","dependencies":{"b":"1"}},
			"node_modules/b":{"version":"1.0.0","dependencies":{"x":"1"}},"node_modules/c":{"version":"1.0.0","dependencies":{"x":"1"}},
			"node_modules/x":{"version":"1.0.0","dependencies":{"a":"1"}}}}`,
		"m.js": "require('c')\nrequire('b')\nrequire('a')",
	}
	for range 5 {
		check(t, f, map[string]string{"x@1.0.0": "via_dependency b m.js:2"})
	}
	f["m.js"] = "require('a')"
	check(t, f, map[string]string{"x@1.0.0": "via_dependency a m.js:1"})
}

func TestNothingToRead(t *testing.T) {
	dir := write(t, app.with(files{"a.js": "require('lodash')"}))
	opened := 0
	open := func(target string) (*os.Root, string, error) { opened++; return scanrun.OpenTarget(target) }

	s := newScan(t, dir)
	if err := s.Findings.Add(findings.Finding{ID: "go", ComponentID: "x", Ecosystem: "Go", VulnID: "X", Severity: findings.Low,
		Status: findings.Candidate, Agent: "test", Evidence: []findings.Evidence{{Kind: findings.Manifest}}}); err != nil {
		t.Fatal(err)
	}
	if err := reach.New(open).Run(context.Background(), s); err != nil || opened != 0 || s.Findings.All()[0].Usage != nil {
		t.Errorf("without npm findings: %v, opened %d", err, opened)
	}

	s = newScan(t, dir, "lodash@4.17.4", "ms@1.0.0")
	if err := reach.New(nil).Run(context.Background(), s); err != nil || describe(s.Findings.All()[0].Usage) != "unknown source_disabled" {
		t.Errorf("disabled: %v %s", err, describe(s.Findings.All()[0].Usage))
	}
	if err := reach.New(open).Run(context.Background(), s); err != nil || opened != 1 {
		t.Errorf("%v, opened %d times", err, opened)
	}
	s.Target = filepath.Join(dir, "missing")
	if err := reach.New(open).Run(context.Background(), s); err != nil || describe(s.Findings.All()[0].Usage) != "unknown target_unreadable" {
		t.Errorf("missing target: %v %s", err, describe(s.Findings.All()[0].Usage))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s = newScan(t, dir, "lodash@4.17.4")
	if err := reach.New(open).Run(ctx, s); !errors.Is(err, context.Canceled) || s.Findings.All()[0].Usage != nil {
		t.Errorf("cancelled: %v", err)
	}
	if err := reach.New(open).Run(context.Background(), &orchestrator.Scan{}); err == nil {
		t.Error("accepted an empty scan")
	}
}

// Common ways of using a package that no JavaScript file names.
func TestUsedOutsideTheCode(t *testing.T) {
	base := files{
		"package.json": `{"name":"r","dependencies":{"ms":"1","kit":"1"}}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{"":{},"node_modules/ms":{"version":"1.0.0"},
			"node_modules/kit":{"version":"1.0.0","dependencies":{"tool":"1"}},
			"node_modules/tool":{"version":"1.0.0","bin":{"tool-cmd":"x"},"dependencies":{"ms":"1"}}}}`,
		"a.js": "",
	}
	check(t, base, map[string]string{"ms@1.0.0": "not_found"})
	const page = `<script src="/node_modules/ms/x.js"></script>`
	for name, content := range map[string]string{
		"src/a.scss": `@import "~ms/x";`, "src/a.css": `@import "ms/x.css";`, "src/a.less": `@import "~ms/x";`,
		".husky/pre-commit": "npx ms\n", "scripts/run.sh": "npx ms\n", "bin/run": "#!/bin/sh\nnpx ms\n", "docker/Dockerfile": "RUN npx ms",
		".github/workflows/ci.yml": "run: npx ms\n", "apps/x/project.json": `{"scripts":["node_modules/ms/x.js"]}`,
		"src/.babelrc": `{"plugins":["ms"]}`, "src/.eslintrc.json": `{"plugins":["ms"]}`, "src/tsconfig.app.json": `{"extends":"ms"}`,
		"v/a.php": page, "v/a.html.twig": page, "v/a.html.erb": page, "v/a.njk": page,
	} {
		t.Run(name, func(t *testing.T) {
			check(t, base.with(files{name: content}), map[string]string{"ms@1.0.0": "unknown name_mentioned"})
		})
	}
	check(t, base.with(files{"v/a.jade": "script(src='x')"}), map[string]string{"ms@1.0.0": "unknown code_unsupported"})
	check(t, base.with(files{"package.json": `{"name":"r","dependencies":{"ms":"1","kit":"1"},"scripts":{"build":"tool-cmd ."}}`}),
		map[string]string{"ms@1.0.0": "unknown dependency_mentioned"})
}

// kit may load ms as a peer dependency, or as one of its own.
func TestUnknownDependencies(t *testing.T) {
	base := files{"package.json": `{"name":"r","dependencies":{"ms":"1.0.0","kit":"1.0.0"}}`, "a.js": "require('kit')"}
	yarn := files{"yarn.lock": "# yarn lockfile v1\n\nms@1.0.0:\n  version \"1.0.0\"\n\nkit@1.0.0:\n  version \"1.0.0\"\n"}
	npm6 := files{"package-lock.json": `{"lockfileVersion":1,"dependencies":{"ms":{"version":"1.0.0"},"kit":{"version":"1.0.0"}}}`}
	pnpm := files{"pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n" +
		"      ms:\n        specifier: 1.0.0\n        version: 1.0.0\n      kit:\n        specifier: 1.0.0\n        version: 1.0.0\n" +
		"packages:\n  ms@1.0.0: {}\n  kit@1.0.0: {}\nsnapshots:\n  ms@1.0.0: {}\n  kit@1.0.0: {}\n"}
	for _, lock := range []files{{}, yarn, npm6} {
		check(t, base.with(lock), map[string]string{"ms@1.0.0": "unknown dependencies_unknown"})
		check(t, base.with(lock).with(files{"a.js": ""}), map[string]string{"ms@1.0.0": "not_found"})
	}
	check(t, base.with(pnpm), map[string]string{"ms@1.0.0": "not_found"})
}
