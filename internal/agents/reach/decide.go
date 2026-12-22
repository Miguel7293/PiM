package reach

import (
	"slices"
	"strings"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/jsimports"
	"github.com/Miguel7293/PiM/internal/sourcescan"
	"github.com/Miguel7293/PiM/internal/vulnfuncs"
)

// decider has everything known about the project, to answer for each finding.
type decider struct {
	catalog *vulnfuncs.Catalog
	deps    *dependencies
	proj    *project

	// imports are those of the product, by the node that they certainly load.
	imports map[string][]sourcescan.Usage
	// declared are the nodes with an import that a package.json declares.
	declared map[string]bool
	// maybe has the nodes that an import of the product may load, and why it is
	// not certain.
	maybe map[string]string
	// inTests and asTypes are the nodes with imports that do not count as a use.
	inTests, asTypes map[string]bool
	// mentioned are the searched names that the product has as text.
	mentioned map[string]bool

	noCode bool
	// doubt is why nothing can be said to be unused, or "".
	doubt string
	terms map[string][]string
}

func newDecider(catalog *vulnfuncs.Catalog, deps *dependencies, proj *project, res sourcescan.Result) *decider {
	d := &decider{catalog: catalog, deps: deps, proj: proj,
		imports: make(map[string][]sourcescan.Usage), declared: make(map[string]bool), maybe: make(map[string]string),
		inTests: make(map[string]bool), asTypes: make(map[string]bool), mentioned: make(map[string]bool),
		noCode: res.ProductFiles == 0, doubt: projectDoubt(proj, deps, res), terms: make(map[string][]string)}

	type fileName struct{ file, name string }
	typeImports := make(map[fileName]int)
	for _, u := range res.Usages {
		if u.TypeOnly {
			typeImports[fileName{u.File, u.Package}]++
		}
		to := deps.resolve(proj, u)
		for _, id := range to.nodes {
			switch {
			case u.Test:
				d.inTests[id] = true
			case u.TypeOnly:
				d.asTypes[id] = true
			case !to.certain:
				if d.maybe[id] == "" || to.reason == VersionUnresolved {
					d.maybe[id] = to.reason
				}
			default:
				d.imports[id] = append(d.imports[id], u)
				d.declared[id] = d.declared[id] || to.declared
			}
		}
	}
	for _, m := range res.Mentions {
		// The import of a type names the package once and does not load it.
		if !m.Test && (m.Count == 0 || m.Count > typeImports[fileName{m.File, m.Name}]) {
			d.mentioned[m.Name] = true
		}
	}
	return d
}

// projectDoubt returns why the search may have missed a use of any package.
func projectDoubt(p *project, deps *dependencies, res sourcescan.Result) string {
	found := make(map[string]bool)
	for _, g := range res.Gaps {
		if g.Test {
			continue
		}
		reason := CodeUnreadable
		for _, group := range gapReasons {
			if slices.Contains(group.gaps, g.Reason) {
				reason = group.reason
			}
		}
		found[reason] = true
	}
	for _, reason := range []string{ScanIncomplete, CodeUnreadable, CodeUnsupported, DynamicLoading} {
		if found[reason] {
			return reason
		}
	}
	switch {
	case slices.ContainsFunc(res.SkippedDirs, func(dir string) bool { return !p.generatedFolder(dir) }):
		return OutputFolder
	case p.unreadManifest():
		return ManifestUnreadable
	case p.unreadLocalPackage():
		return LocalPackage
	case p.unknownCommand(deps):
		return ScriptCommand
	}
	return ""
}

func (d *decider) usage(f findings.Finding) findings.Usage {
	id := f.ComponentID
	if _, ok := d.deps.nodes[id]; !ok {
		return unknown(VersionUnresolved)
	}
	functions := d.functions(f)
	if imports := d.imports[id]; len(imports) > 0 {
		return packageUsage(f.Package, functions, imports)
	}
	ancestors := d.deps.ancestors(id)
	for _, a := range ancestors {
		if d.deps.direct[a.id] && d.declared[a.id] {
			return findings.Usage{State: findings.ViaDependency, Via: d.deps.nodes[a.id].Label, Locations: importLines(d.imports[a.id])}
		}
	}
	if reason := d.doubtAbout(id, ancestors); reason != "" {
		return unknown(reason)
	}

	tests, types := d.inTests[id], d.asTypes[id]
	for _, a := range ancestors {
		tests = tests || d.inTests[a.id]
		types = types || d.asTypes[a.id]
	}
	usage := findings.Usage{State: findings.NotFound, Function: joinNames(functions)}
	switch {
	case tests && types:
		usage.Reason = TestsAndTypesOnly
	case tests:
		usage.Reason = TestsOnly
	case types:
		usage.Reason = TypesOnly
	}
	return usage
}

// doubtAbout returns why it cannot be said that a node is not used, or "".
func (d *decider) doubtAbout(id string, ancestors []ancestor) string {
	if d.noCode {
		return NoSourceCode
	}
	if reason := d.maybe[id]; reason != "" {
		return reason
	}
	for _, a := range ancestors {
		if reason := d.maybe[a.id]; reason != "" {
			return reason
		}
	}
	for _, a := range ancestors {
		if len(d.imports[a.id]) > 0 {
			return UndeclaredImport
		}
	}
	if d.isMentioned(id) {
		return NameMentioned
	}
	for _, a := range ancestors {
		if d.deps.direct[a.id] && d.isMentioned(a.id) {
			return DependencyMentioned
		}
	}
	if implicit[d.deps.nodes[id].Label] {
		return ImplicitUse
	}
	for _, a := range ancestors {
		if d.deps.direct[a.id] && implicit[d.deps.nodes[a.id].Label] {
			return ImplicitUse
		}
	}
	return d.doubt
}

func (d *decider) isMentioned(id string) bool {
	terms, ok := d.terms[id]
	if !ok {
		terms = d.deps.terms(d.proj, id)
		d.terms[id] = terms
	}
	return slices.ContainsFunc(terms, func(term string) bool { return d.mentioned[term] })
}

// implicit are packages that the code of a project uses without naming them:
// compilers add the import, or another package loads them if they are installed.
var implicit = make(map[string]bool)

func init() {
	for _, name := range strings.Fields(`react preact solid-js tslib core-js core-js-pure regenerator-runtime
		@babel/runtime @babel/runtime-corejs2 @babel/runtime-corejs3 @swc/helpers @emotion/react
		pg pg-native pg-hstore pg-query-stream mysql mysql2 mariadb sqlite3 better-sqlite3 sql.js tedious oracledb
		mongodb redis ioredis bufferutil utf-8-validate canvas sharp sass node-sass sass-embedded less stylus postcss
		autoprefixer tailwindcss lightningcss terser esbuild jiti ts-node encoding supports-color fsevents pino-pretty`) {
		implicit[name] = true
	}
}

// functions returns the vulnerable functions of a finding that the catalog knows.
func (d *decider) functions(f findings.Finding) []vulnfuncs.Function {
	var out []vulnfuncs.Function
	seen := make(map[string]bool)
	for _, id := range append([]string{f.VulnID}, f.Aliases...) {
		entry, ok := d.catalog.Lookup(ecosystem, f.Package, id)
		if !ok || seen[entry.ID] {
			continue
		}
		seen[entry.ID] = true
		out = append(out, entry.Functions...)
	}
	return out
}

// packageUsage tells how a package that is imported is used.
func packageUsage(pkg string, functions []vulnfuncs.Function, imports []sourcescan.Usage) findings.Usage {
	if len(functions) == 0 {
		return findings.Usage{State: findings.PackageUsed, Locations: importLines(imports)}
	}
	var used []vulnfuncs.Function
	var locations []findings.UsageLocation
	traceable := true
	for _, u := range imports {
		module := modulePath(u)
		see := func(f vulnfuncs.Function, line int) {
			used = append(used, f)
			locations = append(locations, findings.UsageLocation{File: u.File, Line: line})
		}
		for _, f := range functions {
			if module != "" && slices.Contains(f.Subpaths, pkg+"/"+module) {
				see(f, u.Line)
			}
			for _, m := range u.Members {
				// The default export of another module is another function.
				if m.Name == f.Name && (f.Name != vulnfuncs.DefaultExport || module == "") {
					see(f, m.Line)
				}
			}
		}
		traceable = traceable && isTraceable(pkg, module, u)
	}
	switch {
	case len(used) > 0:
		return findings.Usage{State: findings.FunctionUsed, Function: joinNames(used), Locations: locations}
	case traceable:
		return findings.Usage{State: findings.PackageUsed, Function: joinNames(functions), Reason: FunctionNotSeen, Locations: importLines(imports)}
	}
	return findings.Usage{State: findings.PackageUsed, Function: joinNames(functions), Reason: FunctionNotTraceable, Locations: importLines(imports)}
}

// modulePath returns the module of the package that is imported, without
// extension: "fp/merge" for "lodash/fp/merge.js", or "" for the package itself.
func modulePath(u sourcescan.Usage) string {
	spec, _, _ := strings.Cut(u.Specifier, "?")
	module := strings.Trim(strings.TrimPrefix(spec, u.Package), "/")
	for _, ext := range []string{".js", ".cjs", ".mjs"} {
		if short, ok := strings.CutSuffix(module, ext); ok {
			return short
		}
	}
	return module
}

// lodashWrappers are the members of lodash that return lodash or a wrapper with
// all its functions.
var lodashWrappers = map[string]bool{"chain": true, "noConflict": true, "runInContext": true, "prototype": true, "mixin": true}

// lodashIndexes are the modules of lodash that hold more than one function. Any
// other module is the function with its name.
var lodashIndexes = map[string]bool{
	"lodash": true, "lodash.min": true, "core": true, "core.min": true, "lodash.fp": true, "lodash.fp.min": true,
	"index": true, "fp": true, "convert": true, "placeholder": true, "wrapperLodash": true, "array": true, "collection": true,
	"date": true, "function": true, "lang": true, "math": true, "number": true, "object": true, "seq": true,
	"string": true, "support": true, "util": true, "utility": true,
}

// isTraceable tells whether the members of an import are all the functions of the
// package that it can reach.
func isTraceable(pkg, module string, u sourcescan.Usage) bool {
	if pkg == "lodash" {
		base := module[strings.LastIndex(module, "/")+1:]
		if base != "" && !lodashIndexes[base] && !lodashWrappers[base] && !strings.HasPrefix(base, "_") {
			return true
		}
		if slices.ContainsFunc(u.Members, func(m jsimports.Member) bool { return lodashWrappers[m.Name] }) {
			return false
		}
	}
	return !u.WholeUse
}

func importLines(imports []sourcescan.Usage) []findings.UsageLocation {
	var out []findings.UsageLocation
	for _, u := range imports {
		out = append(out, findings.UsageLocation{File: u.File, Line: u.Line})
	}
	return out
}

func joinNames(functions []vulnfuncs.Function) string {
	var names []string
	for _, f := range functions {
		names = append(names, f.Name)
	}
	slices.Sort(names)
	return strings.Join(slices.Compact(names), ", ")
}
