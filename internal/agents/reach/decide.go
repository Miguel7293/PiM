package reach

import (
	"context"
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

	// imports are those of the product, by the node that they certainly load.
	imports map[string][]sourcescan.Usage
	// maybe has the nodes that an import of the product may load, and why it is
	// not certain.
	maybe map[string]string
	// mentioned are the nodes with a name that the product has as text.
	mentioned map[string]bool

	// These have, for each node, the closest one that leads to it, itself
	// included, with a property: a declared import, a doubtful one, any, a direct
	// dependency that is mentioned or one that is implicit, a command that is run,
	// and an import that does not count.
	byDeclared, byMaybe, byImport, byMention, byImplicit, byCommand, byTest, byType map[string]string

	noCode bool
	// doubt is why nothing can be said to be unused, or "".
	doubt string
}

func newDecider(ctx context.Context, catalog *vulnfuncs.Catalog, deps *dependencies, proj *project, res sourcescan.Result) (*decider, error) {
	d := &decider{catalog: catalog, deps: deps, imports: make(map[string][]sourcescan.Usage), maybe: make(map[string]string),
		mentioned: make(map[string]bool), noCode: res.ProductFiles == 0}

	type fileName struct{ file, name string }
	typeImports := make(map[fileName]int)
	declared, inTests, asTypes := make(map[string]bool), make(map[string]bool), make(map[string]bool)
	loads := false // whether the product loads some package
	for i, u := range res.Usages {
		if i%1024 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if u.TypeOnly {
			typeImports[fileName{u.File, u.Package}]++
		}
		to := deps.resolve(proj, u)
		loads = loads || !u.Test && !u.TypeOnly && len(to.nodes) > 0 && to.reason != BuiltinName
		for _, id := range to.nodes {
			switch {
			case u.Test:
				inTests[id] = true
			case u.TypeOnly:
				asTypes[id] = true
			case !to.certain:
				if d.maybe[id] == "" || to.reason == VersionUnresolved {
					d.maybe[id] = to.reason
				}
			default:
				d.imports[id] = append(d.imports[id], u)
				declared[id] = declared[id] || to.declared
			}
		}
	}
	inText := make(map[string]bool)
	for _, m := range res.Mentions {
		// The import of a type names the package once and does not load it.
		if !m.Test && (m.Count == 0 || m.Count > typeImports[fileName{m.File, m.Name}]) {
			inText[m.Name] = true
		}
	}
	isInText := func(name string) bool { return inText[name] }
	for label, ids := range deps.byLabel {
		any := slices.ContainsFunc(deps.labelTerms(label), isInText)
		for _, id := range ids {
			if any || slices.ContainsFunc(deps.names[id], isInText) {
				d.mentioned[id] = true
			}
		}
	}
	commands := deps.run(proj)

	for _, search := range []struct {
		result *map[string]string
		source func(id string) bool
	}{
		{&d.byDeclared, func(id string) bool { return deps.direct[id] && declared[id] }},
		{&d.byMaybe, func(id string) bool { return d.maybe[id] != "" }},
		{&d.byImport, func(id string) bool { return len(d.imports[id]) > 0 }},
		{&d.byMention, func(id string) bool { return deps.direct[id] && d.mentioned[id] }},
		{&d.byImplicit, func(id string) bool { return deps.direct[id] && implicit[deps.nodes[id].Label] }},
		{&d.byCommand, func(id string) bool { return commands[id] }},
		{&d.byTest, func(id string) bool { return inTests[id] }},
		{&d.byType, func(id string) bool { return asTypes[id] }},
	} {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		*search.result = deps.nearest(search.source)
	}

	d.doubt = projectDoubt(ctx, proj, deps, res)
	if d.doubt == "" && !proj.peers && (loads || len(commands) > 0) {
		d.doubt = DependenciesUnknown
	}
	return d, ctx.Err()
}

// projectDoubt returns why the search may have missed a use of any package. If ctx
// is done the answer may be wrong.
func projectDoubt(ctx context.Context, p *project, deps *dependencies, res sourcescan.Result) string {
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
	case slices.ContainsFunc(res.SkippedDirs, func(dir string) bool { return ctx.Err() != nil || !p.generatedFolder(dir) }):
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
	if via, ok := d.byDeclared[id]; ok {
		return findings.Usage{State: findings.ViaDependency, Via: d.deps.nodes[via].Label, Locations: importLines(d.imports[via])}
	}
	if reason := d.doubtAbout(id); reason != "" {
		return unknown(reason)
	}

	_, tests := d.byTest[id]
	_, types := d.byType[id]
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
func (d *decider) doubtAbout(id string) string {
	has := func(nearest map[string]string) bool { _, ok := nearest[id]; return ok }
	switch {
	case d.noCode:
		return NoSourceCode
	case has(d.byMaybe):
		return d.maybe[d.byMaybe[id]]
	case has(d.byImport):
		return UndeclaredImport
	case d.mentioned[id]:
		return NameMentioned
	case has(d.byMention), has(d.byCommand):
		return DependencyMentioned
	case implicit[d.deps.nodes[id].Label], has(d.byImplicit):
		return ImplicitUse
	}
	return d.doubt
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
