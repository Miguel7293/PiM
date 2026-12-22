package reach

import (
	"cmp"
	"encoding/json"
	"path"
	"slices"
	"strings"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/sourcescan"
)

// dependencies is the npm part of the structure graph.
type dependencies struct {
	nodes   map[string]graph.Node
	byLabel map[string][]string
	// requiredBy has, for each node, those that depend on it. The project itself
	// is not among them.
	requiredBy map[string][]string
	// direct are the nodes that the project requires, workspaces included.
	direct map[string]bool
	// locked is set if the graph comes from a lockfile, so that it has every
	// installed version.
	locked bool
}

func newDependencies(g *graph.StructureGraph) *dependencies {
	d := &dependencies{nodes: make(map[string]graph.Node), byLabel: make(map[string][]string),
		requiredBy: make(map[string][]string), direct: make(map[string]bool)}
	for _, n := range g.Nodes() {
		if n.Kind != graph.Dependency || n.Attrs["ecosystem"] != ecosystem {
			continue
		}
		d.nodes[n.ID] = n
		d.byLabel[n.Label] = append(d.byLabel[n.Label], n.ID)
		d.locked = d.locked || n.Attrs["version_source"] == "lockfile"
	}
	for _, e := range g.Edges() {
		if _, ok := d.nodes[e.To]; !ok || e.Kind != graph.DependsOn {
			continue
		}
		if _, ok := d.nodes[e.From]; ok {
			d.requiredBy[e.To] = append(d.requiredBy[e.To], e.From)
		} else {
			d.direct[e.To] = true
		}
	}
	return d
}

// addDirect marks what the workspaces declare: the graph only links to the
// project what nothing else requires.
func (d *dependencies) addDirect(p *project) {
	for dir, m := range p.manifests {
		if m == nil || p.foreign(dir) {
			continue
		}
		for name, specs := range m.deps {
			for _, spec := range specs {
				for _, id := range d.byLabel[realName(name, spec)] {
					d.direct[id] = true
				}
			}
		}
	}
}

type ancestor struct {
	id       string
	distance int
}

// ancestors returns every node that leads to id, the closest first and then by
// name. id is not among them, even in a cycle.
func (d *dependencies) ancestors(id string) []ancestor {
	seen := map[string]bool{id: true}
	var out []ancestor
	level := []string{id}
	for distance := 1; len(level) > 0; distance++ {
		var next []string
		for _, node := range level {
			for _, from := range d.requiredBy[node] {
				if !seen[from] {
					seen[from] = true
					next = append(next, from)
					out = append(out, ancestor{from, distance})
				}
			}
		}
		level = next
	}
	slices.SortFunc(out, func(a, b ancestor) int {
		return cmp.Or(a.distance-b.distance, strings.Compare(a.id, b.id))
	})
	return out
}

// resolution is what an import refers to.
type resolution struct {
	// nodes is the one node if certain, or those that it may be.
	nodes   []string
	certain bool
	// declared is set if a package.json declares the import.
	declared bool
	// reason says why it is not certain.
	reason string
}

func (d *dependencies) resolve(p *project, u sourcescan.Usage) resolution {
	if u.Package == "" {
		return resolution{}
	}
	if builtinModule(u.Specifier) {
		return resolution{nodes: d.byLabel[u.Package], reason: BuiltinName}
	}
	var specs []string
	unsure, declaredIn := false, ""
	for _, dir := range parents(u.PackageDir) {
		m, ok := p.manifests[dir]
		if !ok {
			continue
		}
		unsure = unsure || m == nil || p.foreign(dir)
		if m != nil && len(m.deps[u.Package]) > 0 {
			specs, declaredIn = m.deps[u.Package], dir
			break
		}
	}
	res := resolution{declared: len(specs) > 0, reason: VersionUnresolved}
	named := slices.Clone(d.byLabel[u.Package])
	for _, spec := range specs {
		for _, id := range d.byLabel[realName(u.Package, spec)] {
			if !slices.Contains(named, id) {
				named = append(named, id)
			}
		}
	}
	if unsure {
		res.nodes = named
		return res
	}
	if p.lock != nil {
		if e, ok := p.installed(u.PackageDir, u.Package); ok {
			if e.Link {
				return resolution{} // code of the project, which is read on its own
			}
			id := "dependency:" + ecosystem + ":" + e.Name + "@" + e.Version
			if _, ok := d.nodes[id]; ok {
				res.nodes, res.certain = []string{id}, true
				return res
			}
		}
		res.nodes = named
		return res
	}

	if declaredIn == "." {
		// recon keeps the range next to the version that it resolved.
		var exact []string
		for id := range d.direct {
			n := d.nodes[id]
			for _, spec := range specs {
				if n.Label == realName(u.Package, spec) && slices.Contains(strings.Split(n.Attrs["declared"], "; "), spec) &&
					!slices.Contains(exact, id) {
					exact = append(exact, id)
				}
			}
		}
		if len(exact) == 1 {
			res.nodes, res.certain = exact, true
			return res
		}
	}
	res.nodes = named
	if res.declared {
		// The name in the range is the package; the alias is not.
		res.nodes = nil
		for _, spec := range specs {
			for _, id := range d.byLabel[realName(u.Package, spec)] {
				if !slices.Contains(res.nodes, id) {
					res.nodes = append(res.nodes, id)
				}
			}
		}
	}
	res.certain = d.locked && len(res.nodes) == 1
	if len(res.nodes) == 0 && res.declared {
		// A repository or a file may install a package with any name.
		for id := range d.direct {
			for _, spec := range specs {
				if strings.ContainsAny(spec, ":/") && slices.Contains(strings.Split(d.nodes[id].Attrs["declared"], "; "), spec) {
					res.nodes = append(res.nodes, id)
				}
			}
		}
	}
	return res
}

// builtins are the modules of Node.js without a prefix. npm has packages with
// some of these names.
var builtins = map[string]bool{}

func init() {
	for _, name := range strings.Fields(`assert async_hooks buffer child_process cluster console constants crypto dgram
		diagnostics_channel dns domain events fs http http2 https inspector module net os path perf_hooks process
		punycode querystring readline repl stream string_decoder sys timers tls trace_events tty url util v8 vm wasi
		worker_threads zlib assert/strict dns/promises fs/promises inspector/promises path/posix path/win32
		readline/promises stream/consumers stream/promises stream/web timers/promises util/types`) {
		builtins[name] = true
	}
}

// builtinModule tells whether Node.js resolves a specifier to its own module.
// "punycode/" is the way to ask for the package.
func builtinModule(specifier string) bool { return builtins[specifier] }

// shortened are the packages that tools load by a part of their name, as in the
// plugins of ESLint and Babel.
var shortened = []string{
	"eslint-plugin-", "eslint-config-", "eslint-import-resolver-", "eslint-formatter-", "babel-plugin-", "babel-preset-",
	"karma-", "gulp-", "grunt-", "jest-environment-", "jest-runner-", "jest-watch-", "mocha-", "postcss-", "remark-",
	"rehype-", "stylelint-config-", "stylelint-", "tslint-", "plugin-", "preset-", "coverage-", "config-",
}

// loaders are the tools that load every installed package with a prefix.
var loaders = map[string][]string{
	"karma-": {"karma"}, "gulp-": {"gulp-load-plugins"}, "grunt-": {"load-grunt-tasks", "jit-grunt"},
}

// aliases returns the ways to write the name of a package to load it.
func aliases(name string) []string {
	out := []string{name}
	scope, base := "", name
	if strings.HasPrefix(name, "@") {
		if s, b, ok := strings.Cut(name, "/"); ok {
			scope, base = s+"/", b
		}
	}
	if scope != "" && slices.Contains([]string{"eslint-plugin", "eslint-config", "babel-plugin", "babel-preset"}, base) {
		out = append(out, strings.TrimSuffix(scope, "/"))
	}
	for _, prefix := range shortened {
		if short, ok := strings.CutPrefix(base, prefix); ok && short != "" {
			out = append(out, scope+short, short)
			out = append(out, loaders[prefix]...)
		}
	}
	if short, ok := strings.CutSuffix(base, "-loader"); ok && short != "" {
		out = append(out, scope+short)
	}
	return out
}

// terms returns the names that in a text may mean that a node is loaded: its own,
// those it is installed with and its commands.
func (d *dependencies) terms(p *project, id string) []string {
	n := d.nodes[id]
	out := aliases(n.Label)
	for _, m := range p.manifests {
		if m == nil {
			continue
		}
		for name, specs := range m.deps {
			for _, spec := range specs {
				if name != n.Label && realName(name, spec) == n.Label {
					out = append(out, aliases(name)...)
				}
			}
		}
	}
	for key, e := range p.lock {
		_, installedAs, ok := cutLast(key, "node_modules/")
		if !ok || cmp.Or(e.Name, installedAs) != n.Label || e.Version != n.Attrs["version"] {
			continue
		}
		if installedAs != n.Label {
			out = append(out, aliases(installedAs)...)
		}
		var commands map[string]string
		if json.Unmarshal(e.Bin, &commands) == nil {
			for command := range commands {
				out = append(out, command)
			}
		} else if len(e.Bin) > 0 {
			out = append(out, path.Base(n.Label))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func cutLast(s, sep string) (before, after string, ok bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

// searchTerms returns the terms of the vulnerable packages and of the direct
// dependencies that bring them.
func (d *dependencies) searchTerms(p *project, npm []findings.Finding) []string {
	wanted := make(map[string]bool)
	done := make(map[string]bool)
	for _, f := range npm {
		if done[f.ComponentID] {
			continue
		}
		done[f.ComponentID] = true
		wanted[f.ComponentID] = true
		for _, a := range d.ancestors(f.ComponentID) {
			if d.direct[a.id] {
				wanted[a.id] = true
			}
		}
	}
	var out []string
	for id := range wanted {
		if _, ok := d.nodes[id]; ok {
			out = append(out, d.terms(p, id)...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
