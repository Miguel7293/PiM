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
	// requires is the opposite.
	requires map[string][]string
	// direct are the nodes that the project requires, workspaces included.
	direct map[string]bool
	// locked is set if the graph comes from a lockfile, so that it has every
	// installed version.
	locked bool
	// declared has the nodes by each range that recon keeps for them.
	declared map[string][]string

	// installedAs has the aliases of each package, names the other names of each
	// node, and commands the nodes that have each command.
	installedAs, names, commands map[string][]string

	resolved map[importKey]resolution // the answers of resolve
}

// importKey is all that the resolution of an import depends on.
type importKey struct {
	dir, pkg string
	builtin  bool
}

func newDependencies(g *graph.StructureGraph) *dependencies {
	d := &dependencies{nodes: make(map[string]graph.Node), byLabel: make(map[string][]string),
		requiredBy: make(map[string][]string), requires: make(map[string][]string), direct: make(map[string]bool),
		declared: make(map[string][]string), installedAs: make(map[string][]string), names: make(map[string][]string),
		commands: make(map[string][]string), resolved: make(map[importKey]resolution)}
	for _, n := range g.Nodes() {
		if n.Kind != graph.Dependency || n.Attrs["ecosystem"] != ecosystem {
			continue
		}
		d.nodes[n.ID] = n
		d.byLabel[n.Label] = append(d.byLabel[n.Label], n.ID)
		for _, spec := range strings.Split(n.Attrs["declared"], "; ") {
			d.declared[spec] = append(d.declared[spec], n.ID)
		}
		d.locked = d.locked || n.Attrs["version_source"] == "lockfile"
	}
	for _, e := range g.Edges() {
		if _, ok := d.nodes[e.To]; !ok || e.Kind != graph.DependsOn {
			continue
		}
		if _, ok := d.nodes[e.From]; ok {
			d.requiredBy[e.To] = append(d.requiredBy[e.To], e.From)
			d.requires[e.From] = append(d.requires[e.From], e.To)
		} else {
			d.direct[e.To] = true
		}
	}
	return d
}

// addProject completes the graph with the files of the project. It marks as
// direct what the workspaces declare: the graph only links to the project what
// nothing else requires.
func (d *dependencies) addProject(p *project) {
	d.addNames(p)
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

// nearest returns, for each node that a source is or leads to, the closest
// source and then the first by name. One pass answers for every node: searching
// from each finding would multiply the size of the graph by their number.
func (d *dependencies) nearest(source func(id string) bool) map[string]string {
	found := make(map[string]string)
	var level []string
	for id := range d.nodes {
		if source(id) {
			found[id] = id
			level = append(level, id)
		}
	}
	for len(level) > 0 {
		next := make(map[string]string)
		for _, id := range level {
			from := found[id]
			for _, to := range d.requires[id] {
				if _, done := found[to]; done {
					continue
				}
				if best, ok := next[to]; !ok || from < best {
					next[to] = from
				}
			}
		}
		level = level[:0]
		for id, from := range next {
			found[id] = from
			level = append(level, id)
		}
	}
	return found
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
	key := importKey{u.PackageDir, u.Package, builtinModule(u.Specifier)}
	res, ok := d.resolved[key]
	if !ok {
		res = d.lookup(p, key)
		d.resolved[key] = res
	}
	return res
}

func (d *dependencies) lookup(p *project, u importKey) resolution {
	if u.builtin {
		return resolution{nodes: d.byLabel[u.pkg], reason: BuiltinName}
	}
	var specs []string
	unsure, declaredIn := false, ""
	for _, dir := range parents(u.dir) {
		m, ok := p.manifests[dir]
		if !ok {
			continue
		}
		unsure = unsure || m == nil || p.foreign(dir)
		if m != nil && len(m.deps[u.pkg]) > 0 {
			specs, declaredIn = m.deps[u.pkg], dir
			break
		}
	}
	res := resolution{declared: len(specs) > 0, reason: VersionUnresolved}
	named := slices.Clone(d.byLabel[u.pkg])
	for _, spec := range specs {
		for _, id := range d.byLabel[realName(u.pkg, spec)] {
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
		if e, ok := p.installed(u.dir, u.pkg); ok {
			if e.Link {
				return resolution{} // code of the project, which is read on its own
			}
			id := nodeID(e.Name, e.Version)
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
		for _, spec := range specs {
			for _, id := range d.declared[spec] {
				if d.direct[id] && d.nodes[id].Label == realName(u.pkg, spec) && !slices.Contains(exact, id) {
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
			for _, id := range d.byLabel[realName(u.pkg, spec)] {
				if !slices.Contains(res.nodes, id) {
					res.nodes = append(res.nodes, id)
				}
			}
		}
	}
	res.certain = d.locked && len(res.nodes) == 1
	if len(res.nodes) == 0 && res.declared {
		// A repository or a file may install a package with any name.
		for _, spec := range specs {
			if !strings.ContainsAny(spec, ":/") {
				continue
			}
			for _, id := range d.declared[spec] {
				if d.direct[id] {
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

// addNames collects the other names that in a text may mean that a node is
// loaded: those it is installed with and its commands.
func (d *dependencies) addNames(p *project) {
	for _, m := range p.manifests {
		if m == nil {
			continue
		}
		for name, specs := range m.deps {
			for _, spec := range specs {
				if label := realName(name, spec); label != name && len(d.byLabel[label]) > 0 {
					d.installedAs[label] = append(d.installedAs[label], name)
				}
			}
		}
	}
	for key, e := range p.lock {
		_, installedAs, ok := cutLast(key, "node_modules/")
		if !ok {
			continue
		}
		label := cmp.Or(e.Name, installedAs)
		id := nodeID(label, e.Version)
		if _, ok := d.nodes[id]; !ok {
			continue
		}
		if installedAs != label {
			d.names[id] = append(d.names[id], aliases(installedAs)...)
		}
		var commands map[string]string
		if json.Unmarshal(e.Bin, &commands) == nil {
			for command := range commands {
				d.names[id] = append(d.names[id], command)
				d.commands[command] = append(d.commands[command], id)
			}
		} else if len(e.Bin) > 0 {
			command := path.Base(label)
			d.names[id] = append(d.names[id], command)
			d.commands[command] = append(d.commands[command], id)
		}
	}
}

func nodeID(name, version string) string {
	return "dependency:" + ecosystem + ":" + name + "@" + version
}

// labelTerms returns the names that may mean any version of a package.
func (d *dependencies) labelTerms(label string) []string {
	out := aliases(label)
	for _, name := range d.installedAs[label] {
		out = append(out, aliases(name)...)
	}
	return out
}

// run returns the nodes whose commands the scripts of the project may run.
// Without a package-lock.json the commands are not known, and a package is taken
// to have one with its name.
func (d *dependencies) run(p *project) map[string]bool {
	out := make(map[string]bool)
	for dir, m := range p.manifests {
		if m == nil || p.foreign(dir) {
			continue
		}
		for _, script := range m.scripts {
			for _, word := range words(script) {
				if plainWords[word] {
					continue
				}
				command := path.Base(word) // node_modules/.bin/tsc
				ids := d.commands[command]
				if p.lock == nil {
					ids = d.byLabel[command]
				}
				for _, id := range ids {
					out[id] = true
				}
			}
		}
	}
	return out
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
func (d *dependencies) searchTerms(npm []findings.Finding) []string {
	seen := make(map[string]bool)
	var queue []string
	add := func(id string) {
		if _, ok := d.nodes[id]; ok && !seen[id] {
			seen[id] = true
			queue = append(queue, id)
		}
	}
	wanted := make(map[string]bool)
	for _, f := range npm {
		wanted[f.ComponentID] = true
		add(f.ComponentID)
	}
	labels := make(map[string]bool)
	var out []string
	for i := 0; i < len(queue); i++ {
		id := queue[i]
		for _, from := range d.requiredBy[id] {
			add(from)
		}
		if !wanted[id] && !d.direct[id] {
			continue
		}
		out = append(out, d.names[id]...)
		if label := d.nodes[id].Label; !labels[label] {
			labels[label] = true
			out = append(out, d.labelTerms(label)...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
