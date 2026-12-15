package recon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

// maxLockfileSize bounds memory use while reading a Node lockfile.
var maxLockfileSize int64 = 64 << 20

// lockPackage is one installed package, keyed by its install path
// (node_modules/a/node_modules/b) regardless of the lockfile version.
type lockPackage struct {
	name, version string
	dev, link     bool
	requires      []string // install names, resolved like Node's module lookup
}

type lockV1Dep struct {
	Version      string               `json:"version"`
	Dev          bool                 `json:"dev"`
	Requires     map[string]string    `json:"requires"`
	Dependencies map[string]lockV1Dep `json:"dependencies"`
}

type lockV2Package struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Dev                  bool              `json:"dev"`
	Link                 bool              `json:"link"`
	Dependencies         map[string]string `json:"dependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

// nodeLockfiles lists the lockfiles read next to a package.json, in order of
// preference: the first one present wins.
var nodeLockfiles = []struct {
	file  string
	parse func(p project, data []byte) (*nodeLock, error)
}{
	{"package-lock.json", func(_ project, data []byte) (*nodeLock, error) {
		pkgs, err := parseNPMLock(data)
		if err != nil {
			return nil, err
		}
		return npmTreeLock(pkgs), nil
	}},
	{"pnpm-lock.yaml", func(p project, data []byte) (*nodeLock, error) { return parsePNPMLock(p, data) }},
	{"yarn.lock", func(p project, data []byte) (*nodeLock, error) { return parseYarnLock(p, data) }},
}

// nodeLock is a parsed lockfile. resolve returns the key of the package that
// the package keyed from loads for name; from == "" is the project root.
type nodeLock struct {
	pkgs    map[string]lockPackage
	resolve func(from, name string) (string, bool)
}

func npmTreeLock(pkgs map[string]lockPackage) *nodeLock {
	return &nodeLock{pkgs: pkgs, resolve: func(from, name string) (string, bool) {
		return resolveInstall(pkgs, from, name)
	}}
}

// readNodeLock reads the preferred lockfile next to a package.json.
// It returns nil when there is none.
func readNodeLock(p project, dir string) (*nodeLock, error) {
	for _, lf := range nodeLockfiles {
		path := filepath.Join(dir, lf.file)
		data, err := readManifest(path, maxLockfileSize)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read lockfile %q: %w", path, err)
		}
		lock, err := lf.parse(p, data)
		if err != nil {
			return nil, fmt.Errorf("lockfile %q: %w", path, err)
		}
		return lock, nil
	}
	return nil, nil
}

func parseNPMLock(data []byte) (map[string]lockPackage, error) {
	var raw struct {
		LockfileVersion *int                     `json:"lockfileVersion"`
		Packages        map[string]lockV2Package `json:"packages"`
		Dependencies    json.RawMessage          `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse package-lock.json: %w", err)
	}
	if raw.LockfileVersion == nil {
		return nil, fmt.Errorf("package-lock.json: missing lockfileVersion")
	}
	pkgs := map[string]lockPackage{}
	switch v := *raw.LockfileVersion; v {
	case 1:
		var deps map[string]lockV1Dep
		if len(raw.Dependencies) > 0 {
			if err := json.Unmarshal(raw.Dependencies, &deps); err != nil {
				return nil, fmt.Errorf("parse package-lock.json dependencies: %w", err)
			}
		}
		flattenV1("", deps, pkgs)
	case 2, 3:
		// Version 2 also carries the v1 tree for old npm clients; packages is authoritative.
		if raw.Packages == nil {
			return nil, fmt.Errorf("package-lock.json: lockfileVersion %d without packages", v)
		}
		for key, e := range raw.Packages {
			name, ok := installName(key)
			if !ok {
				continue // the root ("") and workspace sources are not installed packages
			}
			if e.Name != "" {
				name = e.Name // aliased install (npm:real@version)
			}
			pkg := lockPackage{name: name, version: e.Version, dev: e.Dev, link: e.Link}
			for _, group := range []map[string]string{e.Dependencies, e.OptionalDependencies, e.PeerDependencies} {
				for req := range group {
					pkg.requires = append(pkg.requires, req)
				}
			}
			pkgs[key] = pkg
		}
	default:
		return nil, fmt.Errorf("package-lock.json: unsupported lockfileVersion %d", v)
	}
	for key, pkg := range pkgs {
		if !pkg.link && (strings.TrimSpace(pkg.name) == "" || strings.TrimSpace(pkg.version) == "") {
			return nil, fmt.Errorf("package-lock.json: package %q has no name or version", key)
		}
		sort.Strings(pkg.requires)
		pkgs[key] = pkg
	}
	return pkgs, nil
}

func flattenV1(parent string, deps map[string]lockV1Dep, out map[string]lockPackage) {
	prefix := ""
	if parent != "" {
		prefix = parent + "/"
	}
	for installed, d := range deps {
		key := prefix + "node_modules/" + installed
		pkg := lockPackage{name: installed, version: d.Version, dev: d.Dev}
		switch {
		case strings.HasPrefix(d.Version, "file:"):
			// v1 records workspaces and local links as file: specs instead of link: true.
			pkg.link = true
		case strings.HasPrefix(d.Version, "npm:"):
			spec := strings.TrimPrefix(d.Version, "npm:")
			if at := strings.LastIndex(spec, "@"); at > 0 {
				pkg.name, pkg.version = spec[:at], spec[at+1:]
			}
		}
		for req := range d.Requires {
			pkg.requires = append(pkg.requires, req)
		}
		out[key] = pkg
		flattenV1(key, d.Dependencies, out)
	}
}

// installName returns the package name for a node_modules install path.
func installName(key string) (string, bool) {
	const dir = "node_modules/"
	i := strings.LastIndex(key, dir)
	if i < 0 || (i > 0 && key[i-1] != '/') {
		return "", false
	}
	name := key[i+len(dir):]
	return name, name != ""
}

// resolveInstall finds the package that `from` loads for name, walking up the
// nested node_modules directories as Node does. from == "" is the project root.
func resolveInstall(pkgs map[string]lockPackage, from, name string) (string, bool) {
	for {
		prefix := ""
		if from != "" {
			prefix = from + "/"
		}
		if _, ok := pkgs[prefix+"node_modules/"+name]; ok {
			return prefix + "node_modules/" + name, true
		}
		if from == "" {
			return "", false
		}
		if i := strings.LastIndex(from, "/node_modules/"); i >= 0 {
			from = from[:i]
		} else {
			from = ""
		}
	}
}

// applyNodeLock replaces declared ranges with installed versions and adds one
// dependency per distinct transitive name@version. Linked entries (workspaces
// and local packages) are skipped: they are project source, not published
// packages, so their own requirements attach to the component instead.
func applyNodeLock(p project, lock *nodeLock) project {
	pkgs := lock.pkgs
	type lockNode struct {
		name, version string
		direct        bool
		directScopes  map[string]bool
		lockScopes    map[string]bool
		declared      map[string]bool
		parents       map[string]bool
	}
	nodes := map[string]*lockNode{}
	get := func(name, version string) (*lockNode, string) {
		key := name + "@" + version
		n, ok := nodes[key]
		if !ok {
			n = &lockNode{name: name, version: version, directScopes: map[string]bool{}, lockScopes: map[string]bool{},
				declared: map[string]bool{}, parents: map[string]bool{}}
			nodes[key] = n
		}
		return n, key
	}
	markDirect := func(n *lockNode, d dependency) {
		n.direct = true
		n.parents[""] = true
		n.declared[d.version] = true
		for _, s := range strings.Split(d.attrs["scope"], ",") {
			if s != "" {
				n.directScopes[s] = true
			}
		}
	}

	var manifestOnly []dependency
	for _, d := range p.deps {
		key, ok := lock.resolve("", d.name)
		pkg := pkgs[key]
		if !ok || pkg.link {
			manifestOnly = append(manifestOnly, d)
			continue
		}
		n, _ := get(pkg.name, pkg.version)
		markDirect(n, d)
	}
	paths := make([]string, 0, len(pkgs))
	for path := range pkgs {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		pkg := pkgs[path]
		if pkg.link {
			continue
		}
		n, key := get(pkg.name, pkg.version)
		if pkg.dev {
			n.lockScopes["dev"] = true
		} else {
			n.lockScopes["prod"] = true
		}
		for _, req := range pkg.requires {
			childPath, ok := lock.resolve(path, req)
			if !ok || pkgs[childPath].link {
				continue
			}
			child, childKey := get(pkgs[childPath].name, pkgs[childPath].version)
			if childKey != key {
				child.parents[key] = true
			}
		}
	}

	var deps []dependency
	for _, d := range manifestOnly {
		if n, ok := nodes[d.name+"@"+d.version]; ok {
			// An exact declaration that also matches an installed package is that package.
			markDirect(n, d)
			continue
		}
		deps = append(deps, d)
	}
	keys := make([]string, 0, len(nodes))
	for key := range nodes {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if p.parents == nil {
		p.parents = map[string][]string{}
	}
	for _, key := range keys {
		n := nodes[key]
		attrs := map[string]string{"version_source": "lockfile"}
		scopes := n.lockScopes
		if n.direct {
			scopes = n.directScopes
			attrs["declared"] = joinSorted(n.declared)
		} else {
			attrs["indirect"] = "true"
		}
		var scope []string
		for _, s := range []string{"prod", "dev"} {
			if scopes[s] {
				scope = append(scope, s)
			}
		}
		attrs["scope"] = strings.Join(scope, ",")
		if len(n.parents) == 0 {
			n.parents[""] = true // required only by skipped links, or extraneous
		}
		parents := make([]string, 0, len(n.parents))
		for parent := range n.parents {
			parents = append(parents, parent)
		}
		sort.Strings(parents)
		p.parents[key] = parents
		deps = append(deps, dependency{name: n.name, version: n.version, attrs: attrs})
	}
	p.deps = deps
	return p
}

func joinSorted(set map[string]bool) string {
	values := make([]string, 0, len(set))
	for v := range set {
		values = append(values, v)
	}
	sort.Strings(values)
	return strings.Join(values, "; ")
}

// keyedLock builds a nodeLock for lockfiles that name the exact package each
// requirement resolves to (yarn, pnpm) instead of laying out node_modules.
// edges maps a package key, or "" for the project, to its requirements by
// name. Such lockfiles do not say which packages only development needs, so
// a package is dev when no production dependency of p reaches it.
func keyedLock(p project, pkgs map[string]lockPackage, edges map[string]map[string]string) *nodeLock {
	resolve := func(from, name string) (string, bool) {
		key, ok := edges[from][name]
		if !ok {
			return "", false
		}
		_, ok = pkgs[key]
		return key, ok
	}
	reach := func(scope string) map[string]bool {
		seen := map[string]bool{}
		var queue []string
		for _, d := range p.deps {
			if !strings.Contains(","+d.attrs["scope"]+",", ","+scope+",") {
				continue
			}
			if key, ok := resolve("", d.name); ok && !seen[key] {
				seen[key] = true
				queue = append(queue, key)
			}
		}
		for len(queue) > 0 {
			from := queue[0]
			queue = queue[1:]
			for name := range edges[from] {
				if key, ok := resolve(from, name); ok && !seen[key] {
					seen[key] = true
					queue = append(queue, key)
				}
			}
		}
		return seen
	}
	prod, dev := reach("prod"), reach("dev")
	for key, pkg := range pkgs {
		pkg.requires = nil
		for name := range edges[key] {
			pkg.requires = append(pkg.requires, name)
		}
		sort.Strings(pkg.requires)
		pkg.dev = dev[key] && !prod[key]
		pkgs[key] = pkg
	}
	return &nodeLock{pkgs: pkgs, resolve: resolve}
}

// splitSpec splits "name@rest" where name may be scoped ("@scope/name").
func splitSpec(spec string) (name, rest string, ok bool) {
	start := 0
	if strings.HasPrefix(spec, "@") {
		start = 1
	}
	at := strings.Index(spec[start:], "@")
	if at < 0 {
		return "", "", false
	}
	at += start
	if at <= start {
		return "", "", false
	}
	return spec[:at], spec[at+1:], true
}
