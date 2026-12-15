package recon

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// maxPythonLockSize bounds the Python lockfiles, which can be large.
const maxPythonLockSize int64 = 64 << 20

// Python manifests describe one project in order of preference: a lockfile
// pins every installed package, requirements.txt usually does not.
func init() {
	registerManifest(manifestKind{name: "poetry.lock", ecosystem: "pypi", parse: scanPoetryLock, limit: maxPythonLockSize, priority: 40})
	registerManifest(manifestKind{name: "uv.lock", ecosystem: "pypi", parse: scanUVLock, limit: maxPythonLockSize, priority: 30})
	registerManifest(manifestKind{name: "Pipfile.lock", ecosystem: "pypi", parse: scanPipfileLock, limit: maxPythonLockSize, priority: 20})
	registerManifest(manifestKind{name: "requirements.txt", ecosystem: "pypi", parse: scanRequirements, priority: 10})
}

var pep503Separators = regexp.MustCompile(`[-_. ]+`)

// normalizePyPIName applies PEP 503 normalization, the form OSV uses for
// PyPI package names.
func normalizePyPIName(name string) string {
	return strings.ToLower(pep503Separators.ReplaceAllString(strings.TrimSpace(name), "-"))
}

var pep508Name = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$`)

// validPyPIName reports whether name is a PEP 508 distribution name.
func validPyPIName(name string) bool {
	return pep508Name.MatchString(name)
}

// pyproject is what recon uses from pyproject.toml.
type pyproject struct {
	name    string
	scripts map[string]string // script name -> "module:attr"
	source  map[string]string // script name -> table it came from
}

// readPyproject reads pyproject.toml in dir; ok is false when it is absent.
func readPyproject(dir string) (pyproject, bool, error) {
	var pp pyproject
	file := filepath.Join(dir, "pyproject.toml")
	data, err := readManifest(file, defaultManifestLimit)
	if errors.Is(err, fs.ErrNotExist) {
		return pp, false, nil
	}
	if err != nil {
		return pp, false, fmt.Errorf("read pyproject.toml: %w", err)
	}
	doc, err := parseTOML(data)
	if err != nil {
		return pp, false, fmt.Errorf("parse pyproject.toml: %w", err)
	}
	pp.scripts, pp.source = map[string]string{}, map[string]string{}
	addScripts := func(t tomlTable, source string) {
		scripts, _ := tomlSubtable(t, "scripts")
		for name, value := range scripts {
			if target, ok := value.(string); ok {
				if _, seen := pp.scripts[name]; !seen {
					pp.scripts[name], pp.source[name] = target, source
				}
			}
		}
	}
	if project, ok := tomlSubtable(doc, "project"); ok {
		pp.name, _ = tomlString(project, "name")
		addScripts(project, "project.scripts.")
	}
	if tool, ok := tomlSubtable(doc, "tool"); ok {
		if poetry, ok := tomlSubtable(tool, "poetry"); ok {
			if pp.name == "" {
				pp.name, _ = tomlString(poetry, "name")
			}
			addScripts(poetry, "tool.poetry.scripts.")
		}
	}
	return pp, true, nil
}

var pythonIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// pythonRootEntrypoints are files whose presence at the project root marks
// a Django or ASGI/WSGI application entrypoint.
var pythonRootEntrypoints = []string{"manage.py", "wsgi.py", "asgi.py"}

// pythonProject builds the component for a Python manifest in dir: its name
// comes from pyproject.toml (or fallback, or the folder name) and its
// entrypoints from console scripts and well-known root files. Nothing runs.
func pythonProject(dir, fallback string) (project, error) {
	p := project{attrs: map[string]string{}}
	pp, ok, err := readPyproject(dir)
	if err != nil {
		return p, err
	}
	switch {
	case ok && pp.name != "":
		p.name = normalizePyPIName(pp.name)
	case fallback != "":
		p.name = normalizePyPIName(fallback)
	default:
		abs, err := filepath.Abs(dir)
		if err != nil {
			return p, fmt.Errorf("resolve project folder: %w", err)
		}
		p.name = filepath.Base(abs)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return p, fmt.Errorf("open Python project root: %w", err)
	}
	defer root.Close()
	exists := func(name string) bool {
		info, err := root.Lstat(name)
		return err == nil && info.Mode().IsRegular()
	}
	names := make([]string, 0, len(pp.scripts))
	for name := range pp.scripts {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if file, ok := scriptModuleFile(pp.scripts[name], exists); ok {
			p.entries = append(p.entries, entrypoint{path: file, source: pp.source[name] + name})
		}
	}
	for _, name := range pythonRootEntrypoints {
		if exists(name) {
			p.entries = append(p.entries, entrypoint{path: name})
		}
	}
	return p, nil
}

// scriptModuleFile maps a console script target ("pkg.cli:main") to the
// source file of its module, preferring one that exists in the flat or src
// layout. Targets that are not "module:attr" yield false.
func scriptModuleFile(target string, exists func(string) bool) (string, bool) {
	module, _, _ := strings.Cut(strings.TrimSpace(target), ":")
	module = strings.TrimSpace(module)
	parts := strings.Split(module, ".")
	for _, part := range parts {
		if !pythonIdentifier.MatchString(part) {
			return "", false
		}
	}
	base := path.Join(parts...)
	candidates := []string{base + ".py", base + "/__init__.py", "src/" + base + ".py", "src/" + base + "/__init__.py"}
	for _, c := range candidates {
		if exists(filepath.FromSlash(c)) {
			return c, true
		}
	}
	return candidates[0], true
}

// pythonDep is a dependency found in a Python manifest before deduplication.
type pythonDep struct {
	name, version, scope string
	attrs                map[string]string
}

// addPythonDeps adds deps to p. A name@version listed twice keeps its first
// attributes and the union of its scopes ("prod,dev"), as npm does.
func addPythonDeps(p *project, deps []pythonDep) {
	index := map[string]int{}
	for _, d := range deps {
		key := d.name + "@" + d.version
		if i, ok := index[key]; ok {
			attrs := p.deps[i].attrs
			if d.scope != "" && attrs["scope"] != "" && attrs["scope"] != d.scope {
				attrs["scope"] = "prod,dev"
			}
			continue
		}
		attrs := d.attrs
		if attrs == nil {
			attrs = map[string]string{}
		}
		if d.scope != "" {
			attrs["scope"] = d.scope
		}
		index[key] = len(p.deps)
		p.deps = append(p.deps, dependency{name: d.name, version: d.version, attrs: attrs})
	}
}

// scanPythonLock builds the project for a lockfile whose packages are deps.
func scanPythonLock(dir, fallback string, deps []pythonDep) (project, error) {
	p, err := pythonProject(dir, fallback)
	if err != nil {
		return p, err
	}
	addPythonDeps(&p, deps)
	return p, nil
}
