package recon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

func init() {
	registerManifest(manifestKind{name: "Cargo.toml", ecosystem: "cargo", parse: scanCargo})
}

// cargoLockLimit bounds memory use while reading Cargo.lock.
var cargoLockLimit int64 = 64 << 20

// cratesIOSources are the Cargo.lock sources of the public crates.io registry
// (git index and sparse protocol).
var cratesIOSources = map[string]bool{
	"registry+https://github.com/rust-lang/crates.io-index": true,
	"sparse+https://index.crates.io/":                       true,
}

type cargoManifest struct {
	name      string
	workspace bool
	bins      []cargoBin
}

type cargoBin struct{ name, path string }

type cargoLockPackage struct {
	name, version, source string
	deps                  []string // "name", "name version" or "name version (source)"
}

// scanCargo reads Cargo.toml for the component name and entrypoints, and the
// sibling Cargo.lock for exact dependency versions. Cargo.toml requirements
// are not read: without a lockfile the component has no dependencies.
func scanCargo(_ context.Context, dir string, data []byte) (project, error) {
	m, err := parseCargoManifest(data)
	if err != nil {
		return project{}, err
	}
	p := project{ecosystem: "cargo", name: m.name, attrs: map[string]string{}}
	if p.name == "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return p, fmt.Errorf("resolve workspace name: %w", err)
		}
		p.name = filepath.Base(abs)
		p.attrs["workspace"] = "true"
	}
	if p.entries, err = cargoEntrypoints(dir, m); err != nil {
		return p, err
	}
	lockPath := filepath.Join(dir, "Cargo.lock")
	lock, err := readManifest(lockPath, cargoLockLimit)
	if errors.Is(err, fs.ErrNotExist) {
		p.attrs["lockfile"] = "missing"
		return p, nil
	}
	if err != nil {
		return p, fmt.Errorf("read lockfile %q: %w", lockPath, err)
	}
	pkgs, err := parseCargoLock(lock)
	if err != nil {
		return p, fmt.Errorf("lockfile %q: %w", lockPath, err)
	}
	p.deps = cargoDependencies(m.name, pkgs)
	return p, nil
}

func parseCargoManifest(data []byte) (cargoManifest, error) {
	var m cargoManifest
	doc, err := parseTOML(data)
	if err != nil {
		return m, fmt.Errorf("parse Cargo.toml: %w", err)
	}
	if _, present := doc["package"]; present {
		pkg, ok := tomlSubtable(doc, "package")
		name, _ := tomlString(pkg, "name")
		if !ok || strings.TrimSpace(name) == "" {
			return m, errors.New("Cargo.toml: [package] has no name")
		}
		m.name = name
	}
	_, m.workspace = tomlSubtable(doc, "workspace")
	if _, present := doc["bin"]; present {
		list, ok := doc["bin"].([]any)
		if !ok {
			return m, errors.New("Cargo.toml: bin must be an array of tables")
		}
		for i, item := range list {
			bin, ok := item.(tomlTable)
			if !ok {
				return m, fmt.Errorf("Cargo.toml: bin %d is not a table", i+1)
			}
			name, _ := tomlString(bin, "name")
			binPath, _ := tomlString(bin, "path")
			m.bins = append(m.bins, cargoBin{name: name, path: binPath})
		}
	}
	if m.name == "" && !m.workspace {
		return m, errors.New("Cargo.toml: missing [package] name")
	}
	return m, nil
}

// cargoEntrypoints lists the [[bin]] targets and src/main.rs that exist in dir.
func cargoEntrypoints(dir string, m cargoManifest) ([]entrypoint, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open Rust source root: %w", err)
	}
	defer root.Close()
	exists := func(name string) bool {
		info, err := root.Lstat(name)
		return err == nil && info.Mode().IsRegular()
	}
	seen := map[string]bool{}
	var entries []entrypoint
	add := func(file, source string) {
		if !seen[file] {
			seen[file] = true
			entries = append(entries, entrypoint{path: file, source: source})
		}
	}
	for _, bin := range m.bins {
		if bin.path != "" {
			file, err := cargoRelativePath(bin.path)
			if err != nil {
				return nil, err
			}
			add(file, "")
			continue
		}
		if bin.name != "" && !strings.ContainsAny(bin.name, `/\:`) {
			for _, file := range []string{"src/bin/" + bin.name + ".rs", "src/bin/" + bin.name + "/main.rs"} {
				if exists(file) {
					add(file, "")
					break
				}
			}
		}
	}
	if exists("src/main.rs") {
		add("src/main.rs", "")
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].path < entries[j].path })
	return entries, nil
}

func cargoRelativePath(s string) (string, error) {
	clean := path.Clean(strings.ReplaceAll(s, `\`, "/"))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || path.IsAbs(clean) || strings.Contains(clean, ":") {
		return "", fmt.Errorf("Cargo.toml: [[bin]] path must be a relative file path: %q", s)
	}
	return clean, nil
}

func parseCargoLock(data []byte) ([]cargoLockPackage, error) {
	doc, err := parseTOML(data)
	if err != nil {
		return nil, fmt.Errorf("parse Cargo.lock: %w", err)
	}
	tables, err := lockPackages(doc, "Cargo.lock")
	if err != nil {
		return nil, err
	}
	var pkgs []cargoLockPackage
	for _, t := range tables {
		name, _ := tomlString(t, "name")
		version, _ := tomlString(t, "version")
		if strings.TrimSpace(name) == "" || strings.TrimSpace(version) == "" {
			return nil, fmt.Errorf("Cargo.lock: package %d has no name or version", len(pkgs)+1)
		}
		pkg := cargoLockPackage{name: name, version: version}
		if source, ok := t["source"]; ok {
			if pkg.source, ok = source.(string); !ok || pkg.source == "" {
				return nil, fmt.Errorf("Cargo.lock: package %q has an invalid source", name)
			}
		}
		if deps, ok := t["dependencies"]; ok {
			list, ok := deps.([]any)
			if !ok {
				return nil, fmt.Errorf("Cargo.lock: package %q dependencies must be an array", name)
			}
			for _, d := range list {
				s, ok := d.(string)
				if !ok || strings.TrimSpace(s) == "" {
					return nil, fmt.Errorf("Cargo.lock: package %q has an invalid dependency", name)
				}
				pkg.deps = append(pkg.deps, s)
			}
		}
		pkgs = append(pkgs, pkg)
	}
	return pkgs, nil
}

// cargoDependencies turns locked packages into dependencies. Only crates.io
// packages keep their exact version; git, path and other registry packages
// get a "<kind>:<version>" version so they surface as gaps instead of being
// matched against crates.io advisories for a crate of the same name.
func cargoDependencies(rootName string, pkgs []cargoLockPackage) []dependency {
	direct := map[string]bool{}
	for _, pkg := range pkgs {
		if pkg.source == "" && (rootName == "" || pkg.name == rootName) {
			for _, d := range pkg.deps {
				// An entry names a version only when several versions are locked.
				if fields := strings.Fields(d); len(fields) > 1 {
					direct[fields[0]+" "+fields[1]] = true
				} else {
					direct[fields[0]] = true
				}
			}
		}
	}
	seen := map[string]bool{}
	var deps []dependency
	for _, pkg := range pkgs {
		if pkg.source == "" && pkg.name == rootName {
			continue // the component itself
		}
		version := pkg.version
		attrs := map[string]string{"version_source": "lockfile"}
		if !cratesIOSources[pkg.source] {
			kind := "path"
			if pkg.source != "" {
				kind, _, _ = strings.Cut(pkg.source, "+")
				attrs["source"] = pkg.source
			}
			attrs["locked_version"] = pkg.version
			version = kind + ":" + pkg.version
		}
		key := pkg.name + "@" + version
		if seen[key] {
			continue
		}
		seen[key] = true
		if !direct[pkg.name+" "+pkg.version] && !direct[pkg.name] {
			attrs["indirect"] = "true"
		}
		deps = append(deps, dependency{name: pkg.name, version: version, attrs: attrs})
	}
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].name != deps[j].name {
			return deps[i].name < deps[j].name
		}
		return deps[i].version < deps[j].version
	})
	return deps
}
