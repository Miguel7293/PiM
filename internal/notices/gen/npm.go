package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

//go:embed texts/*.txt
var texts embed.FS

type lockPackage struct {
	Version      string
	Integrity    string
	License      string
	Dependencies map[string]string
}

type lockfile struct{ Packages map[string]lockPackage }

func readLock(root string) (lockfile, error) {
	var lock lockfile
	err := readJSON(filepath.Join(root, "web", "package-lock.json"), &lock)
	return lock, err
}

// bundlers are development dependencies that put code of their own in the
// bundle, by the prefix of their virtual modules.
var bundlers = []string{"rolldown", "vite"}

// runtimePackages returns the lock keys that can end up in the bundle: the
// dependencies of the UI, with theirs, and the bundlers.
func (l lockfile) runtimePackages() (map[string]string, error) {
	out := map[string]string{}
	var visit func(from string, dependencies map[string]string) error
	visit = func(from string, dependencies map[string]string) error {
		for name := range dependencies {
			key, ok := l.resolve(from, name)
			if !ok {
				return fmt.Errorf("package-lock.json: %q needs %s, which is missing", from, name)
			}
			if _, seen := out[key]; seen {
				continue
			}
			p := l.Packages[key]
			out[key] = p.Version + " " + p.Integrity
			if err := visit(key, p.Dependencies); err != nil {
				return err
			}
		}
		return nil
	}
	if err := visit("", l.Packages[""].Dependencies); err != nil {
		return nil, err
	}
	for _, name := range bundlers {
		p, ok := l.Packages["node_modules/"+name]
		if !ok {
			return nil, fmt.Errorf("package-lock.json: %s is missing", name)
		}
		out["node_modules/"+name] = p.Version + " " + p.Integrity
	}
	return out, nil
}

// resolve finds a dependency the way Node does: nearest node_modules first.
func (l lockfile) resolve(from, name string) (string, bool) {
	for {
		key := strings.TrimPrefix(from+"/node_modules/"+name, "/")
		if _, ok := l.Packages[key]; ok {
			return key, true
		}
		if from == "" {
			return "", false
		}
		from = strings.TrimSuffix(from[:max(strings.LastIndex(from, "node_modules/"), 0)], "/")
	}
}

// inlined are libraries that a package ships inside its own files, without
// their license. The entry holds only for the version it was reviewed for.
type inlinedLibrary struct{ name, version, source, text string }

var inlined = map[string]struct {
	version   string
	libraries []inlinedLibrary
}{
	// From the imports in cytoscape/src and the devDependencies of its
	// package.json, which rollup merges into dist/cytoscape.esm.mjs.
	"cytoscape": {"3.35.0", []inlinedLibrary{
		{"gl-matrix", "^3.4.3", "https://github.com/toji/gl-matrix", "gl-matrix.txt"},
		{"heap", "^0.2.7", "https://github.com/qiao/heap.js", "heap.txt"},
		{"lodash", "^4.17.21", "https://github.com/lodash/lodash", "lodash.txt"},
	}},
}

var (
	packageKey  = regexp.MustCompile(`^((?:.*/)?node_modules/((?:@[^/]+/)?[^/]+))/`)
	npmLicense  = regexp.MustCompile(`(?i)^(licen[cs]e|copying)(\.(md|txt))?$`)
	npmNotice   = regexp.MustCompile(`(?i)^notice(\.(md|txt))?$`)
	viteBundled = "\n# Licenses of bundled dependencies"
)

// npmComponents describes the npm packages whose files the build of the web UI
// reads.
func npmComponents(root string, lock lockfile) ([]component, error) {
	web := filepath.Join(root, "web")
	cmd := exec.Command("node", filepath.Join(root, "internal", "notices", "gen", "bundle.mjs"), web)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("list the files of the web bundle (run npm ci in web first): %w", err)
	}
	var bundle struct{ Files, Virtual []string }
	if err := json.Unmarshal(out, &bundle); err != nil {
		return nil, fmt.Errorf("list the files of the web bundle: %w", err)
	}
	files := map[string][]string{}
	for _, file := range bundle.Files {
		if m := packageKey.FindStringSubmatch(file); m != nil {
			files[m[1]] = append(files[m[1]], file)
		} else if strings.HasPrefix(file, "../") {
			return nil, fmt.Errorf("web bundle: %s is outside web", file)
		}
	}
	for _, id := range bundle.Virtual {
		name, _, _ := strings.Cut(id, "/")
		if !slices.Contains(bundlers, name) {
			return nil, fmt.Errorf("web bundle: module %q comes from an unknown tool", id)
		}
		files["node_modules/"+name] = nil
	}
	known, err := lock.runtimePackages()
	if err != nil {
		return nil, err
	}
	var components []component
	for _, key := range sortedKeys(files) {
		if _, ok := known[key]; !ok {
			return nil, fmt.Errorf("web bundle: %s is not a dependency of the UI in package-lock.json", key)
		}
		found, err := npmPackage(web, key, lock.Packages[key], files[key])
		if err != nil {
			return nil, fmt.Errorf("npm package %s: %w", key, err)
		}
		components = append(components, found...)
	}
	return components, nil
}

func npmPackage(web, key string, locked lockPackage, files []string) ([]component, error) {
	dir := filepath.Join(web, filepath.FromSlash(key))
	var manifest struct{ Name, Version, License string }
	if err := readJSON(filepath.Join(dir, "package.json"), &manifest); err != nil {
		return nil, err
	}
	if manifest.Version != locked.Version {
		return nil, fmt.Errorf("version %s is installed, package-lock.json has %s: run npm ci in web", manifest.Version, locked.Version)
	}
	c := component{
		name: manifest.Name + " (npm)", version: manifest.Version,
		source: "https://www.npmjs.com/package/" + manifest.Name + "/v/" + manifest.Version,
	}
	if slices.Contains(bundlers, manifest.Name) {
		c.note = "build tool; only its small runtime helpers are in the bundle"
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var licenses []string
	for _, entry := range entries {
		isNotice := npmNotice.MatchString(entry.Name())
		if entry.IsDir() || !isNotice && !npmLicense.MatchString(entry.Name()) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		text := normalize(string(data))
		if isNotice {
			c.texts = append(c.texts, section{entry.Name(), text})
			continue
		}
		if manifest.Name == "vite" {
			// The rest covers what Vite itself is built from, which stays in
			// node_modules.
			var ok bool
			if text, _, ok = strings.Cut(text, viteBundled); !ok {
				return nil, fmt.Errorf("%s has a new layout: review it", entry.Name())
			}
		}
		names, err := c.addLicense(entry.Name(), text)
		if err != nil {
			return nil, err
		}
		licenses = append(licenses, names...)
	}
	if c.license, err = expression(licenses); err != nil {
		return nil, err
	}
	if c.license != manifest.License {
		return nil, fmt.Errorf("package.json says %q but the license file is %q", manifest.License, c.license)
	}
	var notices []section
	for _, file := range files {
		if !regexp.MustCompile(`\.(css|[cm]?js)$`).MatchString(file) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(web, filepath.FromSlash(file)))
		if err != nil {
			return nil, err
		}
		for _, text := range commentNotices(normalize(string(data)) + "\n") {
			notices = append(notices, section{strings.TrimPrefix(file, key+"/"), text})
		}
	}
	if err := c.addSourceNotices(notices); err != nil {
		return nil, err
	}
	components := []component{c}
	if in, ok := inlined[manifest.Name]; ok {
		if in.version != manifest.Version {
			return nil, fmt.Errorf("the libraries inside it were reviewed for %s, not %s: check its imports and update the list", in.version, manifest.Version)
		}
		for _, library := range in.libraries {
			lib, err := curated(library.name+" (npm)", library.version, library.source, library.text)
			if err != nil {
				return nil, err
			}
			lib.note = "inside " + manifest.Name + " " + manifest.Version + ", which declares this version range"
			components = append(components, lib)
		}
	}
	return components, nil
}

// curated describes a component whose license is kept in texts.
func curated(name, version, source, file string) (component, error) {
	c := component{name: name, version: version, source: source}
	data, err := texts.ReadFile("texts/" + file)
	if err != nil {
		return c, err
	}
	names, err := c.addLicense("license", string(data))
	if err != nil {
		return c, err
	}
	c.license, err = expression(names)
	return c, err
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
