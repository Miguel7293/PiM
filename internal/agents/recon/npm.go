package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
)

func init() {
	registerManifest(manifestKind{name: "package.json", ecosystem: "npm", parse: scanNPMPackage})
}

// scanNPMPackage parses package.json and resolves exact versions from a
// sibling lockfile when present.
func scanNPMPackage(_ context.Context, root *os.Root, data []byte) (project, error) {
	p, err := parseNPM(data)
	if err != nil {
		return p, err
	}
	return withNPMLock(p, root)
}

func parseNPM(data []byte) (project, error) {
	p := project{ecosystem: "npm"}
	var m struct {
		Name            string            `json:"name"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
		Main            string            `json:"main"`
		Bin             json.RawMessage   `json:"bin"`
		Scripts         map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return p, fmt.Errorf("parse package.json: %w", err)
	}
	if strings.TrimSpace(m.Name) == "" {
		return p, fmt.Errorf("package.json: missing name")
	}
	p.name = m.Name
	for _, group := range []struct {
		deps  map[string]string
		scope string
	}{{m.Dependencies, "prod"}, {m.DevDependencies, "dev"}} {
		names := make([]string, 0, len(group.deps))
		for name := range group.deps {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			version := group.deps[name]
			if strings.TrimSpace(name) == "" || strings.TrimSpace(version) == "" {
				return p, fmt.Errorf("invalid dependency %q", name)
			}
			// npm permits the same declaration in both groups. Preserve both scopes.
			if group.scope == "dev" && m.Dependencies[name] == version {
				for i := range p.deps {
					if p.deps[i].name == name {
						p.deps[i].attrs["scope"] = "prod,dev"
					}
				}
				continue
			}
			p.deps = append(p.deps, dependency{name, version, map[string]string{
				"scope": group.scope, "declared": version, "version_source": "manifest"}})
		}
	}
	addEntry := func(s, source string) error {
		s = strings.ReplaceAll(s, "\\", "/")
		s = path.Clean(s)
		if s == "." || s == ".." || strings.HasPrefix(s, "../") || path.IsAbs(s) || strings.Contains(s, ":") {
			return fmt.Errorf("entrypoint must be a relative file path: %q", s)
		}
		p.entries = append(p.entries, entrypoint{path: s, source: source})
		return nil
	}
	if m.Main != "" {
		if err := addEntry(m.Main, ""); err != nil {
			return p, err
		}
	}
	if len(m.Bin) > 0 && string(m.Bin) != "null" {
		var single string
		if err := json.Unmarshal(m.Bin, &single); err == nil {
			if err := addEntry(single, ""); err != nil {
				return p, err
			}
		} else {
			var bins map[string]string
			if err := json.Unmarshal(m.Bin, &bins); err != nil {
				return p, fmt.Errorf("parse bin: %w", err)
			}
			for _, entry := range bins {
				if err := addEntry(entry, ""); err != nil {
					return p, err
				}
			}
		}
	}
	// Many Node apps declare no "main" or "bin" and start from a script such
	// as "start": "node build/app". Treat the file such a script hands to
	// node as an entrypoint; other launchers (npm run, ts-node, nodemon, ...)
	// are left alone.
	for _, name := range []string{"start", "serve"} {
		if file, ok := nodeScriptFile(m.Scripts[name]); ok {
			if err := addEntry(file, "scripts."+name); err != nil {
				return p, err
			}
		}
	}
	sort.Slice(p.entries, func(i, j int) bool {
		if p.entries[i].path != p.entries[j].path {
			return p.entries[i].path < p.entries[j].path
		}
		return p.entries[i].source < p.entries[j].source
	})
	return p, nil
}

// nodeScriptFile returns the file an npm script launches with node, and true,
// when the script is a `node <file>` invocation: node may be preceded by
// nothing and followed by node flags before the file, and the invocation may
// be one branch of an "&&" chain (so "npm run build && node build/app" works).
// Anything else, including npm run, ts-node, nodemon and concurrently, yields
// false.
func nodeScriptFile(script string) (string, bool) {
	for _, part := range strings.Split(script, "&&") {
		fields := strings.Fields(part)
		if len(fields) == 0 || fields[0] != "node" {
			continue
		}
		for _, arg := range fields[1:] {
			if strings.HasPrefix(arg, "-") {
				continue // a node flag, not the file
			}
			if file := strings.Trim(arg, `"'`); file != "" {
				return file, true
			}
		}
	}
	return "", false
}

// withNPMLock resolves exact versions from the lockfile in root, if any:
// package-lock.json, pnpm-lock.yaml or yarn.lock, in that order.
func withNPMLock(p project, root *os.Root) (project, error) {
	lock, err := readNodeLock(p, root)
	if err != nil || lock == nil {
		return p, err
	}
	return applyNodeLock(p, lock), nil
}
