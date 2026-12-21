package recon

import (
	"fmt"
	"strconv"
	"strings"
)

// pnpmPackage is one entry of the packages or snapshots section.
type pnpmPackage struct {
	name, version string // explicit fields, set for non-registry packages
	deps          map[string]string
}

// parsePNPMLock reads a pnpm-lock.yaml (lockfileVersion 6 or 9). It is a
// line and indentation reader for the plain block mappings pnpm writes, not
// a YAML parser: flow values and lists are kept as opaque text or skipped.
func parsePNPMLock(p project, data []byte) (*nodeLock, error) {
	var (
		version   string
		roots     = map[string]string{} // direct dependency name -> reference
		sections  = map[string]map[string]*pnpmPackage{"packages": {}, "snapshots": {}}
		stack     []pnpmKey
		lineCount int
	)
	for _, raw := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		lineCount++
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			continue
		}
		body := strings.TrimLeft(raw, " ")
		if strings.HasPrefix(body, "\t") {
			return nil, fmt.Errorf("pnpm-lock.yaml line %d: tab indentation", lineCount)
		}
		indent := len(raw) - len(body)
		key, value, ok := splitYAMLPair(trimmed)
		if !ok {
			if indent == 0 {
				return nil, fmt.Errorf("pnpm-lock.yaml line %d: cannot parse %q", lineCount, redactURLCredentials(trimmed))
			}
			continue // a wrapped scalar or flow value inside a field this reader ignores
		}
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		stack = append(stack, pnpmKey{indent, key})
		path := make([]string, len(stack))
		for i, k := range stack {
			path[i] = k.key
		}
		switch {
		case len(path) == 1 && key == "lockfileVersion":
			version = value
		case len(path) == 3 && isPNPMDepGroup(path[0]) && key == "version":
			roots[path[1]] = value // v6 without workspaces
		case len(path) == 5 && path[0] == "importers" && path[1] == "." && isPNPMDepGroup(path[2]) && key == "version":
			roots[path[3]] = value
		case len(path) == 2 && sections[path[0]] != nil:
			sections[path[0]][key] = &pnpmPackage{deps: map[string]string{}}
		case len(path) == 3 && sections[path[0]] != nil && (key == "name" || key == "version"):
			pkg := sections[path[0]][path[1]]
			if key == "name" {
				pkg.name = value
			} else {
				pkg.version = value
			}
		case len(path) == 4 && sections[path[0]] != nil && (path[2] == "dependencies" || path[2] == "optionalDependencies"):
			sections[path[0]][path[1]].deps[key] = value
		}
	}
	major, err := pnpmMajor(version)
	if err != nil {
		return nil, err
	}
	// Version 9 moved the dependency graph to snapshots, keyed with peer
	// suffixes; its packages section only holds metadata.
	entries := sections["packages"]
	if major == 9 {
		entries = sections["snapshots"]
	}
	pkgs := map[string]lockPackage{}
	edges := map[string]map[string]string{"": {}}
	for raw, e := range entries {
		key := strings.TrimPrefix(raw, "/")
		pkg, err := pnpmIdentity(key, e)
		if err != nil {
			return nil, fmt.Errorf("pnpm-lock.yaml: %w", err)
		}
		pkgs[key] = pkg
		for name, ref := range e.deps {
			if child, ok := pnpmRefKey(name, ref); ok {
				if edges[key] == nil {
					edges[key] = map[string]string{}
				}
				edges[key][name] = child
			}
		}
	}
	for name, ref := range roots {
		if child, ok := pnpmRefKey(name, ref); ok {
			edges[""][name] = child
		}
	}
	return keyedLock(p, pkgs, edges), nil
}

type pnpmKey struct {
	indent int
	key    string
}

func isPNPMDepGroup(s string) bool {
	return s == "dependencies" || s == "devDependencies" || s == "optionalDependencies"
}

func pnpmMajor(version string) (int, error) {
	if version == "" {
		return 0, fmt.Errorf("pnpm-lock.yaml: missing lockfileVersion")
	}
	major, _, _ := strings.Cut(version, ".")
	n, err := strconv.Atoi(major)
	if err != nil || (n != 6 && n != 9) {
		return 0, fmt.Errorf("pnpm-lock.yaml: unsupported lockfileVersion %s (want 6.x or 9.x)", version)
	}
	return n, nil
}

// pnpmIdentity derives name and version from a package key such as
// "@scope/name@1.2.3(peer@4.5.6)". Keys that are not name@version (local
// directories, tarballs, git) are linked sources unless the entry names
// itself.
func pnpmIdentity(key string, e *pnpmPackage) (lockPackage, error) {
	base, _, _ := strings.Cut(key, "(")
	name, version, ok := splitSpec(base)
	if e.name != "" {
		name = e.name
	}
	if e.version != "" {
		version = e.version
	}
	local := strings.HasPrefix(key, "file:") || strings.HasPrefix(key, "link:")
	if local || (!ok && (e.name == "" || e.version == "")) {
		return lockPackage{name: name, version: version, link: true}, nil
	}
	if strings.TrimSpace(name) == "" || strings.TrimSpace(version) == "" {
		return lockPackage{}, fmt.Errorf("package %q has no name or version", redactURLCredentials(key))
	}
	return lockPackage{name: name, version: version}, nil
}

// pnpmRefKey turns a dependency reference into the package key it points at:
// "1.2.3(peer@1.0.0)" for name, an alias ("real@1.2.3", v6 "/real@1.2.3") or
// a non-registry source.
// Local references (link:, file:) have no package entry.
func pnpmRefKey(name, ref string) (string, bool) {
	if ref == "" || strings.HasPrefix(ref, "link:") || strings.HasPrefix(ref, "file:") {
		return "", false
	}
	ref = strings.TrimPrefix(ref, "/")
	base, _, _ := strings.Cut(ref, "(")
	// Plain versions hold neither "@" nor "/"; anything else is a package key
	// (an alias, or a tarball or git source such as "github.com/o/r/sha").
	if _, _, ok := splitSpec(base); ok || strings.Contains(base, "/") {
		return ref, true
	}
	return name + "@" + ref, true
}

// splitYAMLPair splits a block mapping line "key: value" or "key:"; the key
// may be quoted with single or double quotes.
func splitYAMLPair(s string) (key, value string, ok bool) {
	var rest string
	if q := s[0]; q == '\'' || q == '"' {
		end := strings.IndexByte(s[1:], q)
		if end < 0 {
			return "", "", false
		}
		key, rest = s[1:end+1], s[end+2:]
		if !strings.HasPrefix(rest, ":") {
			return "", "", false
		}
		rest = rest[1:]
	} else {
		i := strings.Index(s, ": ")
		switch {
		case i >= 0:
			key, rest = s[:i], s[i+1:]
		case strings.HasSuffix(s, ":"):
			key = s[:len(s)-1]
		default:
			return "", "", false
		}
	}
	value = strings.TrimSpace(rest)
	if len(value) >= 2 && (value[0] == '\'' || value[0] == '"') && value[len(value)-1] == value[0] {
		value = value[1 : len(value)-1]
	}
	return key, value, key != ""
}
