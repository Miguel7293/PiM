package recon

import (
	"fmt"
	"strings"
)

// yarnEntry is one resolved package of a yarn.lock: the descriptors
// ("name@range") that resolve to it and what it requires.
type yarnEntry struct {
	line        int
	descriptors []string
	version     string
	resolution  string // Berry only: "name@npm:1.2.3", "app@workspace:."
	linkType    string // Berry only: "hard" or "soft"
	deps        map[string]string
}

// parseYarnLock reads a yarn.lock in the classic v1 format or the Berry (v2+)
// format. Both list one entry per resolved package, headed by the
// comma-separated descriptors that resolve to it.
func parseYarnLock(p project, data []byte) (*nodeLock, error) {
	entries, err := parseYarnEntries(string(data))
	if err != nil {
		return nil, err
	}
	pkgs := map[string]lockPackage{}
	specs := map[string]string{}              // descriptor -> package key
	byName := map[string]map[string]bool{}    // descriptor name -> package keys
	entryKeys := make([]string, len(entries)) // package key of each entry
	for i, e := range entries {
		name, version, link, err := e.identity()
		if err != nil {
			return nil, fmt.Errorf("yarn.lock line %d: %w", e.line, err)
		}
		key := name + "@" + version
		if link {
			key = "link:" + e.descriptors[0]
		}
		pkgs[key] = lockPackage{name: name, version: version, link: link}
		entryKeys[i] = key
		for _, d := range e.descriptors {
			specs[d] = key
			if n, _, ok := splitSpec(d); ok {
				if byName[n] == nil {
					byName[n] = map[string]bool{}
				}
				byName[n][key] = true
			}
		}
	}
	lookup := func(name, rng string) (string, bool) {
		for _, d := range []string{name + "@" + rng, name + "@npm:" + rng} {
			if key, ok := specs[d]; ok {
				return key, true
			}
		}
		// A range written differently from the lockfile's descriptor still
		// resolves when the lockfile holds a single version of the package.
		if keys := byName[name]; len(keys) == 1 {
			for key := range keys {
				return key, true
			}
		}
		return "", false
	}
	edges := map[string]map[string]string{"": {}}
	for _, d := range p.deps {
		if key, ok := lookup(d.name, d.version); ok {
			edges[""][d.name] = key
		}
	}
	for i, e := range entries {
		from := entryKeys[i]
		for name, rng := range e.deps {
			key, ok := lookup(name, rng)
			if !ok {
				continue
			}
			if edges[from] == nil {
				edges[from] = map[string]string{}
			}
			edges[from][name] = key
		}
	}
	return keyedLock(p, pkgs, edges), nil
}

// identity returns the published name and version an entry installs, or
// link=true for workspaces and local packages.
func (e *yarnEntry) identity() (name, version string, link bool, err error) {
	descName, rng, ok := splitSpec(e.descriptors[0])
	if !ok {
		return "", "", false, fmt.Errorf("invalid descriptor %q", redactURLCredentials(e.descriptors[0]))
	}
	if e.version == "" {
		return "", "", false, fmt.Errorf("entry %q has no version", redactURLCredentials(e.descriptors[0]))
	}
	name, version = descName, e.version
	source := rng
	if e.resolution != "" {
		resName, resRest, ok := splitSpec(e.resolution)
		if !ok {
			return "", "", false, fmt.Errorf("invalid resolution %q", redactURLCredentials(e.resolution))
		}
		name, source = resName, resRest
	} else if real, ok := strings.CutPrefix(rng, "npm:"); ok {
		// Classic aliases: "alias@npm:real@^1.0.0".
		if realName, _, ok := splitSpec(real); ok {
			name = realName
		}
	}
	for _, proto := range []string{"workspace:", "link:", "portal:", "file:"} {
		if strings.HasPrefix(source, proto) {
			link = true
		}
	}
	return name, version, link || e.linkType == "soft", nil
}

// parseYarnEntries splits a yarn.lock into entries. It understands the
// subset both formats use: entry headers at column 0, fields at two spaces
// and dependency lists at four.
func parseYarnEntries(text string) ([]*yarnEntry, error) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	berry, classic := false, false
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "# yarn lockfile v1"):
			classic = true
		case strings.HasPrefix(line, "__metadata:"):
			berry = true
		}
	}
	if !berry && !classic {
		return nil, fmt.Errorf("yarn.lock: unrecognized format (no \"# yarn lockfile v1\" header or __metadata)")
	}
	var (
		entries  []*yarnEntry
		cur      *yarnEntry
		skipping bool   // inside __metadata
		section  string // current field holding a nested map
	)
	for i, raw := range lines {
		n := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if strings.HasPrefix(strings.TrimLeft(raw, " "), "\t") {
			return nil, fmt.Errorf("yarn.lock line %d: tab indentation", n)
		}
		switch {
		case indent == 0:
			if !strings.HasSuffix(trimmed, ":") {
				return nil, fmt.Errorf("yarn.lock line %d: expected an entry header ending in ':'", n)
			}
			header := strings.TrimSuffix(trimmed, ":")
			section = ""
			if header == "__metadata" {
				skipping, cur = true, nil
				continue
			}
			skipping = false
			var descs []string
			for _, d := range strings.Split(header, ",") {
				if d = unquoteYarn(strings.TrimSpace(d)); d != "" {
					descs = append(descs, d)
				}
			}
			if len(descs) == 0 {
				return nil, fmt.Errorf("yarn.lock line %d: empty entry header", n)
			}
			cur = &yarnEntry{line: n, descriptors: descs, deps: map[string]string{}}
			entries = append(entries, cur)
		case skipping:
			continue
		case cur == nil:
			return nil, fmt.Errorf("yarn.lock line %d: field outside an entry", n)
		case indent == 2:
			key, value, ok := splitYarnPair(trimmed, berry)
			if !ok {
				return nil, fmt.Errorf("yarn.lock line %d: cannot parse %q", n, redactURLCredentials(trimmed))
			}
			section = ""
			switch key {
			case "version":
				cur.version = value
			case "resolution":
				cur.resolution = value
			case "linkType":
				cur.linkType = value
			case "dependencies", "optionalDependencies":
				if value == "" {
					section = key
				}
			}
		case indent == 4 && section != "":
			key, value, ok := splitYarnPair(trimmed, berry)
			if !ok || key == "" || value == "" {
				return nil, fmt.Errorf("yarn.lock line %d: cannot parse dependency %q", n, redactURLCredentials(trimmed))
			}
			cur.deps[key] = value
		}
		// Deeper or unknown nested fields (bin, peerDependencies, ...) are not needed.
	}
	return entries, nil
}

// splitYarnPair splits `key value` (classic) or `key: value` (Berry); either
// side may be double-quoted. A trailing colon with no value opens a section.
func splitYarnPair(s string, berry bool) (key, value string, ok bool) {
	var rest string
	if strings.HasPrefix(s, `"`) {
		end := strings.Index(s[1:], `"`)
		if end < 0 {
			return "", "", false
		}
		key, rest = s[1:end+1], s[end+2:]
	} else {
		sep := " "
		if berry {
			sep = ":"
		}
		if i := strings.Index(s, sep); i >= 0 {
			key, rest = s[:i], s[i:]
		} else if k, found := strings.CutSuffix(s, ":"); found {
			key = k
		} else {
			return "", "", false
		}
	}
	if berry || strings.HasPrefix(rest, ":") {
		rest = strings.TrimPrefix(rest, ":")
	}
	return key, unquoteYarn(strings.TrimSpace(rest)), key != ""
}

func unquoteYarn(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}
