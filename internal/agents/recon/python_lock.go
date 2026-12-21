package recon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// unpinnedVersion stands for a requirement whose version recon cannot know.
const unpinnedVersion = "*"

func scanPoetryLock(ctx context.Context, root *os.Root, data []byte) (project, error) {
	deps, err := parsePoetryLock(ctx, data)
	if err != nil {
		return project{}, err
	}
	return scanPythonLock(ctx, root, "", deps)
}

func scanUVLock(ctx context.Context, root *os.Root, data []byte) (project, error) {
	name, deps, err := parseUVLock(ctx, data)
	if err != nil {
		return project{}, err
	}
	return scanPythonLock(ctx, root, name, deps)
}

func scanPipfileLock(ctx context.Context, root *os.Root, data []byte) (project, error) {
	deps, err := parsePipfileLock(data)
	if err != nil {
		return project{}, err
	}
	return scanPythonLock(ctx, root, "", deps)
}

// lockPackages returns the [[package]] tables of a TOML lockfile.
func lockPackages(doc tomlTable, file string) ([]tomlTable, error) {
	raw, ok := doc["package"]
	if !ok {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: package must be an array of tables", file)
	}
	tables := make([]tomlTable, 0, len(list))
	for i, item := range list {
		t, ok := item.(tomlTable)
		if !ok {
			return nil, fmt.Errorf("%s: package %d is not a table", file, i+1)
		}
		tables = append(tables, t)
	}
	return tables, nil
}

// lockName returns the PEP 503 name of package i, or an error.
func lockName(t tomlTable, file string, i int) (string, error) {
	name, _ := tomlString(t, "name")
	if !validPyPIName(name) {
		return "", fmt.Errorf("%s: package %d has an invalid or missing name", file, i+1)
	}
	return normalizePyPIName(name), nil
}

func parsePoetryLock(ctx context.Context, data []byte) ([]pythonDep, error) {
	doc, err := parseTOMLContext(ctx, data)
	if err != nil {
		return nil, fmt.Errorf("parse poetry.lock: %w", err)
	}
	packages, err := lockPackages(doc, "poetry.lock")
	if err != nil {
		return nil, err
	}
	var deps []pythonDep
	for i, t := range packages {
		name, err := lockName(t, "poetry.lock", i)
		if err != nil {
			return nil, err
		}
		version, _ := tomlString(t, "version")
		if strings.TrimSpace(version) == "" {
			return nil, fmt.Errorf("poetry.lock: package %q has no version", name)
		}
		attrs := map[string]string{"version_source": "lockfile"}
		if source, ok := tomlSubtable(t, "source"); ok {
			if kind, _ := tomlString(source, "type"); kind != "" {
				attrs["source_type"] = kind
			}
		}
		// Poetry before 1.5 records the group; later versions omit it.
		scope := ""
		switch category, _ := tomlString(t, "category"); category {
		case "main":
			scope = "prod"
		case "dev":
			scope = "dev"
		}
		deps = append(deps, pythonDep{name: name, version: version, scope: scope, attrs: attrs})
	}
	return deps, nil
}

// parseUVLock also returns the name of the project the lockfile belongs to:
// the package uv records with an editable or virtual source of ".".
func parseUVLock(ctx context.Context, data []byte) (string, []pythonDep, error) {
	doc, err := parseTOMLContext(ctx, data)
	if err != nil {
		return "", nil, fmt.Errorf("parse uv.lock: %w", err)
	}
	packages, err := lockPackages(doc, "uv.lock")
	if err != nil {
		return "", nil, err
	}
	var root string
	var deps []pythonDep
	for i, t := range packages {
		name, err := lockName(t, "uv.lock", i)
		if err != nil {
			return "", nil, err
		}
		attrs := map[string]string{"version_source": "lockfile"}
		if source, ok := tomlSubtable(t, "source"); ok {
			kinds := make([]string, 0, len(source))
			for kind := range source {
				kinds = append(kinds, kind)
			}
			sort.Strings(kinds)
			editable, _ := tomlString(source, "editable")
			virtual, _ := tomlString(source, "virtual")
			isRoot := editable == "." || virtual == "."
			if isRoot {
				if root == "" {
					root = name
				}
				continue
			}
			if len(kinds) > 0 {
				attrs["source_type"] = kinds[0]
			}
		}
		version, _ := tomlString(t, "version")
		if strings.TrimSpace(version) == "" {
			version = unpinnedVersion
			attrs["unresolved"] = "no version in uv.lock"
		}
		deps = append(deps, pythonDep{name: name, version: version, attrs: attrs})
	}
	return root, deps, nil
}

type pipfileEntry struct {
	Version  string `json:"version"`
	Git      string `json:"git"`
	Path     string `json:"path"`
	File     string `json:"file"`
	Editable bool   `json:"editable"`
}

func parsePipfileLock(data []byte) ([]pythonDep, error) {
	var lock struct {
		Meta    json.RawMessage         `json:"_meta"`
		Default map[string]pipfileEntry `json:"default"`
		Develop map[string]pipfileEntry `json:"develop"`
	}
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("parse Pipfile.lock: %w", err)
	}
	if len(lock.Meta) == 0 || lock.Meta[0] != '{' {
		return nil, fmt.Errorf("Pipfile.lock: missing _meta")
	}
	var deps []pythonDep
	for _, group := range []struct {
		entries map[string]pipfileEntry
		scope   string
	}{{lock.Default, "prod"}, {lock.Develop, "dev"}} {
		names := make([]string, 0, len(group.entries))
		for name := range group.entries {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, raw := range names {
			if !validPyPIName(raw) {
				return nil, fmt.Errorf("Pipfile.lock: invalid package name %q", raw)
			}
			e := group.entries[raw]
			attrs := map[string]string{"version_source": "lockfile"}
			version := unpinnedVersion
			if pinned, ok := strings.CutPrefix(strings.TrimSpace(e.Version), "=="); ok && pinned != "" {
				version = strings.TrimSpace(pinned)
			} else {
				attrs["declared"] = e.Version
				switch {
				case e.Git != "":
					attrs["unresolved"] = "git"
				case e.Path != "" || e.Editable:
					attrs["unresolved"] = "path"
				case e.File != "":
					attrs["unresolved"] = "url"
				default:
					attrs["unresolved"] = "no exact version"
				}
			}
			deps = append(deps, pythonDep{name: normalizePyPIName(raw), version: version, scope: group.scope, attrs: attrs})
		}
	}
	return deps, nil
}
