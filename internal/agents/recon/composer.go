package recon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
)

func init() {
	registerManifest(manifestKind{name: "composer.json", ecosystem: "composer", parse: scanComposer})
}

// composerLockLimit bounds memory use while reading composer.lock.
var composerLockLimit int64 = 64 << 20

type composerManifest struct {
	Name       string            `json:"name"`
	Require    map[string]string `json:"require"`
	RequireDev map[string]string `json:"require-dev"`
}

type composerLockPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// scanComposer reads composer.json for the component name and the sibling
// composer.lock for exact versions. Without a lockfile the declared
// constraints are kept as versions, which osint reports as gaps. Package
// names are lower-cased, as Composer compares them case-insensitively.
func scanComposer(_ context.Context, root *os.Root, data []byte) (project, error) {
	var m composerManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return project{}, fmt.Errorf("parse composer.json: %w", err)
	}
	p := project{ecosystem: "composer", name: strings.TrimSpace(m.Name), attrs: map[string]string{}}
	if p.name == "" {
		// Root projects often omit "name"; only published packages need one.
		name, err := rootFolderName(root)
		if err != nil {
			return p, fmt.Errorf("resolve project name: %w", err)
		}
		p.name = name
	}
	const lockPath = "composer.lock"
	lock, err := readRootFile(root, lockPath, composerLockLimit, true)
	if errors.Is(err, fs.ErrNotExist) {
		p.attrs["lockfile"] = "missing"
		p.deps, err = composerConstraints(m)
		return p, err
	}
	if err != nil {
		return p, fmt.Errorf("read lockfile %q: %w", lockPath, err)
	}
	if p.deps, err = parseComposerLock(lock); err != nil {
		return p, fmt.Errorf("lockfile %q: %w", lockPath, err)
	}
	direct := make(map[string]bool, len(m.Require)+len(m.RequireDev))
	for _, reqs := range []map[string]string{m.Require, m.RequireDev} {
		for name := range reqs {
			direct[strings.ToLower(strings.TrimSpace(name))] = true
		}
	}
	for i := range p.deps {
		if !direct[p.deps[i].name] {
			p.deps[i].attrs["indirect"] = "true"
		}
	}
	return p, nil
}

// composerPlatformPackage reports requirements on PHP itself, extensions and
// Composer APIs, which are not Packagist packages.
func composerPlatformPackage(name string) bool {
	name = strings.ToLower(name)
	switch name {
	case "php", "php-64bit", "php-ipv6", "php-zts", "php-debug", "hhvm", "composer", "composer-plugin-api", "composer-runtime-api":
		return true
	}
	return strings.HasPrefix(name, "ext-") || strings.HasPrefix(name, "lib-")
}

func composerConstraints(m composerManifest) ([]dependency, error) {
	prod := map[string]string{}
	var deps []dependency
	for _, group := range []struct {
		reqs  map[string]string
		scope string
	}{{m.Require, "prod"}, {m.RequireDev, "dev"}} {
		names := make([]string, 0, len(group.reqs))
		for name := range group.reqs {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, raw := range names {
			constraint := strings.TrimSpace(group.reqs[raw])
			name := strings.ToLower(strings.TrimSpace(raw))
			if name == "" || constraint == "" {
				return nil, fmt.Errorf("composer.json: invalid requirement %q", raw)
			}
			if composerPlatformPackage(name) {
				continue
			}
			if group.scope == "prod" {
				prod[name] = constraint
			} else if prod[name] == constraint {
				continue // already listed for production with the same constraint
			}
			deps = append(deps, dependency{name: name, version: constraint, attrs: map[string]string{
				"scope": group.scope, "declared": constraint, "version_source": "manifest",
				"note": "unresolvable version: no composer.lock"}})
		}
	}
	return deps, nil
}

func parseComposerLock(data []byte) ([]dependency, error) {
	var lock struct {
		Packages    *[]composerLockPackage `json:"packages"`
		PackagesDev []composerLockPackage  `json:"packages-dev"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("parse composer.lock: %w", err)
	}
	if lock.Packages == nil {
		return nil, errors.New("composer.lock: missing packages")
	}
	seen := map[string]bool{}
	var deps []dependency
	for _, group := range []struct {
		pkgs  []composerLockPackage
		scope string
	}{{*lock.Packages, "prod"}, {lock.PackagesDev, "dev"}} {
		for i, pkg := range group.pkgs {
			// Composer package names are case-insensitive; lower case is
			// what Packagist serves and what the mirror stores.
			name, version := strings.ToLower(strings.TrimSpace(pkg.Name)), strings.TrimSpace(pkg.Version)
			if name == "" || version == "" {
				return nil, fmt.Errorf("composer.lock: %s package %d has no name or version", group.scope, i+1)
			}
			if !strings.Contains(name, "/") {
				return nil, fmt.Errorf("composer.lock: package name %q is not vendor/package", name)
			}
			// Tags are often "v1.2.3"; Packagist advisories use "1.2.3".
			if len(version) > 1 && (version[0] == 'v' || version[0] == 'V') && version[1] >= '0' && version[1] <= '9' {
				version = version[1:]
			}
			if seen[name] {
				return nil, fmt.Errorf("composer.lock: package %q is listed twice", name)
			}
			seen[name] = true
			attrs := map[string]string{"scope": group.scope, "version_source": "lockfile"}
			if version != pkg.Version {
				attrs["locked_version"] = pkg.Version
			}
			deps = append(deps, dependency{name: name, version: version, attrs: attrs})
		}
	}
	sort.Slice(deps, func(i, j int) bool { return deps[i].name < deps[j].name })
	return deps, nil
}
