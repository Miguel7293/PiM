package recon

import (
	"context"
	"fmt"
	"os"
	"sort"
	"sync"
)

// defaultManifestLimit bounds how much of an untrusted manifest is read.
const defaultManifestLimit int64 = 4 << 20

// manifestKind describes one manifest file recon understands.
//
// To add an ecosystem, create a new file in this package whose init() calls
// registerManifest with the exact file name, the internal ecosystem name and a
// parser; no shared file needs to change.
//
// priority and supersedes resolve manifests of the same ecosystem that
// describe one project (for example requirements.txt next to poetry.lock):
// when several registered manifests of one ecosystem sit in the same folder,
// a manifest listed in another present manifest's supersedes is dropped, and
// otherwise only the one with the highest priority is kept (ties keep all).
// Manifests of different ecosystems never affect each other, so go.mod and
// package.json in one folder still yield two components.
type manifestKind struct {
	name      string // exact manifest file name
	ecosystem string // internal ecosystem: "go", "npm", "pypi", ...
	// parse reads data, the manifest found in root, into a project. Siblings
	// such as lockfiles or sources are read only through root.
	parse      func(ctx context.Context, root *os.Root, data []byte) (project, error)
	limit      int64    // read limit in bytes; 0 means defaultManifestLimit
	priority   int      // higher wins among same-ecosystem manifests in one folder
	supersedes []string // names of same-ecosystem manifests this one replaces
}

var (
	manifestMu    sync.RWMutex
	manifestKinds = map[string]manifestKind{}
)

// registerManifest adds k to the registry. It is meant to be called from
// init(); a duplicate or incomplete registration is a programming error.
func registerManifest(k manifestKind) {
	if k.name == "" || k.ecosystem == "" || k.parse == nil || k.limit < 0 {
		panic(fmt.Sprintf("recon: invalid manifest registration %q", k.name))
	}
	if k.limit == 0 {
		k.limit = defaultManifestLimit
	}
	manifestMu.Lock()
	defer manifestMu.Unlock()
	if _, ok := manifestKinds[k.name]; ok {
		panic(fmt.Sprintf("recon: manifest %q registered twice", k.name))
	}
	manifestKinds[k.name] = k
}

// ManifestNames returns the registered manifest file names in sorted order.
func ManifestNames() []string {
	manifestMu.RLock()
	defer manifestMu.RUnlock()
	names := make([]string, 0, len(manifestKinds))
	for name := range manifestKinds {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func lookupManifest(name string) (manifestKind, bool) {
	manifestMu.RLock()
	defer manifestMu.RUnlock()
	k, ok := manifestKinds[name]
	return k, ok
}

// selectManifests applies supersedes and priority to the manifests found in
// one folder, keeping the input order of the survivors.
func selectManifests(found []manifestKind) []manifestKind {
	present := map[string]bool{}
	for _, k := range found {
		present[k.name] = true
	}
	superseded := map[string]bool{}
	for _, k := range found {
		for _, name := range k.supersedes {
			if name != k.name && present[name] {
				superseded[name] = true
			}
		}
	}
	best := map[string]int{}
	seen := map[string]bool{}
	for _, k := range found {
		if superseded[k.name] {
			continue
		}
		if !seen[k.ecosystem] || k.priority > best[k.ecosystem] {
			best[k.ecosystem] = k.priority
			seen[k.ecosystem] = true
		}
	}
	var kept []manifestKind
	for _, k := range found {
		if !superseded[k.name] && k.priority == best[k.ecosystem] {
			kept = append(kept, k)
		}
	}
	return kept
}
