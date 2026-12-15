// Package recon performs static, local manifest analysis without executing code.
package recon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Miguel7293/PiM/internal/graph"
)

var ErrNoManifest = errors.New("no recognized manifest")

type dependency struct {
	name, version string
	attrs         map[string]string
}

// entrypoint is a path the component exposes. source records how it was
// discovered: "" for a Go main package or an npm "main"/"bin" field, or
// "scripts.<name>" for an npm script that launches a file with node.
type entrypoint struct {
	path, source string
}
type project struct {
	name, ecosystem string
	attrs           map[string]string
	deps            []dependency
	entries         []entrypoint
	// parents maps a dependency's name@version to the name@version of each
	// dependency requiring it ("" is the component). Missing keys mean the component.
	parents map[string][]string

	// manifest is the file name the project was read from; Scan sets it and
	// every dependency node records it as its "manifest" attribute.
	manifest string
}

// Scan accepts a repository root or a single manifest whose file name is
// registered (see ManifestNames). Parsers may read sibling lockfiles; nothing
// is fetched or executed.
func Scan(ctx context.Context, target string) (*graph.StructureGraph, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("scan %q: %w", target, err)
	}
	info, err := os.Lstat(target)
	if err != nil {
		return nil, fmt.Errorf("inspect target %q: %w", target, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("inspect target %q: symlinks are not allowed", target)
	}
	type manifestFile struct {
		path string
		kind manifestKind
	}
	var files []manifestFile
	if info.IsDir() {
		var found []manifestKind
		for _, name := range ManifestNames() {
			path := filepath.Join(target, name)
			if _, err := os.Lstat(path); err == nil {
				if k, ok := lookupManifest(name); ok {
					found = append(found, k)
				}
			} else if !errors.Is(err, fs.ErrNotExist) {
				return nil, fmt.Errorf("inspect manifest %q: %w", path, err)
			}
		}
		for _, k := range selectManifests(found) {
			files = append(files, manifestFile{filepath.Join(target, k.name), k})
		}
	} else if k, ok := lookupManifest(filepath.Base(target)); ok {
		files = append(files, manifestFile{target, k})
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("scan %q: %w", target, ErrNoManifest)
	}
	g := &graph.StructureGraph{}
	for _, file := range files {
		path := file.path
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("scan %q: %w", path, err)
		}
		data, err := readManifest(path, file.kind.limit)
		if err != nil {
			return nil, fmt.Errorf("read manifest %q: %w", path, err)
		}
		p, err := file.kind.parse(ctx, filepath.Dir(path), data)
		if err != nil {
			return nil, fmt.Errorf("scan manifest %q: %w", path, err)
		}
		p.ecosystem = file.kind.ecosystem
		p.manifest = file.kind.name
		if err = addProject(g, p); err != nil {
			return nil, fmt.Errorf("build graph for %q: %w", path, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("scan %q: %w", target, err)
	}
	return g, nil
}

// readManifest rejects non-regular files and bounds memory used by untrusted input.
func readManifest(path string, limit int64) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readRootFile(root, filepath.Base(path), limit, true)
}

func readRootFile(root *os.Root, name string, limit int64, rejectOversize bool) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("manifest must be a regular file (symlinks are not allowed)")
	}
	f, err := openRootFile(root, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect open manifest: %w", err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("manifest changed or is not a regular file")
	}
	readLimit := limit
	if rejectOversize {
		readLimit++
	}
	data, err := io.ReadAll(io.LimitReader(f, readLimit))
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	if rejectOversize && int64(len(data)) > limit {
		return nil, fmt.Errorf("manifest exceeds the %d-byte limit", limit)
	}
	return data, nil
}

// IDs are component:<ecosystem>:<name>, dependency:<ecosystem>:<name>@<version>,
// and entrypoint:<ecosystem>:<relative path with forward slashes>.
func addProject(g *graph.StructureGraph, p project) error {
	id := "component:" + p.ecosystem + ":" + p.name
	if p.attrs == nil {
		p.attrs = map[string]string{}
	}
	p.attrs["ecosystem"] = p.ecosystem
	if err := g.AddNode(graph.Node{ID: id, Kind: graph.Component, Label: p.name, Attrs: p.attrs}); err != nil {
		return err
	}
	depID := func(key string) string { return "dependency:" + p.ecosystem + ":" + key }
	for i := range p.deps {
		d := &p.deps[i]
		if d.attrs == nil {
			d.attrs = map[string]string{}
		}
		d.attrs["ecosystem"] = p.ecosystem
		d.attrs["version"] = d.version
		if p.manifest != "" {
			d.attrs["manifest"] = p.manifest
		}
		to := depID(d.name + "@" + d.version)
		if old, ok := g.Node(to); ok {
			// Replacements can make multiple requirements share one dependency ID.
			if old.Attrs["scope"] != d.attrs["scope"] {
				return fmt.Errorf("conflicting dependency scopes for %q", to)
			}
		} else if err := g.AddNode(graph.Node{ID: to, Kind: graph.Dependency, Label: d.name, Attrs: d.attrs}); err != nil {
			return err
		}
	}
	// Edges go in a second pass: a parent dependency may come later in p.deps.
	for _, d := range p.deps {
		key := d.name + "@" + d.version
		edgeAttrs := map[string]string{}
		if scope := d.attrs["scope"]; scope != "" {
			edgeAttrs["scope"] = scope
		}
		parents, ok := p.parents[key]
		if !ok {
			parents = []string{""}
		}
		for _, parent := range parents {
			from := id
			if parent != "" {
				from = depID(parent)
			}
			if err := g.AddEdge(graph.Edge{From: from, To: depID(key), Kind: graph.DependsOn, Attrs: edgeAttrs}); err != nil {
				return err
			}
		}
	}
	seen := map[string]bool{}
	for _, entry := range p.entries {
		entryID := "entrypoint:" + p.ecosystem + ":" + entry.path
		if seen[entryID] {
			continue
		}
		seen[entryID] = true
		attrs := map[string]string{"ecosystem": p.ecosystem}
		if entry.source != "" {
			attrs["source"] = entry.source
		}
		if err := g.AddNode(graph.Node{ID: entryID, Kind: graph.Entrypoint, Label: entry.path, Attrs: attrs}); err != nil {
			return err
		}
		if err := g.AddEdge(graph.Edge{From: id, To: entryID, Kind: graph.Exposes}); err != nil {
			return err
		}
	}
	return nil
}
