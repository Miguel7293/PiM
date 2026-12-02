// Package recon performs static, local manifest analysis without executing code.
package recon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Miguel7293/PiM/internal/graph"
)

var ErrNoManifest = errors.New("no recognized manifest (go.mod or package.json)")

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
}

// Scan accepts a repository root or a single manifest. npm versions come from a
// sibling package-lock.json when present; nothing is fetched or executed.
func Scan(ctx context.Context, target string) (*graph.StructureGraph, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("scan %q: %w", target, err)
	}
	info, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("inspect target %q: %w", target, err)
	}
	files := []string{}
	if info.IsDir() {
		for _, name := range []string{"go.mod", "package.json"} {
			path := filepath.Join(target, name)
			if _, err := os.Stat(path); err == nil {
				files = append(files, path)
			} else if !errors.Is(err, fs.ErrNotExist) {
				return nil, fmt.Errorf("inspect manifest %q: %w", path, err)
			}
		}
	} else if name := filepath.Base(target); name == "go.mod" || name == "package.json" {
		files = append(files, target)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("scan %q: %w", target, ErrNoManifest)
	}
	g := &graph.StructureGraph{}
	for _, path := range files {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("scan %q: %w", path, err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read manifest %q: %w", path, err)
		}
		var p project
		if filepath.Base(path) == "go.mod" {
			p, err = parseGo(data)
			if err == nil {
				var paths []string
				paths, err = goEntrypoints(ctx, filepath.Dir(path))
				for _, entry := range paths {
					p.entries = append(p.entries, entrypoint{path: entry})
				}
			}
		} else {
			p, err = parseNPM(data)
			if err == nil {
				p, err = withNPMLock(p, filepath.Dir(path))
			}
		}
		if err != nil {
			return nil, fmt.Errorf("scan manifest %q: %w", path, err)
		}
		if err = addProject(g, p); err != nil {
			return nil, fmt.Errorf("build graph for %q: %w", path, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("scan %q: %w", target, err)
	}
	return g, nil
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
