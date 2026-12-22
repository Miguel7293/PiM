package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

const grammarModule = "github.com/odvcencio/gotreesitter"

var (
	licenseName = regexp.MustCompile(`(?i)^((licen[cs]e|copying|copyright|unlicense)(-[a-z0-9-]+)?|[a-z0-9]+-licen[cs]e)(\.(md|txt))?$`)
	noticeName  = regexp.MustCompile(`(?i)^(notice|patents|third[-_]party[-_](notices?|licenses?))(\.(md|txt))?$`)
)

// unlinked are license files of objects that the released binaries never link.
var unlinked = map[string]bool{
	// BoringSSL, only linked with GOEXPERIMENT=boringcrypto.
	"src/crypto/internal/boring/LICENSE": true,
}

type goPackage struct {
	ImportPath string
	Dir        string
	Standard   bool
	Module     *struct {
		Path, Version, Dir string
		Main               bool
	}
	GoFiles, SFiles, HFiles []string
}

// listPackages returns the packages that a build of pattern links.
func listPackages(root, target, pattern string) ([]goPackage, error) {
	goos, goarch, ok := strings.Cut(target, "/")
	if !ok {
		return nil, fmt.Errorf("invalid target %q", target)
	}
	cmd := exec.Command("go", "list", "-deps", "-json=ImportPath,Dir,Standard,Module,GoFiles,SFiles,HFiles", pattern)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+goarch)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list for %s: %w: %s", target, err, stderr.String())
	}
	var packages []goPackage
	for dec := json.NewDecoder(bytes.NewReader(out)); ; {
		var p goPackage
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			return packages, nil
		} else if err != nil {
			return nil, fmt.Errorf("read go list output: %w", err)
		}
		packages = append(packages, p)
	}
}

// unit is a module, or the standard library, with what is linked from it.
type unit struct {
	path, version, dir string
	dirs               map[string]bool // linked package directories, relative
	files              map[string]bool // their source files, relative
}

// goComponents describes the standard library and the modules linked in any of
// the targets, and returns the modules with their versions.
func goComponents(root string, targets []string, pattern string) ([]component, map[string]string, error) {
	std := &unit{path: "Go standard library and runtime", version: runtime.Version(), dirs: map[string]bool{}, files: map[string]bool{}}
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return nil, nil, fmt.Errorf("go env GOROOT: %w", err)
	}
	std.dir = strings.TrimSpace(string(out))
	units := map[string]*unit{}
	for _, target := range targets {
		packages, err := listPackages(root, target, pattern)
		if err != nil {
			return nil, nil, err
		}
		for _, p := range packages {
			u := std
			if !p.Standard {
				if p.Module == nil {
					return nil, nil, fmt.Errorf("package %s has no module", p.ImportPath)
				}
				if p.Module.Main {
					continue
				}
				if u = units[p.Module.Path]; u == nil {
					u = &unit{path: p.Module.Path, version: p.Module.Version, dir: p.Module.Dir, dirs: map[string]bool{}, files: map[string]bool{}}
					units[u.path] = u
				}
			}
			rel, err := filepath.Rel(u.dir, p.Dir)
			if err != nil {
				return nil, nil, fmt.Errorf("package %s: %w", p.ImportPath, err)
			}
			rel = filepath.ToSlash(rel)
			u.dirs[rel] = true
			for _, name := range slices.Concat(p.GoFiles, p.SFiles, p.HFiles) {
				u.files[path.Join(rel, name)] = true
			}
		}
	}
	c, err := std.component()
	if err != nil {
		return nil, nil, err
	}
	c.source = "https://go.dev"
	c.note = "includes the golang.org/x packages that the Go distribution vendors, under the same license"
	components := []component{c}
	versions := map[string]string{}
	for _, name := range sortedKeys(units) {
		u := units[name]
		versions[name] = u.version
		c, err := u.component()
		if err != nil {
			return nil, nil, err
		}
		c.source = "https://pkg.go.dev/" + name + "@" + u.version
		components = append(components, c)
	}
	return components, versions, nil
}

func (u *unit) component() (component, error) {
	c := component{name: u.path, version: u.version}
	// A license applies to the directory it is in and to those below, so the
	// ones of nested code count only if that code is linked.
	parents := map[string]bool{".": true}
	for dir := range u.dirs {
		for ; dir != "."; dir = path.Dir(dir) {
			parents[dir] = true
		}
	}
	var licenses []string
	var extra []section
	for _, dir := range sortedKeys(parents) {
		entries, err := os.ReadDir(filepath.Join(u.dir, dir))
		if err != nil {
			return c, fmt.Errorf("%s: %w", u.path, err)
		}
		for _, entry := range entries {
			isNotice := noticeName.MatchString(entry.Name())
			if entry.IsDir() || !isNotice && !licenseName.MatchString(entry.Name()) {
				continue
			}
			title := path.Join(dir, entry.Name())
			if unlinked[title] {
				continue
			}
			data, err := os.ReadFile(filepath.Join(u.dir, title))
			if err != nil {
				return c, fmt.Errorf("%s: %w", u.path, err)
			}
			if isNotice {
				extra = append(extra, section{title, string(data)})
				continue
			}
			names, err := c.addLicense(title, string(data))
			if err != nil {
				return c, err
			}
			licenses = append(licenses, names...)
		}
	}
	if len(licenses) == 0 {
		return c, fmt.Errorf("%s: no license file", u.path)
	}
	c.texts = append(c.texts, extra...)
	if u.path == grammarModule {
		names, note, err := u.grammars()
		if err != nil {
			return c, err
		}
		licenses, c.note = append(licenses, names...), note
	}
	var err error
	if c.license, err = expression(licenses); err != nil {
		return c, fmt.Errorf("%s: %w", u.path, err)
	}
	var notices []section
	for _, file := range sortedKeys(u.files) {
		found, err := fileNotices(filepath.Join(u.dir, file))
		if err != nil {
			return c, fmt.Errorf("%s: %w", u.path, err)
		}
		for _, text := range found {
			notices = append(notices, section{file, text})
		}
	}
	return c, c.addSourceNotices(notices)
}

// grammars returns the licenses of the grammars in gotreesitter. Each grammar
// is a work of its own, with its license in the audit that the module ships.
// The runtime package has scanners and tables of all of them, whichever are
// imported, so all count.
func (u *unit) grammars() (licenses []string, note string, err error) {
	if !u.dirs["grammars/runtime"] {
		return nil, "", nil
	}
	data, err := os.ReadFile(filepath.Join(u.dir, "licenses", "grammars.json"))
	if err != nil {
		return nil, "", fmt.Errorf("license audit of the grammars: %w", err)
	}
	var audit struct {
		Entries []struct{ Name, SPDX string }
	}
	if err := json.Unmarshal(data, &audit); err != nil {
		return nil, "", fmt.Errorf("license audit of the grammars: %w", err)
	}
	spdx := map[string]string{}
	for _, e := range audit.Entries {
		spdx[e.Name] = e.SPDX
		licenses = append(licenses, e.SPDX)
	}
	var imported []string
	for _, dir := range sortedKeys(u.dirs) {
		name, ok := strings.CutPrefix(dir, "grammars/")
		if !ok || strings.Contains(name, "/") || name == "runtime" || name == "grammar_blobs" {
			continue
		}
		if spdx[name] == "" {
			return nil, "", fmt.Errorf("grammar %s: no license in the audit", name)
		}
		imported = append(imported, name+" ("+spdx[name]+")")
	}
	return licenses, "grammars in use: " + strings.Join(imported, ", ") +
		". The scanners and tables of the other grammars are linked too; THIRD_PARTY_NOTICES has the license of each one", nil
}

// fileNotices returns the comments of a source file that carry a notice.
func fileNotices(name string) ([]string, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	if filepath.Ext(name) != ".go" {
		return commentNotices(normalize(string(data)) + "\n"), nil
	}
	file, err := parser.ParseFile(token.NewFileSet(), name, data, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, group := range file.Comments {
		if text := group.Text(); wantsNotice(text) {
			out = append(out, text)
		}
	}
	return out, nil
}
