package reach

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/Miguel7293/PiM/internal/safeopen"
)

const (
	maxManifest  = 4 << 20
	maxManifests = 64 << 20 // all of them together
	maxLockfile  = 64 << 20 // the limit of recon

	// These are far above any real project. A package.json with more patterns is
	// taken as unreadable, and a .gitignore with more lines about output folders
	// as if it did not exist: both lead to findings.UsageUnknown.
	maxWorkspaces  = 1000
	maxIgnoreLines = 100
)

// project is what the package.json files and the lockfile say about how imports
// are resolved.
type project struct {
	// manifests has every package.json by folder, nil if it cannot be read.
	manifests map[string]*manifest
	// lock has the packages of a package-lock.json by path, such as
	// "node_modules/a" or "packages/b". It is nil if there is none or if its
	// format does not have them.
	lock map[string]lockEntry
	// workspaces are the patterns of the root for the folders that share its
	// installation. Those with "!" exclude.
	workspaces []string
	// ignored are the lines about output folders of each .gitignore next to a
	// package.json, by folder.
	ignored map[string][]string
	// peers is set if the lockfile records the peer dependencies.
	peers bool

	foreignDirs map[string]bool // the answers of foreign
}

type manifest struct {
	name    string
	deps    map[string][]string // the ranges of each installed name
	scripts map[string]string
}

type lockEntry struct {
	Name     string          `json:"name"`
	Version  string          `json:"version"`
	Resolved string          `json:"resolved"`
	Link     bool            `json:"link"`
	Bin      json.RawMessage `json:"bin"`
}

// loadProject stops early if ctx is done.
func loadProject(ctx context.Context, root *os.Root, packageDirs []string) *project {
	p := &project{manifests: make(map[string]*manifest), ignored: make(map[string][]string), foreignDirs: make(map[string]bool)}
	left := int64(maxManifests)
	for _, dir := range packageDirs {
		if ctx.Err() != nil {
			return p
		}
		data, err := readFile(root, path.Join(dir, "package.json"), min(left, maxManifest))
		left -= int64(len(data))
		if err != nil {
			p.manifests[dir] = nil
			continue
		}
		m, workspaces := parseManifest(data)
		p.manifests[dir] = m
		if dir == "." {
			p.workspaces = workspaces
		}
		if data, err := readFile(root, path.Join(dir, ".gitignore"), 1<<20); err == nil {
			if about := outputLines(data); len(about) > 0 {
				p.ignored[dir] = about
			}
		}
	}
	if data, err := readFile(root, "pnpm-workspace.yaml", 1<<20); err == nil {
		p.workspaces = append(p.workspaces, pnpmWorkspaces(data)...)
	}
	if len(p.workspaces) > maxWorkspaces {
		p.workspaces, p.manifests["."] = nil, nil
	}
	if ctx.Err() != nil {
		return p
	}
	if data, err := readFile(root, "package-lock.json", maxLockfile); err == nil {
		var lock struct {
			Packages map[string]lockEntry `json:"packages"`
		}
		if json.Unmarshal(data, &lock) == nil && len(lock.Packages) > 0 {
			p.lock = lock.Packages
		}
	}
	p.peers = p.lock != nil
	if _, err := root.Lstat("package-lock.json"); errors.Is(err, fs.ErrNotExist) {
		// recon prefers package-lock.json, and pnpm to Yarn.
		_, err := root.Lstat("pnpm-lock.yaml")
		p.peers = err == nil
	}
	return p
}

var errNotRead = errors.New("file cannot be read")

// readFile reads a regular file of the project without following links.
func readFile(root *os.Root, name string, limit int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errNotRead
	}
	f, err := safeopen.Open(root, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, fs.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errNotRead
	}
	return data, nil
}

// parseManifest returns nil if data is not a valid package.json.
func parseManifest(data []byte) (*manifest, []string) {
	var raw struct {
		Name       string            `json:"name"`
		Prod       map[string]string `json:"dependencies"`
		Dev        map[string]string `json:"devDependencies"`
		Optional   map[string]string `json:"optionalDependencies"`
		Peer       map[string]string `json:"peerDependencies"`
		Scripts    map[string]string `json:"scripts"`
		Workspaces json.RawMessage   `json:"workspaces"`
	}
	if json.Unmarshal([]byte(strings.TrimPrefix(string(data), "\ufeff")), &raw) != nil {
		return nil, nil
	}
	m := &manifest{name: raw.Name, deps: make(map[string][]string), scripts: raw.Scripts}
	for _, group := range []map[string]string{raw.Prod, raw.Dev, raw.Optional, raw.Peer} {
		for name, spec := range group {
			m.deps[name] = append(m.deps[name], spec)
		}
	}
	var workspaces []string
	if json.Unmarshal(raw.Workspaces, &workspaces) != nil {
		var object struct {
			Packages []string `json:"packages"`
		}
		_ = json.Unmarshal(raw.Workspaces, &object) // without patterns nothing is a workspace
		workspaces = object.Packages
	}
	return m, workspaces
}

func lines(data []byte) []string {
	var out []string
	for line := range strings.Lines(string(data)) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

// outputLines returns the lines of a .gitignore that generatedFolder may need.
func outputLines(data []byte) []string {
	var out []string
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || !strings.Contains(line, "dist") && !strings.Contains(line, "build") && !strings.Contains(line, "out") {
			continue
		}
		if len(out) == maxIgnoreLines {
			return nil
		}
		out = append(out, strings.Clone(line))
	}
	return out
}

// pnpmWorkspaces reads the list "packages" as pnpm writes it. Any other way of
// writing it gives no patterns, and then no folder counts as a workspace.
func pnpmWorkspaces(data []byte) []string {
	var out []string
	inside := false
	for _, line := range lines(data) {
		item, isItem := strings.CutPrefix(line, "- ")
		switch {
		case !isItem:
			inside = line == "packages:"
		case inside:
			item, _, _ = strings.Cut(item, " #")
			out = append(out, strings.Trim(strings.TrimSpace(item), `"'`))
		}
	}
	return out
}

// member tells whether a folder shares the installation of the root.
func (p *project) member(dir string) bool {
	if dir == "." {
		return true
	}
	if _, ok := p.lock[dir]; ok {
		return true
	}
	found := false
	for _, pattern := range p.workspaces {
		pattern, exclude := strings.CutPrefix(pattern, "!")
		if matchPath(strings.Split(path.Clean(pattern), "/"), strings.Split(dir, "/")) {
			if exclude {
				return false
			}
			found = true
		}
	}
	return found
}

// matchPath keeps every length of dir that the pattern may have taken so far.
// Trying them one by one would take exponential time with several "**".
func matchPath(pattern, dir []string) bool {
	taken := make([]bool, len(dir)+1)
	taken[0] = true
	for _, segment := range pattern {
		if segment == "**" {
			for i := 1; i <= len(dir); i++ {
				taken[i] = taken[i] || taken[i-1]
			}
			continue
		}
		left := false
		for i := len(dir); i > 0; i-- {
			ok := false
			if taken[i-1] {
				ok, _ = path.Match(segment, dir[i-1])
			}
			taken[i] = ok
			left = left || ok
		}
		taken[0] = false
		if !left {
			return false
		}
	}
	return taken[len(dir)]
}

// foreign tells whether a folder has dependencies of its own that the lockfile of
// the root does not describe.
func (p *project) foreign(dir string) bool {
	foreign, known := p.foreignDirs[dir]
	if !known {
		m, ok := p.manifests[dir]
		foreign = ok && (m == nil || len(m.deps) > 0) && !p.member(dir)
		p.foreignDirs[dir] = foreign
	}
	return foreign
}

// parents returns dir and the folders above it, up to the root.
func parents(dir string) []string {
	var out []string
	for ; dir != "." && dir != ""; dir = path.Dir(dir) {
		out = append(out, dir)
	}
	return append(out, ".")
}

// installed finds what a file of a folder gets for a name, as Node.js does.
func (p *project) installed(dir, name string) (lockEntry, bool) {
	for _, d := range parents(dir) {
		if e, ok := p.lock[path.Join(d, "node_modules", name)]; ok {
			if e.Name == "" {
				e.Name = name
			}
			return e, true
		}
	}
	return lockEntry{}, false
}

// realName returns the package that a dependency installs: the name itself, or
// the target of an alias such as "npm:lodash@^4".
func realName(name, spec string) string {
	target, ok := strings.CutPrefix(spec, "npm:")
	if !ok {
		return name
	}
	if at := strings.LastIndex(target, "@"); at > 0 {
		return target[:at]
	}
	if target == "" || target[0] >= '0' && target[0] <= '9' || strings.ContainsAny(target[:1], "^~<>=*") {
		return name // Yarn writes ranges as "npm:^4"
	}
	return target
}

// unreadManifest tells whether the dependencies of some folder are not known.
func (p *project) unreadManifest() bool {
	for _, m := range p.manifests {
		if m == nil {
			return true
		}
	}
	return false
}

// unreadLocalPackage tells whether a dependency is a folder whose code is not
// among what was read.
func (p *project) unreadLocalPackage() bool {
	if p.lock != nil {
		for _, e := range p.lock {
			if _, read := p.manifests[path.Clean(e.Resolved)]; e.Link && !read {
				return true
			}
		}
		return false
	}
	names := make(map[string]bool)
	for _, m := range p.manifests {
		if m != nil {
			names[m.name] = true
		}
	}
	for dir, m := range p.manifests {
		if m == nil || p.foreign(dir) {
			continue
		}
		for name, specs := range m.deps {
			for _, spec := range specs {
				for _, prefix := range []string{"file:", "link:", "portal:", "workspace:", "./", "../", "/", "~/"} {
					if strings.HasPrefix(spec, prefix) && !names[name] {
						return true
					}
				}
			}
		}
	}
	return false
}

// toolFolders are only written by tools. Projects may keep sources in others,
// such as "build".
var toolFolders = map[string]bool{
	"coverage": true, ".next": true, ".nuxt": true, ".output": true, ".svelte-kit": true, ".vercel": true,
	".netlify": true, ".cache": true, ".parcel-cache": true, ".turbo": true, ".angular": true, "storybook-static": true,
}

// generatedFolder tells whether a folder certainly has no code of the project:
// only tools use its name, or a .gitignore leaves it out.
func (p *project) generatedFolder(dir string) bool {
	base := path.Base(dir)
	if toolFolders[base] {
		return true
	}
	for _, from := range parents(path.Dir(dir)) {
		relative := dir
		if from != "." {
			relative = strings.TrimPrefix(dir, from+"/")
		}
		ignored := false
		for _, line := range p.ignored[from] {
			if strings.HasPrefix(line, "!") && strings.Contains(line, base) {
				return false
			}
			line = strings.TrimSuffix(line, "/")
			ignored = ignored || line == base || line == "**/"+base || line == "/"+relative ||
				line == relative && strings.Contains(relative, "/")
		}
		if ignored {
			return true
		}
	}
	return false
}

// words splits a script.
func words(script string) []string {
	return strings.FieldsFunc(script, func(r rune) bool { return strings.ContainsRune(" \t\r\n&|;()\"'`", r) })
}

// plainWords are the words of a script that are not commands of a package.
var plainWords = make(map[string]bool)

func init() {
	for _, word := range strings.Fields(`node npm npx yarn pnpm bun corepack run exec ci install test start build dev
		watch serve lint format clean prepare production development echo rm cp mv mkdir cd exit true false set export
		git docker sh bash if then else fi src lib app server client web public scripts`) {
		plainWords[word] = true
	}
}

// unknownCommand tells whether a script may run a command of an unknown package.
// "tsc" is a command of typescript, and only package-lock.json says so.
func (p *project) unknownCommand(deps *dependencies) bool {
	if p.lock != nil {
		return false
	}
	for dir, m := range p.manifests {
		if m == nil || p.foreign(dir) {
			continue
		}
		for _, script := range m.scripts {
			for _, word := range words(script) {
				if strings.HasPrefix(word, "-") || strings.ContainsAny(word, "/.=$:*\\") || strings.Trim(word, "0123456789") == "" {
					continue
				}
				if _, isScript := m.scripts[word]; !isScript && !plainWords[word] && len(deps.byLabel[word]) == 0 {
					return true
				}
			}
		}
	}
	return false
}
