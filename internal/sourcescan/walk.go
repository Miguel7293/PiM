package sourcescan

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/Miguel7293/PiM/internal/safeopen"
)

// file is a file to read. info is from before it was opened, to notice if it is
// replaced.
type file struct {
	Place
	kind fileKind
	info fs.FileInfo
	// lang is the extension that a script without one should have.
	lang string
}

func (f file) name() string { return path.Base(f.File) }

// maxConfigBytes bounds a configuration file. They are searched, not parsed, so
// it can be above jsimports.MaxSize.
const maxConfigBytes = 4 << 20

// folder is a folder to list. Its Place has the package and the test flag that
// its content inherits.
type folder struct {
	Place
	depth int
}

type walker struct {
	ctx    context.Context
	root   *os.Root
	limits Limits

	// output is the build output folders found while they are not entered.
	output      []folder
	enterOutput bool
	hasCode     bool
	entries     int
	bytes       int64
	stopped     bool

	files       []file
	gaps        []Gap
	skippedDirs []string
	totals      Totals
	packageDirs []string

	// searching is set to also read configuration files.
	searching bool
	// extensions has, without the dot, those of files that are not code, with
	// the first file that is not a test.
	extensions map[string]Place
}

func (w *walker) walk() {
	w.dir(folder{Place: Place{File: "."}})
	output := w.output
	if w.hasCode || w.stopped {
		for _, d := range output {
			w.skippedDirs = append(w.skippedDirs, d.File)
		}
		return
	}
	w.enterOutput = true
	for _, d := range output {
		w.dir(d)
	}
}

func (w *walker) gap(p Place, reason string) { w.gaps = append(w.gaps, Gap{Place: p, Reason: reason}) }

func (w *walker) fileGap(p Place, reason string) {
	w.gap(p, reason)
	w.totals.WithGaps++
}

// stop ends the whole search.
func (w *walker) stop(p Place, reason string) {
	w.gap(p, reason)
	w.stopped = true
}

// expired stops the search if there is no time left.
func (w *walker) expired(p Place) bool {
	if w.ctx.Err() == nil {
		return false
	}
	w.stop(p, ScanTimeout)
	return true
}

func (w *walker) dir(d folder) {
	if w.stopped || w.expired(d.Place) {
		return
	}
	if d.depth > w.limits.MaxDepth {
		w.gap(d.Place, FolderTooDeep)
		return
	}
	// One more than what is left tells a folder that fits from one that does
	// not. The latter is left out whole, because the order in which the system
	// lists it, and so which entries would fit, may vary.
	entries, reason := w.list(d.File, w.limits.MaxEntries-w.entries+1)
	if len(entries) > w.limits.MaxEntries-w.entries {
		w.stop(d.Place, TooManyEntries)
		return
	}
	if reason != "" {
		w.gap(d.Place, reason)
	}
	w.entries += len(entries)
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })

	hasManifest := slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return e.Name() == "package.json" && !e.IsDir() })
	if hasManifest {
		d.PackageDir = d.File
		w.packageDirs = append(w.packageDirs, d.File)
	}
	var subdirs []folder
	for _, e := range entries {
		if e.IsDir() {
			if sub, ok := w.subdir(d, e.Name(), hasManifest || d.File == "."); ok {
				subdirs = append(subdirs, sub)
			}
			continue
		}
		if w.expired(d.Place) {
			return
		}
		if w.file(d, e); w.stopped {
			return
		}
	}
	for _, sub := range subdirs {
		w.dir(sub)
	}
}

// list returns up to limit entries of a folder. If it also returns a reason, the
// entries are not all.
func (w *walker) list(name string, limit int) ([]fs.DirEntry, string) {
	before, err := w.root.Lstat(name)
	if err != nil {
		return nil, Unreadable
	}
	if !before.IsDir() {
		return nil, Changed
	}
	f, err := safeopen.Open(w.root, name)
	if err != nil {
		return nil, Unreadable
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(before, opened) {
		return nil, Changed
	}
	var entries []fs.DirEntry
	for len(entries) < limit {
		batch, err := f.ReadDir(min(limit-len(entries), 1024))
		entries = append(entries, batch...)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return entries, Unreadable
		}
	}
	return entries, ""
}

// subdir returns the folder name of d, if it has to be entered now.
func (w *walker) subdir(d folder, name string, inProjectDir bool) (folder, bool) {
	if ignoredDirs[name] {
		return folder{}, false
	}
	if !reportable(d.File, name) {
		w.gap(d.Place, UnsafePath)
		return folder{}, false
	}
	sub := folder{Place: d.Place, depth: d.depth + 1}
	sub.File = path.Join(d.File, name)
	sub.Test = d.Test || isTestDir(name, inProjectDir)
	if outputDirs[name] && !w.enterOutput {
		w.output = append(w.output, sub)
		return folder{}, false
	}
	return sub, true
}

func (w *walker) file(d folder, e fs.DirEntry) {
	name := e.Name()
	kind := kindOf(name)
	if w.searching && (isToolConfig(d.File, name) || (d.File == "." || d.File == d.PackageDir) && isConfigFile(name)) {
		kind = configFile
	}
	if w.searching && kind == otherFile && isStylesheet(name) {
		kind = styleFile
	}
	// Windows junctions are irregular files to Go.
	if e.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		w.link(d, name, kind)
		return
	}
	w.extension(d, name, kind)
	switch kind {
	case otherFile:
		return
	case declarationFile:
		w.totals.Skipped++
		return
	}
	p := d.Place
	p.File = path.Join(d.File, name)
	p.Test = d.Test || isTestFile(name)
	var info fs.FileInfo
	var lang, reason string
	if kind == noExtension {
		if !e.Type().IsRegular() {
			return
		}
		var err error
		if info, err = w.root.Lstat(p.File); err != nil {
			reason = Unreadable
		} else if lang, reason = scriptLanguage(w.root, p.File, info); lang == "" && reason == "" {
			return
		}
		kind = codeFile
		if lang == otherScript {
			if !w.searching {
				return
			}
			kind, lang = configFile, ""
		}
	}
	if !reportable(d.File, name) {
		w.fileGap(d.Place, UnsafePath)
		return
	}
	if reason != "" {
		w.fileGap(p, reason)
		return
	}
	if kind == unsupportedFile {
		w.fileGap(p, UnsupportedFile)
		return
	}
	if info == nil {
		var err error
		if info, err = w.root.Lstat(p.File); err != nil {
			w.fileGap(p, Unreadable)
			return
		}
	}
	if !info.Mode().IsRegular() {
		w.fileGap(p, NotRegular)
		return
	}
	if kind == codeFile {
		w.hasCode = true
	}
	maxBytes := w.limits.MaxFileBytes
	if kind == configFile || kind == styleFile {
		maxBytes = maxConfigBytes
	}
	switch {
	case info.Size() > maxBytes:
		w.fileGap(p, FileTooLarge)
	case len(w.files) >= w.limits.MaxFiles:
		w.stop(p, TooManyFiles)
		w.totals.WithGaps++
	case info.Size() > w.limits.MaxTotalBytes-w.bytes:
		w.fileGap(p, TooManyBytes)
	default:
		w.bytes += info.Size()
		w.files = append(w.files, file{Place: p, kind: kind, info: info, lang: lang})
	}
}

func (w *walker) extension(d folder, name string, kind fileKind) {
	if !w.searching || d.Test || (kind != otherFile && kind != templateFile && kind != styleFile) || !reportable(d.File, name) {
		return
	}
	ext := strings.TrimPrefix(path.Ext(name), ".")
	if _, ok := w.extensions[ext]; ok || ext == "" {
		return
	}
	if w.extensions == nil {
		w.extensions = make(map[string]Place)
	}
	p := d.Place
	p.File = path.Join(d.File, name)
	w.extensions[ext] = p
}

// link records a link unless it certainly does not lead to code.
func (w *walker) link(d folder, name string, kind fileKind) {
	if ignoredDirs[name] || kind == declarationFile {
		return
	}
	full := path.Join(d.File, name)
	if (kind == otherFile || kind == noExtension) && w.harmless(full) {
		return
	}
	if !reportable(d.File, name) {
		w.gap(d.Place, UnsafePath)
		return
	}
	p := d.Place
	p.File = full
	p.Test = d.Test || isTestFile(name)
	w.gap(p, LinkNotFollowed)
}

// harmless tells whether a link leads, inside the root, to a file without code,
// or to nothing. Only a target without extension is opened, by its own path, to
// see if it is a script.
func (w *walker) harmless(link string) bool {
	info, err := w.root.Stat(link)
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	target, err := w.root.Readlink(link)
	if err != nil {
		return false
	}
	target = strings.ReplaceAll(target, `\`, "/")
	kind := kindOf(path.Base(target))
	if kind != otherFile && kind != declarationFile && kind != noExtension {
		return false
	}
	// The target may be another link, with a name that says nothing.
	target = path.Join(path.Dir(link), target)
	next, err := w.root.Lstat(target)
	if err != nil || !next.Mode().IsRegular() || !os.SameFile(info, next) {
		return false
	}
	if kind == noExtension {
		lang, reason := scriptLanguage(w.root, target, next)
		return (lang == "" || lang == otherScript) && reason == ""
	}
	return true
}
