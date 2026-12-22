// Package sourcescan finds the JavaScript and TypeScript files of a project and
// reports which modules they import. It reads only through the os.Root it is
// given, never follows links and never runs code.
//
// Its main rule is that whatever was not read or not understood is reported: as
// a Gap, or in Result.SkippedDirs for build output. These are left out by design
// and without a trace, so a caller must not take silence about them as proof:
//
//   - The folders node_modules, .git and bower_components.
//   - Commands in the "scripts" of a package.json. They can load packages, as in
//     node -e "require('lodash')" or node -r some-package, and are not analysed.
//     Search looks for names in them.
//   - Files that nothing marks as code. A file without extension is analysed if
//     its first line is a "#!" that runs node, tsx, ts-node, bun or deno; without
//     that line, or with an unknown extension, it is ignored. Search looks for
//     names in stylesheets, shell scripts and known configuration files.
package sourcescan

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Miguel7293/PiM/internal/jsimports"
)

// Reasons of a Gap. Those of jsimports.ReasonKind are added to these, written
// with "_": "dynamic_require", "code_eval". All are valid as
// findings.Usage.Reason.
const (
	// SyntaxError is a file that is not valid JavaScript or TypeScript.
	SyntaxError = "syntax_error"
	// TooDeep is a file whose code is nested too deeply to analyse.
	TooDeep = "nesting_too_deep"
	// ParseFailed is any other failure of the parser, such as lack of memory.
	ParseFailed = "parse_failed"
	// FileTooLarge is a file over Limits.MaxFileBytes.
	FileTooLarge = "file_too_large"
	// FileTimeout is a file that took longer than Limits.FileTimeout.
	FileTimeout = "file_timeout"
	// ScanTimeout is a file, or a folder, not reached before Limits.Timeout.
	ScanTimeout = "scan_timeout"
	// TooManyFiles is where the search stopped because of Limits.MaxFiles.
	// Nothing after it was looked at, not even to be listed.
	TooManyFiles = "too_many_files"
	// TooManyEntries is like TooManyFiles, for Limits.MaxEntries.
	TooManyEntries = "too_many_entries"
	// TooManyBytes is a file that did not fit in Limits.MaxTotalBytes.
	TooManyBytes = "too_many_bytes"
	// TooManyResults is a file whose imports did not fit in
	// Limits.MaxResultBytes.
	TooManyResults = "too_many_results"
	// FolderTooDeep is a folder below Limits.MaxDepth.
	FolderTooDeep = "folder_too_deep"
	// Unreadable is a file or folder that could not be read in full.
	Unreadable = "unreadable"
	// Changed is a file or folder that was replaced or resized during the scan.
	Changed = "changed_during_scan"
	// NotRegular is a FIFO, socket or device named like a source file.
	NotRegular = "not_a_regular_file"
	// LinkNotFollowed is a link to a source file, to a folder, or to something
	// that cannot be inspected.
	LinkNotFollowed = "link_not_followed"
	// UnsafePath is a file or folder whose name cannot be reported. The gap
	// names the folder that contains it.
	UnsafePath = "unsafe_path"
	// UnsupportedFile is a file with code in a format that is not analysed, or a
	// "#!" line too long to tell what runs the file.
	UnsupportedFile = "unsupported_file_type"
	// HTMLScript is an HTML file with a <script>, unless all it does is to load a
	// file that the scan reads.
	HTMLScript = "html_script"
	// UnsupportedEncoding is an HTML file or template that is not in an ASCII-based
	// encoding, so that a <script> cannot be looked for.
	UnsupportedEncoding = "unsupported_encoding"
	// EmbeddedModule is an import of a "data:" URL: the module is in the URL.
	EmbeddedModule = "embedded_module"
	// SpecifierTooLong is an import left out because of its absurd length.
	SpecifierTooLong = "specifier_too_long"
)

// Limits bounds a scan. A field that is not positive takes its default.
type Limits struct {
	// MaxFileBytes is the largest file read. It cannot exceed
	// jsimports.MaxSize, its default.
	MaxFileBytes int64
	// MaxFiles is how many files are read, not counting those without extension
	// whose first line shows that they are not scripts. The default, 20,000, is well above
	// large monorepos without their dependencies.
	MaxFiles int
	// MaxTotalBytes is how much source is read. The default is 256 MiB: 20,000
	// files of 13 KiB, more than the usual average.
	MaxTotalBytes int64
	// MaxResultBytes is roughly how much memory the Result takes. Hostile sources
	// may have an import every few bytes. The default is 256 MiB, several times
	// what MaxFiles ordinary files need. Which files are left out when it is
	// reached may vary.
	MaxResultBytes int64
	// MaxEntries is how many folder entries are looked at, whatever they are.
	// The default is 500,000.
	MaxEntries int
	// MaxDepth is how many folders deep the search goes. The default is 64.
	MaxDepth int
	// FileTimeout is the time for one file. The default is 15 s, as an ordinary
	// file of the maximum size can take a few seconds on a slow machine.
	FileTimeout time.Duration
	// Timeout is the time for the whole scan. The default is 10 min: Windows
	// can read as few as 60 small files per second the first time, which is
	// over 5 min for MaxFiles.
	Timeout time.Duration
	// Workers is how many files are analysed at once. The default is one per
	// CPU, up to 8. At most two of them take large files.
	Workers int
}

const (
	// A hostile file can make the parser use several hundred bytes per byte of
	// source, up to 512 MiB. Files over largeFile take turns in largeWorkers, so
	// the worst case is about 1 GiB for them plus some 50 MiB for each worker.
	largeFile    = 64 << 10
	largeWorkers = 2

	// maxNameLength bounds the specifiers and member names kept from a source.
	// npm limits package names to 214 characters.
	maxNameLength = 1024
)

func (l Limits) withDefaults() Limits {
	l.MaxFileBytes = min(positive(l.MaxFileBytes, jsimports.MaxSize), jsimports.MaxSize)
	l.MaxFiles = positive(l.MaxFiles, 20_000)
	l.MaxTotalBytes = positive(l.MaxTotalBytes, 256<<20)
	l.MaxResultBytes = positive(l.MaxResultBytes, 256<<20)
	l.MaxEntries = positive(l.MaxEntries, 500_000)
	l.MaxDepth = positive(l.MaxDepth, 64)
	l.FileTimeout = positive(l.FileTimeout, 15*time.Second)
	l.Timeout = positive(l.Timeout, 10*time.Minute)
	l.Workers = positive(l.Workers, min(runtime.GOMAXPROCS(0), 8))
	return l
}

func positive[T int | int64 | time.Duration](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}

// Place is a file or folder of the project.
type Place struct {
	// File is relative to the root and separated by "/"; "." is the root.
	File string
	// Test is set for files that are certainly tests; see isTestFile.
	Test bool
	// PackageDir is the closest folder, from the file's own upwards, with a
	// package.json. It is "." for the root and "" if there is none.
	PackageDir string
}

// Usage is one import of a file.
type Usage struct {
	Place
	jsimports.Import
}

// Gap is something that may hide an import.
type Gap struct {
	Place
	// Line is zero if the gap is not about one line.
	Line int
	// Reason is a stable code in snake_case.
	Reason string
}

// Totals counts files. Folders and links are not counted.
type Totals struct {
	// Analyzed files were parsed in full. They may still have gaps, such as a
	// require of a variable.
	Analyzed int
	// Skipped files hold no code to analyse: type declarations (.d.ts), and HTML
	// and Handlebars without scripts.
	Skipped int
	// WithGaps files have at least one gap.
	WithGaps int
}

// Mention is a searched name that a file contains as text, wherever it is: a
// string, a comment or the name of a variable. The text around it is not kept.
type Mention struct {
	Place
	Name string
	// Count is how many times the file has the name. It is zero if the name is
	// the extension of the file, as template engines are loaded by extension.
	Count int
}

// Result is what a project imports. It is the same for the same files and
// limits, unless a limit of time or Limits.MaxResultBytes is reached.
type Result struct {
	// Usages are sorted by file and, within it, in source order.
	Usages []Usage
	// Gaps are sorted by file, line and reason, without duplicates.
	Gaps []Gap
	// SkippedDirs are the build output folders that were not entered, sorted.
	// They are entered only when there is no JavaScript or TypeScript file
	// outside them.
	SkippedDirs []string
	Totals      Totals
	// ProductFiles is how many of the analysed files are not tests.
	ProductFiles int
	// PackageDirs are the folders with a package.json, sorted.
	PackageDirs []string
	// Mentions are sorted by file and name. Only Search fills them.
	Mentions []Mention
}

// Scan analyses the sources under root. Reaching a limit is not an error: it
// leaves a Gap. Scan fails only if ctx is done.
func Scan(ctx context.Context, root *os.Root, limits Limits) (Result, error) {
	return Search(ctx, root, limits, nil)
}

// Search is Scan and also looks for names, as text, in every source it reads and
// in stylesheets, shell scripts and configuration files; see isConfigFile and
// isToolConfig. A configuration file that cannot be read leaves a Gap.
//
// names is called once, when the folders with a package.json are known, and
// returns what to look for. If it is nil, no configuration file is read.
func Search(ctx context.Context, root *os.Root, limits Limits, names func(packageDirs []string) []string) (Result, error) {
	limits = limits.withDefaults()
	scanCtx, cancel := context.WithTimeout(ctx, limits.Timeout)
	defer cancel()

	w := &walker{ctx: scanCtx, root: root, limits: limits, searching: names != nil}
	w.walk()
	slices.Sort(w.packageDirs)

	a := &analyzer{root: root, limits: limits, code: make(map[string]bool)}
	for _, f := range w.files {
		if f.kind == codeFile {
			a.code[f.File] = true
		}
	}
	if names != nil {
		a.names = newMatcher(names(slices.Clone(w.packageDirs)))
	}
	outcomes := a.all(scanCtx, w.files)
	if err := ctx.Err(); err != nil {
		return Result{}, fmt.Errorf("scan sources: %w", err)
	}

	res := Result{Gaps: w.gaps, SkippedDirs: w.skippedDirs, Totals: w.totals, PackageDirs: w.packageDirs}
	for ext, place := range w.extensions {
		if a.names.has(ext) {
			res.Mentions = append(res.Mentions, Mention{Place: place, Name: ext})
		}
	}
	for i, out := range outcomes {
		place := w.files[i].Place
		for _, imp := range out.imports {
			res.Usages = append(res.Usages, Usage{place, imp})
		}
		for _, g := range out.gaps {
			res.Gaps = append(res.Gaps, Gap{place, g.line, g.reason})
		}
		for name, count := range out.mentions {
			res.Mentions = append(res.Mentions, Mention{place, name, count})
		}
		if len(out.gaps) > 0 {
			res.Totals.WithGaps++
		}
		if out.analyzed {
			res.Totals.Analyzed++
			if !place.Test {
				res.ProductFiles++
			}
		}
		if out.skipped {
			res.Totals.Skipped++
		}
	}
	slices.SortStableFunc(res.Usages, func(a, b Usage) int { return strings.Compare(a.File, b.File) })
	slices.SortFunc(res.Gaps, func(a, b Gap) int {
		return cmp.Or(strings.Compare(a.File, b.File), a.Line-b.Line, strings.Compare(a.Reason, b.Reason))
	})
	res.Gaps = slices.Compact(res.Gaps)
	slices.Sort(res.SkippedDirs)
	slices.SortFunc(res.Mentions, func(a, b Mention) int {
		return cmp.Or(strings.Compare(a.File, b.File), strings.Compare(a.Name, b.Name), a.Count-b.Count)
	})
	return res, nil
}

// all returns one outcome per file, in the same order.
func (a *analyzer) all(ctx context.Context, files []file) []outcome {
	outcomes := make([]outcome, len(files))
	var small, large []int
	for i, f := range files {
		if f.info.Size() > largeFile {
			large = append(large, i)
		} else {
			small = append(small, i)
		}
	}
	var wg sync.WaitGroup
	run := func(workers int, queue []int) {
		jobs := make(chan int, len(queue))
		for _, i := range queue {
			jobs <- i
		}
		close(jobs)
		for range min(workers, len(queue)) {
			wg.Go(func() {
				for i := range jobs {
					outcomes[i] = a.analyzeSafely(ctx, files[i])
				}
			})
		}
	}
	run(a.limits.Workers, small)
	run(min(a.limits.Workers, largeWorkers), large)
	wg.Wait()
	return outcomes
}
