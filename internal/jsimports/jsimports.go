// Package jsimports reads one JavaScript or TypeScript file and reports which
// modules it imports and which of their exported members it uses. It parses the
// original source, so every line it reports is a line of the original file, and
// it never executes code, opens files or uses the network.
//
// The analysis is syntactic and looks at one file at a time. When it cannot
// tell what a file does it says so: a module whose use cannot be enumerated has
// WholeUse set, and code that may load modules that cannot be named is listed in
// Result.Incomplete.
package jsimports

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
	"sync/atomic"

	"github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars/javascript"
	"github.com/odvcencio/gotreesitter/grammars/tsx"
	"github.com/odvcencio/gotreesitter/grammars/typescript"
)

const (
	// MaxSize is the largest source Parse accepts, in bytes. Hostile input can
	// need several hundred bytes of memory for each byte of source.
	MaxSize = 1 << 20

	// maxDepth bounds the recursion over the syntax tree. The parser itself
	// does not recurse, but the walk does, and a Go stack overflow cannot be
	// recovered from.
	maxDepth = 10_000

	memoryBudget = 512 << 20

	// maxMembers bounds the members of all the imports of a file. Declaring a name
	// again adds a possible value to each of its uses, so without a limit they
	// grow with the square of the source.
	maxMembers = 1 << 20
)

var (
	ErrUnsupported = errors.New("unsupported file extension")
	ErrTooLarge    = errors.New("source is too large")
	ErrTooDeep     = errors.New("source is nested too deeply")
	ErrSyntax      = errors.New("syntax error")
	ErrTooComplex  = errors.New("source has too many uses of its imports")
)

// Import is one place where a file loads a module, resolves its path or refers to
// its types.
type Import struct {
	// Specifier is the module as written: "lodash/merge", "./util".
	Specifier string
	// Package is the npm package name: "lodash", "@scope/pkg". It is empty when
	// the specifier does not name one: relative paths, "node:" modules, URLs and
	// "#internal" imports. A bare built-in such as "fs" is reported as is,
	// because npm has packages with the same names.
	Package string
	// Line is where the import statement or the call starts.
	Line int
	// TypeOnly is set when the import does not exist at run time.
	TypeOnly bool
	// Members are the exported names the file uses, once per name and line. An
	// import that is declared but never used has none. Uses as a type do not
	// count.
	Members []Member
	// WholeUse is set when Members may not be the full list: the module object
	// is passed around, called, re-exported or indexed with a variable.
	WholeUse bool
}

// Member is a use of an exported name.
type Member struct {
	Name string
	Line int
}

// ReasonKind says why the imports of a file may not be the full list.
type ReasonKind string

const (
	// DynamicRequire is a require whose argument is not a constant string.
	DynamicRequire ReasonKind = "dynamic-require"
	// DynamicImport is an import() whose argument is not a constant string.
	DynamicImport ReasonKind = "dynamic-import"
	// RequireEscapes is a require function, or something that leads to one such
	// as module or createRequire, used in a way that cannot be followed.
	RequireEscapes ReasonKind = "require-escapes"
	// AMDDefine is a define() call with a dependency list.
	AMDDefine ReasonKind = "amd-define"
	// CodeEval is a use of eval or a call to Function.
	CodeEval ReasonKind = "code-eval"
	// FileLoad is a worker or a child process that runs another file.
	FileLoad ReasonKind = "file-load"
)

// Reason is a place that may load modules the analysis cannot name.
type Reason struct {
	Kind ReasonKind
	Line int
}

// Result is what one file imports, in source order.
type Result struct {
	Imports    []Import
	Incomplete []Reason
}

// Parse analyses src. The extension of name selects the language; the file is
// not opened. A source that cannot be analysed in full is an error, never a
// partial result.
//
// Callers should give ctx a deadline for each file. A source close to MaxSize can
// take a second or more even if it is as plain as "a\n" repeated, and hostile
// input can take longer. Parse stops soon after ctx is done.
func Parse(ctx context.Context, name string, src []byte) (res Result, err error) {
	if err := ctx.Err(); err != nil {
		return Result{}, fmt.Errorf("parse %s: %w", name, err)
	}
	language := languageFor(name)
	if language == nil {
		return Result{}, fmt.Errorf("parse %s: %w", name, ErrUnsupported)
	}
	if len(src) > MaxSize {
		return Result{}, fmt.Errorf("parse %s: %w: %d bytes, limit %d", name, ErrTooLarge, len(src), MaxSize)
	}
	// The source comes from untrusted repositories: a bug in the parser must
	// cost one file, not the whole scan.
	defer func() {
		if r := recover(); r != nil {
			res, err = Result{}, fmt.Errorf("parse %s: internal error: %v", name, r)
		}
	}()

	lang := language()
	parser := gotreesitter.NewParser(lang)
	parser.SetMemoryBudgetBytes(memoryBudget)
	var cancelled uint32
	parser.SetCancellationFlag(&cancelled)
	stop := context.AfterFunc(ctx, func() { atomic.StoreUint32(&cancelled, 1) })
	defer stop()

	tree, err := parser.ParseStrict(src)
	if tree != nil {
		defer tree.Release()
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return Result{}, fmt.Errorf("parse %s: %w", name, ctxErr)
	}
	if err != nil {
		return Result{}, fmt.Errorf("parse %s: %w", name, err)
	}
	root := tree.RootNode()
	if root == nil {
		return Result{}, fmt.Errorf("parse %s: %w", name, ErrSyntax)
	}
	if root.HasErrorOrMissing() {
		return Result{}, fmt.Errorf("parse %s: %w near line %d", name, ErrSyntax, errorLine(root))
	}

	w := newWalker(ctx, lang, src)
	w.visit(root, w.root)
	if w.err == nil {
		res = w.finish()
	}
	if w.err != nil {
		return Result{}, fmt.Errorf("parse %s: %w", name, w.err)
	}
	return res, nil
}

func languageFor(name string) func() *gotreesitter.Language {
	switch strings.ToLower(path.Ext(name)) {
	case ".js", ".mjs", ".cjs", ".jsx":
		return javascript.Language
	case ".ts", ".mts", ".cts":
		return typescript.Language
	case ".tsx":
		return tsx.Language
	}
	return nil
}

// errorLine finds roughly where the first syntax error is. The descent is
// bounded because it only improves a message.
func errorLine(n *gotreesitter.Node) int {
	for range 50 {
		var next *gotreesitter.Node
		for _, c := range n.Children() {
			if c.IsError() || c.IsMissing() || c.HasError() {
				next = c
				break
			}
		}
		if next == nil || next.IsError() || next.IsMissing() {
			if next != nil {
				n = next
			}
			break
		}
		n = next
	}
	return line(n)
}

func line(n *gotreesitter.Node) int { return int(n.StartPoint().Row) + 1 }

// packageName returns the npm package a specifier refers to, or "" if it does
// not refer to one.
func packageName(spec string) string {
	spec, _, _ = strings.Cut(spec, "?") // bundler queries: "pkg/file?raw"
	if spec == "" || strings.ContainsAny(spec[:1], "./#~\\") || strings.Contains(spec, ":") {
		return ""
	}
	first, rest, _ := strings.Cut(spec, "/")
	if !strings.HasPrefix(first, "@") {
		return first
	}
	second, _, _ := strings.Cut(rest, "/")
	if first == "@" || second == "" {
		return ""
	}
	return first + "/" + second
}
