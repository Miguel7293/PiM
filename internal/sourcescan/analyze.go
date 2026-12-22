package sourcescan

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/Miguel7293/PiM/internal/jsimports"
	"github.com/Miguel7293/PiM/internal/safeopen"
)

// outcome is what one file gives.
type outcome struct {
	imports  []jsimports.Import
	gaps     []lineGap
	analyzed bool
	skipped  bool
}

type lineGap struct {
	line   int
	reason string
}

func failed(reason string) outcome { return outcome{gaps: []lineGap{{reason: reason}}} }

func analyze(ctx context.Context, root *os.Root, f file, limits Limits) outcome {
	if ctx.Err() != nil {
		return failed(ScanTimeout)
	}
	fileCtx, cancel := context.WithTimeout(ctx, limits.FileTimeout)
	defer cancel()

	src, reason := read(root, f)
	if reason != "" {
		return failed(reason)
	}
	switch f.kind {
	case htmlFile:
		return findScript(src, HTMLScript)
	case templateFile:
		return findScript(src, UnsupportedFile)
	}
	res, err := jsimports.Parse(fileCtx, f.File+f.lang, src)
	switch {
	case err == nil:
		return convert(res)
	case ctx.Err() != nil:
		return failed(ScanTimeout)
	case fileCtx.Err() != nil:
		return failed(FileTimeout)
	case errors.Is(err, jsimports.ErrSyntax):
		return failed(SyntaxError)
	case errors.Is(err, jsimports.ErrTooDeep):
		return failed(TooDeep)
	case errors.Is(err, jsimports.ErrTooLarge):
		return failed(FileTooLarge)
	}
	return failed(ParseFailed)
}

// open opens a file, or returns the reason why it cannot. info is from before,
// to notice if the file was replaced.
func open(root *os.Root, name string, info fs.FileInfo) (*os.File, string) {
	f, err := safeopen.Open(root, name)
	if err != nil {
		return nil, Unreadable
	}
	// A folder of the path may have become a link since it was listed.
	opened, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, Unreadable
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		f.Close()
		return nil, Changed
	}
	return f, ""
}

// read returns the content of f, or the reason why it cannot. It never reads
// more than the size f had when it was counted against the limits.
func read(root *os.Root, f file) ([]byte, string) {
	r, reason := open(root, f.File, f.info)
	if reason != "" {
		return nil, reason
	}
	defer r.Close()
	size := f.info.Size()
	src := bytes.NewBuffer(make([]byte, 0, size+bytes.MinRead))
	if _, err := src.ReadFrom(io.LimitReader(r, size+1)); err != nil {
		return nil, Unreadable
	}
	if int64(src.Len()) != size {
		return nil, Changed
	}
	return src.Bytes(), ""
}

// findScript fails with reason if a markup file has a <script>.
func findScript(src []byte, reason string) outcome {
	// UTF-16 and UTF-32 text in Latin letters always has null bytes.
	if bytes.IndexByte(src, 0) >= 0 || bytes.HasPrefix(src, []byte("\xff\xfe")) || bytes.HasPrefix(src, []byte("\xfe\xff")) {
		return failed(UnsupportedEncoding)
	}
	if bytes.Contains(bytes.ToLower(src), []byte("<script")) {
		return failed(reason)
	}
	return outcome{skipped: true}
}

// convert keeps what jsimports found, except text long enough to be code or data
// instead of a name.
func convert(res jsimports.Result) outcome {
	out := outcome{analyzed: true}
	for _, r := range res.Incomplete {
		out.gaps = append(out.gaps, lineGap{r.Line, strings.ReplaceAll(string(r.Kind), "-", "_")})
	}
	for _, imp := range res.Imports {
		if len(imp.Specifier) >= 5 && strings.EqualFold(imp.Specifier[:5], "data:") {
			out.gaps = append(out.gaps, lineGap{imp.Line, EmbeddedModule})
			continue
		}
		if len(imp.Specifier) > maxNameLength {
			out.gaps = append(out.gaps, lineGap{imp.Line, SpecifierTooLong})
			continue
		}
		tooLong := func(m jsimports.Member) bool { return len(m.Name) > maxNameLength }
		if slices.ContainsFunc(imp.Members, tooLong) {
			imp.Members = slices.DeleteFunc(imp.Members, tooLong)
			imp.WholeUse = true
		}
		out.imports = append(out.imports, imp)
	}
	return out
}
