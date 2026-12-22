package sourcescan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A panic in a goroutine of the analysis would end the whole process.
func TestPanicCostsOneFile(t *testing.T) {
	dir := write(t, map[string]string{"a.js": ""})
	w := &walker{ctx: context.Background(), root: openRoot(t, dir), limits: Limits{}.withDefaults()}
	w.walk()
	a := &analyzer{limits: w.limits} // without a root, opening a file panics
	requireEqual(t, "outcome", a.all(w.ctx, w.files), []outcome{failed(ParseFailed)})
}

func TestResultLimit(t *testing.T) {
	dir := write(t, map[string]string{"a.js": strings.Repeat("import 'a';", 1000)})
	res := scan(t, dir, Limits{MaxResultBytes: 100_000})
	requireEqual(t, "usages", usages(res), nil)
	requireEqual(t, "gaps", gaps(res), []string{"a.js:0 too_many_results"})
	requireEqual(t, "usages by default", len(scan(t, dir, Limits{}).Usages), 1000)
}

func TestManyNamesWithTheSameWord(t *testing.T) {
	var names []string
	for i := range 20_000 {
		names = append(names, fmt.Sprintf("a.%d", i))
	}
	m := newMatcher(names)
	src := []byte(strings.Repeat("a ", 50_000) + "a.77")
	start := time.Now()
	got := m.count(context.Background(), src)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v", d)
	}
	requireEqual(t, "found", got, map[string]int{"a.77": 1})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	requireEqual(t, "found when cancelled", m.count(ctx, src), nil)
}

// A folder replaced with a link after it was listed must not lead outside.
func TestFolderReplacedWithLink(t *testing.T) {
	outside := write(t, map[string]string{"a.js": "import 'evil'"})
	dir := write(t, map[string]string{"src/a.js": "import 'good'"})
	w := &walker{ctx: context.Background(), root: openRoot(t, dir), limits: Limits{}.withDefaults()}
	w.walk()
	if err := os.Rename(filepath.Join(dir, "src"), filepath.Join(dir, "old")); err != nil {
		t.Fatal(err)
	}
	linkDir(t, outside, filepath.Join(dir, "src"))
	out := (&analyzer{root: w.root, limits: w.limits}).all(w.ctx, w.files)
	if len(out) != 1 || len(out[0].imports) != 0 || len(out[0].gaps) != 1 {
		t.Errorf("got %+v", out)
	}
}

// Names of devices are ordinary files inside a folder, or cannot be opened. The
// other streams of a file are never listed.
func TestWindowsNames(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("only for Windows")
	}
	dir := write(t, map[string]string{"notes.txt": ""})
	for _, name := range []string{"con.js", "nul"} {
		full := `\\?\` + filepath.Join(dir, name)
		if err := os.WriteFile(full, []byte("#!/usr/bin/env node\nrequire('x')"), 0o600); err != nil {
			t.Skip(err)
		}
		t.Cleanup(func() { _ = os.Remove(full) })
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt")+":a.js", []byte("require('stream')"), 0o600); err != nil {
		t.Skip(err)
	}
	res := scan(t, dir, Limits{})
	requireEqual(t, "usages", usages(res), []string{"con.js:2 x []"})
	requireEqual(t, "gaps", gaps(res), []string{"nul:0 unreadable"})
}
