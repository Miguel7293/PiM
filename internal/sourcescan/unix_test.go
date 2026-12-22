//go:build unix

package sourcescan

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestSpecialFiles(t *testing.T) {
	dir := write(t, map[string]string{"a.js": "import 'a'"})
	for _, name := range []string{"fifo.js", "fifo"} {
		if err := syscall.Mkfifo(filepath.Join(dir, name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res := scan(t, dir, Limits{})
	requireEqual(t, "usages", usages(res), []string{"a.js:1 a []"})
	requireEqual(t, "gaps", gaps(res), []string{"fifo.js:0 not_a_regular_file"})
}

func TestUnsafePaths(t *testing.T) {
	dir := write(t, map[string]string{
		"src/a\nb.js":      "import 'x'",
		`src/a\b.js`:       "import 'x'",
		"src/a\nb.txt":     "",
		"src/bad\x01/a.js": "import 'x'",
		"c:x.js":           "import 'x'",
		"ok.js":            "import 'ok'",
		"bin/c\nd":         "#!/usr/bin/env node\nrequire('x')",
		"lib/e\nf":         "just text",
	})
	// macOS does not allow this name.
	_ = os.WriteFile(filepath.Join(dir, "src", "a\xff.js"), []byte("import 'x'"), 0o600)
	res := scan(t, dir, Limits{})
	requireEqual(t, "usages", usages(res), []string{"ok.js:1 ok []"})
	requireEqual(t, "gaps", gaps(res), []string{".:0 unsafe_path", "bin:0 unsafe_path", "src:0 unsafe_path"})
}

func TestUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	dir := write(t, map[string]string{"a.js": "import 'a'", "b/b.js": "import 'b'", "cli": "#!/usr/bin/env node\n"})
	b := filepath.Join(dir, "b")
	if err := os.Chmod(filepath.Join(dir, "a.js"), 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "cli"), 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(b, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(b, 0o700) })
	res := scan(t, dir, Limits{})
	requireEqual(t, "gaps", gaps(res), []string{"a.js:0 unreadable", "b:0 unreadable", "cli:0 unreadable"})
}
