package scanrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// assertResolved fails unless got, a path as ResolveTarget returns it, names
// the same file as want and has no link in any component. Strings are not
// compared: Windows may spell a directory with its 8.3 short name
// (RUNNER~1) and filepath.EvalSymlinks expands it.
func assertResolved(t *testing.T, got, want string) {
	t.Helper()
	assertNoLinks(t, got)
	assertSamePath(t, got, want)
}

func assertSamePath(t *testing.T, got, want string) {
	t.Helper()
	gotInfo, err := os.Stat(got)
	if err != nil {
		t.Fatalf("stat %q: %v", got, err)
	}
	wantInfo, err := os.Stat(want)
	if err != nil {
		t.Fatalf("stat %q: %v", want, err)
	}
	if !os.SameFile(gotInfo, wantInfo) {
		t.Fatalf("path %q is not the same file as %q", got, want)
	}
}

func assertNoLinks(t *testing.T, path string) {
	t.Helper()
	if !filepath.IsAbs(path) {
		t.Fatalf("path %q is not absolute", path)
	}
	volume := filepath.VolumeName(path)
	current := volume + string(os.PathSeparator)
	parts := strings.FieldsFunc(strings.TrimPrefix(path, volume), func(r rune) bool { return os.IsPathSeparator(uint8(r)) })
	for _, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			t.Fatalf("lstat %q: %v", current, err)
		}
		if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			t.Fatalf("path %q goes through link %q", path, current)
		}
	}
}
