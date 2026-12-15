package scanrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// shortPath returns the 8.3 short name of path, skipping the test when the
// volume does not generate them.
func shortPath(t *testing.T, path string) string {
	t.Helper()
	long, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetShortPathName(long, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		t.Fatalf("GetShortPathName(%q): %d, %v", path, n, err)
	}
	short := windows.UTF16ToString(buf[:n])
	if strings.EqualFold(short, path) {
		t.Skip("volume has no 8.3 short names")
	}
	return short
}

func TestResolveTargetShortName(t *testing.T) {
	project := filepath.Join(t.TempDir(), "long-project-directory")
	if err := os.Mkdir(project, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "go.mod"), []byte("module example/app\n"), 0600); err != nil {
		t.Fatal(err)
	}
	short := shortPath(t, project)

	// The CI failure: EvalSymlinks expands the short name, so comparing the
	// strings rejects what is the same directory.
	expanded, err := filepath.EvalSymlinks(short)
	if err != nil {
		t.Fatal(err)
	}
	if expanded == short {
		t.Fatalf("EvalSymlinks kept the short name %q", short)
	}

	for _, target := range []string{short, filepath.Join(short, "go.mod")} {
		got, err := ResolveTarget(target)
		if err != nil {
			t.Fatalf("ResolveTarget(%q): %v", target, err)
		}
		assertResolved(t, got, target)
		assertResolved(t, got, filepath.Join(expanded, strings.TrimPrefix(target, short)))
	}
}
