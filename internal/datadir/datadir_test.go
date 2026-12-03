package datadir

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestResolveOverride(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	t.Setenv("PIM_DATA_DIR", dir)
	got, err := Resolve()
	if err != nil || got != dir {
		t.Fatalf("Resolve() = %q, %v; want %q", got, err, dir)
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		t.Fatalf("directory: %v, %v", info, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0700 {
		t.Fatalf("permissions: %v", info.Mode().Perm())
	}
}

func TestPlatformDefaults(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	local := filepath.Join(root, "local")
	xdg := filepath.Join(root, "xdg")
	for _, tc := range []struct {
		name, goos string
		env        map[string]string
		want       string
	}{
		{"windows", "windows", map[string]string{"LOCALAPPDATA": local}, filepath.Join(local, "PiM")},
		{"mac", "darwin", nil, filepath.Join(home, "Library", "Application Support", "PiM")},
		{"linux xdg", "linux", map[string]string{"XDG_DATA_HOME": xdg}, filepath.Join(xdg, "pim")},
		{"linux home", "linux", nil, filepath.Join(home, ".local", "share", "pim")},
		{"linux relative xdg", "linux", map[string]string{"XDG_DATA_HOME": "relative"}, filepath.Join(home, ".local", "share", "pim")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolve(tc.goos, func(k string) string { return tc.env[k] }, func() (string, error) { return home, nil })
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestResolveErrors(t *testing.T) {
	_, err := resolve("linux", func(string) string { return "" }, func() (string, error) { return "", errors.New("no home") })
	if err == nil {
		t.Fatal("expected home error")
	}
	_, err = resolve("windows", func(string) string { return "" }, func() (string, error) { return "", nil })
	if err == nil {
		t.Fatal("expected LOCALAPPDATA error")
	}
	t.Setenv("PIM_DATA_DIR", filepath.Join(t.TempDir(), "file", "child"))
	if err := os.WriteFile(filepath.Dir(os.Getenv("PIM_DATA_DIR")), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(); err == nil {
		t.Fatal("expected mkdir error")
	}
}
