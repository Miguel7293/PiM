package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeComposerProject writes a lock with n packages; the even ones are
// required directly, in mixed case.
func writeComposerProject(t *testing.T, n int) *os.Root {
	t.Helper()
	manifest := composerManifest{Name: "acme/app", Require: map[string]string{}, RequireDev: map[string]string{}}
	var lock struct {
		Packages    []composerLockPackage `json:"packages"`
		PackagesDev []composerLockPackage `json:"packages-dev"`
	}
	for i := 0; i < n; i++ {
		if i%2 == 0 {
			manifest.Require[fmt.Sprintf("Vendor/Pkg%06d", i)] = "^1.0"
		}
		lock.Packages = append(lock.Packages, composerLockPackage{Name: fmt.Sprintf("vendor/pkg%06d", i), Version: "1.0.0"})
	}
	dir := t.TempDir()
	for name, v := range map[string]any{"composer.json": manifest, "composer.lock": lock} {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

func timeScanComposer(t *testing.T, n int) time.Duration {
	t.Helper()
	root := writeComposerProject(t, n)
	data, err := root.ReadFile("composer.json")
	if err != nil {
		t.Fatal(err)
	}
	best := time.Duration(1<<63 - 1)
	for range 3 {
		start := time.Now()
		p, err := scanComposer(context.Background(), root, data)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.deps) != n || p.deps[0].attrs["indirect"] != "" || p.deps[1].attrs["indirect"] != "true" {
			t.Fatalf("deps = %d, first = %+v, second = %+v", len(p.deps), p.deps[0], p.deps[1])
		}
		best = min(best, elapsed)
	}
	return best
}

func TestScanComposerScalesLinearly(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	small, large := timeScanComposer(t, 5000), timeScanComposer(t, 20000)
	if large > time.Second {
		t.Fatalf("20000 packages took %v", large)
	}
	// Four times the input; a quadratic scan would take about sixteen times longer.
	if small > 5*time.Millisecond && large > 8*small {
		t.Fatalf("not linear: 5000 in %v, 20000 in %v", small, large)
	}
	t.Logf("5000 in %v, 20000 in %v", small, large)
}
