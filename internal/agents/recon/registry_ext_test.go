package recon_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Miguel7293/PiM/internal/scanrun"
)

// The manifest registered in registry_test.go is linked into this binary, so
// ResolveTarget must accept it without any change to scanrun.
func TestResolveTargetAcceptsRegisteredTestManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pim-test.manifest")
	if err := os.WriteFile(path, []byte("demo"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{dir, path} {
		if _, err := scanrun.ResolveTarget(target); err != nil {
			t.Fatalf("ResolveTarget(%s): %v", target, err)
		}
	}
}
