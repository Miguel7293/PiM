package scanrun

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Miguel7293/PiM/internal/agents/recon"
)

func TestOpenTarget(t *testing.T) {
	project := npmProject(t)
	for _, tc := range []struct {
		target, manifest string
	}{
		{project, ""},
		{filepath.Join(project, "package.json"), "package.json"},
	} {
		root, manifest, err := OpenTarget(tc.target)
		if err != nil {
			t.Fatalf("%q: %v", tc.target, err)
		}
		if manifest != tc.manifest {
			root.Close()
			t.Fatalf("%q: manifest %q, want %q", tc.target, manifest, tc.manifest)
		}
		g, err := recon.ScanRoot(context.Background(), root, manifest)
		root.Close()
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := g.Node("dependency:npm:example@1.0.0"); !ok {
			t.Fatalf("%q: lockfile not read through the root", tc.target)
		}
	}
	link := filepath.Join(t.TempDir(), "link")
	symlinkErr := os.Symlink(project, link)
	for _, target := range []string{"", "relative", filepath.Join(project, "missing"), `\\host\share\project`} {
		if _, _, err := OpenTarget(target); !errors.Is(err, ErrNoTarget) {
			t.Fatalf("%q: %v", target, err)
		}
	}
	if symlinkErr == nil {
		if _, _, err := OpenTarget(link); !errors.Is(err, ErrNoTarget) {
			t.Fatalf("symlink: %v", err)
		}
	}
}
