package recon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/graph"
)

// testManifestName is registered only in test binaries, to prove a new
// ecosystem needs no change outside its own file.
const testManifestName = "pim-test.manifest"

func init() {
	registerManifest(manifestKind{name: testManifestName, ecosystem: "pimtest", parse: func(_ context.Context, _ *os.Root, data []byte) (project, error) {
		fields := strings.Fields(string(data))
		if len(fields) == 0 {
			return project{}, errors.New("empty test manifest")
		}
		p := project{name: fields[0]}
		for _, dep := range fields[1:] {
			name, version, _ := strings.Cut(dep, "@")
			p.deps = append(p.deps, dependency{name: name, version: version, attrs: map[string]string{"version_source": "manifest"}})
		}
		return p, nil
	}})
}

func TestScanRegisteredTestManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, testManifestName)
	if err := os.WriteFile(path, []byte("demo left-pad@1.0.0"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{dir, path} {
		g, err := Scan(context.Background(), target)
		if err != nil {
			t.Fatalf("scan %s: %v", target, err)
		}
		requireNode(t, g, "component:pimtest:demo", graph.Component, map[string]string{"ecosystem": "pimtest"})
		requireNode(t, g, "dependency:pimtest:left-pad@1.0.0", graph.Dependency, map[string]string{"ecosystem": "pimtest", "version": "1.0.0", "manifest": testManifestName})
	}
}

func TestManifestNamesSortedAndComplete(t *testing.T) {
	names := ManifestNames()
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Fatalf("names not sorted: %v", names)
		}
	}
	for _, want := range []string{"go.mod", "package.json", testManifestName} {
		found := false
		for _, name := range names {
			found = found || name == want
		}
		if !found {
			t.Errorf("ManifestNames() = %v, missing %q", names, want)
		}
	}
}

func TestScanErrNoManifestDoesNotListNames(t *testing.T) {
	_, err := Scan(context.Background(), t.TempDir())
	if !errors.Is(err, ErrNoManifest) {
		t.Fatalf("err = %v, want ErrNoManifest", err)
	}
	if ErrNoManifest.Error() != "no recognized manifest" {
		t.Fatalf("ErrNoManifest = %q", ErrNoManifest)
	}
}

func TestSelectManifests(t *testing.T) {
	kind := func(name, ecosystem string, priority int, supersedes ...string) manifestKind {
		return manifestKind{name: name, ecosystem: ecosystem, priority: priority, supersedes: supersedes}
	}
	names := func(ks []manifestKind) []string {
		var out []string
		for _, k := range ks {
			out = append(out, k.name)
		}
		return out
	}
	for _, tc := range []struct {
		name  string
		found []manifestKind
		want  []string
	}{
		{"different ecosystems coexist", []manifestKind{kind("go.mod", "go", 0), kind("package.json", "npm", 0)}, []string{"go.mod", "package.json"}},
		{"supersedes drops the replaced manifest", []manifestKind{kind("poetry.lock", "pypi", 0, "requirements.txt"), kind("requirements.txt", "pypi", 0)}, []string{"poetry.lock"}},
		{"supersedes ignores absent manifests", []manifestKind{kind("poetry.lock", "pypi", 0, "requirements.txt")}, []string{"poetry.lock"}},
		{"priority keeps the highest", []manifestKind{kind("a", "pypi", 1), kind("b", "pypi", 5), kind("c", "npm", 0)}, []string{"b", "c"}},
		{"equal priority keeps all", []manifestKind{kind("a", "pypi", 2), kind("b", "pypi", 2)}, []string{"a", "b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := names(selectManifests(tc.found)); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
