package osint

import (
	"context"
	"reflect"
	"testing"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/store"
)

func TestOSVEcosystemTable(t *testing.T) {
	want := map[string]string{"go": "Go", "npm": "npm", "pypi": "PyPI", "maven": "Maven", "cargo": "crates.io", "composer": "Packagist"}
	if !reflect.DeepEqual(osvEcosystems, want) {
		t.Fatalf("osvEcosystems = %v", osvEcosystems)
	}
}

// fakeOSVEcosystem is mapped from fakeEcosystem by withFakeEcosystem and never
// gets an exact-version check, so these tests survive new real ecosystems.
const (
	fakeEcosystem    = "pimfake"
	fakeOSVEcosystem = "PimFakeEco"
)

// withFakeEcosystem maps fakeEcosystem to fakeOSVEcosystem for one test.
func withFakeEcosystem(t *testing.T) {
	t.Helper()
	osvEcosystems[fakeEcosystem] = fakeOSVEcosystem
	t.Cleanup(func() { delete(osvEcosystems, fakeEcosystem) })
}

func TestExactVersionPerEcosystem(t *testing.T) {
	withFakeEcosystem(t)
	for _, tc := range []struct {
		eco, version string
		want         bool
	}{
		{"Go", "v1.2.3", true},
		{"npm", "v1.2.3", false},
		{"npm", "1.2.3-beta.1", true},
		{"npm", "1.2.3-01", false},
		{"npm", "^1.2.3", false},
		{fakeOSVEcosystem, "1.2.3", false}, // mapped, but no check is registered
	} {
		if got := exactVersion(tc.eco, tc.version); got != tc.want {
			t.Errorf("exactVersion(%q, %q) = %v, want %v", tc.eco, tc.version, got, tc.want)
		}
	}
}

func TestRegisteredEcosystemUsesManifestAttr(t *testing.T) {
	osvEcosystems["pimtest"] = "PimTest"
	defer delete(osvEcosystems, "pimtest")
	registerExactVersion("PimTest", func(v string) bool { return v == "r7" })
	defer func() {
		exactMu.Lock()
		delete(exactVersions, "PimTest")
		exactMu.Unlock()
	}()
	f := &fake{}
	pinned := graph.Node{ID: "dependency:pimtest:demo@r7", Kind: graph.Dependency, Label: "demo", Attrs: map[string]string{"ecosystem": "pimtest", "version": "r7", "manifest": "pim-test.manifest"}}
	loose := graph.Node{ID: "dependency:pimtest:demo@r*", Kind: graph.Dependency, Label: "demo", Attrs: map[string]string{"ecosystem": "pimtest", "version": "r*", "manifest": "pim-test.manifest"}}
	s := scan(pinned, loose)
	if err := New(f).Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.calls, []store.Package{{Ecosystem: "PimTest", Name: "demo"}}) {
		t.Fatalf("calls = %v", f.calls)
	}
	all := s.Findings.All()
	if len(all) != 1 {
		t.Fatalf("findings = %+v", all)
	}
	var sources []string
	for _, e := range all[0].Evidence {
		if e.Kind == findings.Manifest {
			sources = append(sources, e.Source)
		}
	}
	if !reflect.DeepEqual(sources, []string{"pim-test.manifest"}) {
		t.Fatalf("manifest evidence sources = %v", sources)
	}
	gaps := s.Findings.Gaps()
	if len(gaps) != 1 || gaps[0].Reason != "version is a range, not an exact version" {
		t.Fatalf("gaps = %+v", gaps)
	}
}

func TestMappedEcosystemWithoutCheckIsUnsupported(t *testing.T) {
	withFakeEcosystem(t)
	f := &fake{}
	s := scan(dep("demo", fakeEcosystem, "1.2.3"))
	if err := New(f).Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	gaps := s.Findings.Gaps()
	if len(f.calls) != 0 || len(gaps) != 1 || gaps[0].Reason != "unsupported ecosystem" {
		t.Fatalf("calls = %v, gaps = %+v", f.calls, gaps)
	}
}
