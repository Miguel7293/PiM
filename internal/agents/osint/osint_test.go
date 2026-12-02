package osint

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Miguel7293/PiM-/internal/findings"
	"github.com/Miguel7293/PiM-/internal/graph"
	"github.com/Miguel7293/PiM-/internal/orchestrator"
	"github.com/Miguel7293/PiM-/internal/store"
)

type fake struct {
	calls    []store.Package
	versions []string
	err      error
}

func (f *fake) Lookup(p store.Package, v string) ([]store.Vuln, error) {
	f.calls = append(f.calls, p)
	f.versions = append(f.versions, v)
	if f.err != nil {
		return nil, f.err
	}
	return []store.Vuln{vuln(p)}, nil
}
func vuln(p store.Package) store.Vuln {
	return store.Vuln{ID: "OSV-1", Aliases: []string{"CVE-2024-0001"}, Summary: "Example", Affected: []store.Affected{{Package: p, Versions: []string{"1.2.3"}, Ranges: []store.Range{{Type: "SEMVER", Events: []map[string]string{{"introduced": "0"}, {"fixed": "2.0.0"}}}}}}}
}
func scan(nodes ...graph.Node) *orchestrator.Scan {
	g := &graph.StructureGraph{}
	for _, n := range nodes {
		if err := g.AddNode(n); err != nil {
			panic(err)
		}
	}
	return &orchestrator.Scan{Structure: g, Findings: &findings.Set{}}
}
func dep(id, eco, version string) graph.Node {
	return graph.Node{ID: id, Kind: graph.Dependency, Label: id, Attrs: map[string]string{"ecosystem": eco, "version": version, "scope": "prod", "indirect": "true"}}
}
func TestAgentGolden(t *testing.T) {
	f := &fake{}
	a := New(f)
	if a.Name() != "osint" {
		t.Fatal(a.Name())
	}
	s := scan(dep("z", "npm", "1.2.3"), dep("a", "go", "v1.2.3"), dep("range", "npm", "^1.2.3"), dep("other", "maven", "1.2.3"))
	if err := a.Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.calls, []store.Package{{Ecosystem: "Go", Name: "a"}, {Ecosystem: "npm", Name: "z"}}) {
		t.Fatal(f.calls)
	}
	if !reflect.DeepEqual(f.versions, []string{"v1.2.3", "1.2.3"}) {
		t.Fatal(f.versions)
	}
	got, err := s.Findings.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("testdata", "findings.golden.json")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("golden mismatch:\n%s", got)
	}
	s2 := scan(dep("other", "maven", "1.2.3"), dep("range", "npm", "^1.2.3"), dep("a", "go", "v1.2.3"), dep("z", "npm", "1.2.3"))
	if err := a.Run(context.Background(), s2); err != nil {
		t.Fatal(err)
	}
	again, _ := s2.Findings.MarshalJSON()
	if string(got) != string(again) {
		t.Fatal("nondeterministic output")
	}
}
func TestErrorsAndVersions(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		gap  string
	}{{"missing", store.ErrNotFound, "ecosystem not mirrored"}, {"failure", errors.New("failure"), ""}} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fake{err: tc.err}
			s := scan(dep("a", "npm", "1.2.3"))
			err := New(f).Run(context.Background(), s)
			if tc.gap != "" {
				if err != nil || len(s.Findings.Gaps()) != 1 || s.Findings.Gaps()[0].Reason != tc.gap {
					t.Fatalf("%v %v", err, s.Findings.Gaps())
				}
			} else if !errors.Is(err, tc.err) {
				t.Fatal(err)
			}
		})
	}
	for _, v := range []string{"^1.2.3", ">=3 <4", "latest", "1.2.3-01", "v1.2.3"} {
		if exactVersion("npm", v) {
			t.Errorf("accepted %q", v)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := New(&fake{}).Run(ctx, scan(dep("a", "npm", "1.2.3"))); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
func TestSQLiteIntegration(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "mirror.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p := store.Package{Ecosystem: "Go", Name: "example.org/lib"}
	if err := db.ReplaceOSV(context.Background(), "Go", func(add func(store.Vuln) error) error { return add(vuln(p)) }); err != nil {
		t.Fatal(err)
	}
	s := scan(dep("example.org/lib", "go", "v1.2.3"))
	if err := New(db).Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	all := s.Findings.All()
	if len(all) != 1 || all[0].VulnID != "OSV-1" || len(all[0].Evidence) != 3 {
		t.Fatalf("%+v", all)
	}
}
