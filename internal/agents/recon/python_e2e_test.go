package recon_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/Miguel7293/PiM/internal/agents/osint"
	"github.com/Miguel7293/PiM/internal/agents/recon"
	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/store"
)

var pypiFixture = filepath.Join("..", "..", "..", "testdata", "pypi")

// pypiMirror loads testdata/pypi/mirror.json into a fresh SQLite mirror.
func pypiMirror(t *testing.T) *store.SQLiteStore {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(pypiFixture, "mirror.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mirror struct {
		OSV []store.Vuln `json:"osv"`
	}
	if err := json.Unmarshal(data, &mirror); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "mirror.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	err = st.ReplaceOSV(context.Background(), "PyPI", func(add func(store.Vuln) error) error {
		for _, v := range mirror.OSV {
			if err := add(v); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestPyPIFixtureFindsKnownAdvisories(t *testing.T) {
	st := pypiMirror(t)
	want := []string{"GHSA-462w-v97r-4m45", "GHSA-g3rq-g295-4j3m", "GHSA-j8r2-6x86-q33q", "GHSA-rxjp-mfm9-w4wr", "GHSA-x84v-xcm2-53pg"}
	for _, tc := range []struct {
		dir, manifest string
		gaps          []string // dependency IDs osint cannot resolve
	}{
		{"poetry", "poetry.lock", nil},
		{"uv", "uv.lock", nil},
		{"pipenv", "Pipfile.lock", []string{"dependency:pypi:shop-plugins@*"}},
		{"requirements", "requirements.txt", []string{
			"dependency:pypi:dev-requirements.txt@*",
			"dependency:pypi:flask@>=2.0,<3",
			"dependency:pypi:shop-plugins@*",
		}},
	} {
		t.Run(tc.dir, func(t *testing.T) {
			g, err := recon.Scan(context.Background(), filepath.Join(pypiFixture, tc.dir))
			if err != nil {
				t.Fatal(err)
			}
			scan := &orchestrator.Scan{Structure: g, Findings: &findings.Set{}}
			if err := osint.New(st).Run(context.Background(), scan); err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, f := range scan.Findings.All() {
				ids = append(ids, f.VulnID)
				if f.Ecosystem != "PyPI" {
					t.Errorf("%s ecosystem = %q", f.VulnID, f.Ecosystem)
				}
				wantSource := tc.manifest
				if tc.manifest != "requirements.txt" {
					wantSource = "lockfile"
				}
				for _, e := range f.Evidence {
					if e.Kind == findings.Manifest && e.Source != wantSource {
						t.Errorf("%s manifest evidence source = %q, want %q", f.VulnID, e.Source, wantSource)
					}
				}
			}
			sort.Strings(ids)
			if !reflect.DeepEqual(ids, want) {
				t.Fatalf("vuln IDs = %v, want %v", ids, want)
			}
			var gaps []string
			for _, gap := range scan.Findings.Gaps() {
				if gap.Reason != "version is a range, not an exact version" {
					t.Errorf("gap %s: reason %q", gap.ComponentID, gap.Reason)
				}
				gaps = append(gaps, gap.ComponentID)
			}
			sort.Strings(gaps)
			if !reflect.DeepEqual(gaps, tc.gaps) {
				t.Fatalf("gaps = %v, want %v", gaps, tc.gaps)
			}
		})
	}
}
