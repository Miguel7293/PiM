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

// scanFixture loads fixture/osv.json as the OSV mirror of ecosystem, then
// runs recon and osint over the fixture folder.
func scanFixture(t *testing.T, fixture, ecosystem string) (ids []string, gaps []findings.Gap) {
	t.Helper()
	ctx := context.Background()
	data, err := os.ReadFile(filepath.Join(fixture, "osv.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vulns []store.Vuln
	if err = json.Unmarshal(data, &vulns); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "mirror.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err = st.ReplaceOSV(ctx, ecosystem, func(add func(store.Vuln) error) error {
		for _, v := range vulns {
			if err := add(v); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	g, err := recon.Scan(ctx, fixture)
	if err != nil {
		t.Fatal(err)
	}
	scan := &orchestrator.Scan{ID: "fixture", Structure: g, Findings: &findings.Set{}}
	if err = osint.New(st).Run(ctx, scan); err != nil {
		t.Fatal(err)
	}
	for _, f := range scan.Findings.All() {
		ids = append(ids, f.Package+"@"+f.Version+" "+f.VulnID)
	}
	sort.Strings(ids)
	return ids, scan.Findings.Gaps()
}

func TestCargoFixtureFindsKnownAdvisories(t *testing.T) {
	ids, gaps := scanFixture(t, "../../../testdata/cargo", "crates.io")
	want := []string{"regex@1.5.4 RUSTSEC-2022-0013", "smallvec@1.6.0 RUSTSEC-2021-0003"}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("findings = %v, want %v", ids, want)
	}
	wantGaps := []findings.Gap{{ComponentID: "dependency:cargo:mini-git@git:0.2.0", Agent: "osint", Reason: "version is a range, not an exact version"}}
	if !reflect.DeepEqual(gaps, wantGaps) {
		t.Fatalf("gaps = %+v", gaps)
	}
}
