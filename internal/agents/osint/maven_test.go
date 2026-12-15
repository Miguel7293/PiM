package osint

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/agents/recon"
	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/store"
)

const javaFixtures = "../../../testdata"

func TestExactMaven(t *testing.T) {
	for v, want := range map[string]bool{
		"2.14.1": true, "2.0-beta9": true, "32.1.3-jre": true, "1.0-SNAPSHOT": true,
		"": false, "[2.0,3.0)": false, "(,1.0]": false, "${log4j2.version}": false, "LATEST": false, "release": false,
	} {
		if got := exactVersion("Maven", v); got != want {
			t.Errorf("exactVersion(Maven, %q) = %v, want %v", v, got, want)
		}
	}
}

func javaMirror(t *testing.T) *store.SQLiteStore {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(javaFixtures, "maven", "osv.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vulns []store.Vuln
	if err := json.Unmarshal(data, &vulns); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "mirror.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.ReplaceOSV(context.Background(), "Maven", func(add func(store.Vuln) error) error {
		for _, v := range vulns {
			if err := add(v); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return st
}

func scanJava(t *testing.T, fixture string) *orchestrator.Scan {
	t.Helper()
	g, err := recon.Scan(context.Background(), filepath.Join(javaFixtures, fixture))
	if err != nil {
		t.Fatal(err)
	}
	s := &orchestrator.Scan{Structure: g, Findings: &findings.Set{}}
	if err := New(javaMirror(t)).Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	return s
}

// findingIDs maps "package@version" to its sorted advisory IDs.
func findingIDs(s *orchestrator.Scan) map[string][]string {
	got := map[string][]string{}
	for _, f := range s.Findings.All() {
		key := f.Package + "@" + f.Version
		got[key] = append(got[key], f.VulnID)
	}
	for _, ids := range got {
		sort.Strings(ids)
	}
	return got
}

func manifestEvidence(t *testing.T, f findings.Finding) findings.Evidence {
	t.Helper()
	for _, e := range f.Evidence {
		if e.Kind == findings.Manifest {
			return e
		}
	}
	t.Fatalf("%s has no manifest evidence", f.VulnID)
	return findings.Evidence{}
}

func TestMavenFixtureFindings(t *testing.T) {
	s := scanJava(t, "maven")
	want := map[string][]string{
		"org.apache.logging.log4j:log4j-core@2.14.1":        {"GHSA-7rjr-3q55-vv33", "GHSA-8489-44mv-ggj8", "GHSA-jfh8-c2jp-5v3q", "GHSA-p6xc-xr62-6r2g"},
		"com.fasterxml.jackson.core:jackson-databind@2.9.8": {"GHSA-6fpp-rgj9-8rwc", "GHSA-mph4-vhrx-mv67"},
		"org.apache.commons:commons-text@1.9":               {"GHSA-599f-7c49-w659"},
		"junit:junit@4.12":                                  {"GHSA-269g-pwp5-87pp"},
	}
	if got := findingIDs(s); !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %v\nwant %v", got, want)
	}
	for _, f := range s.Findings.All() {
		if f.Package != "junit:junit" {
			continue
		}
		if e := manifestEvidence(t, f); !strings.Contains(e.Detail, "scope=test") || e.Source != "pom.xml" {
			t.Errorf("junit evidence = %+v", e)
		}
	}
	gaps := map[string]string{}
	for _, g := range s.Findings.Gaps() {
		gaps[g.ComponentID] = g.Reason
	}
	wantGaps := map[string]string{
		"dependency:maven:org.springframework.boot:spring-boot-starter-web@": "version is a range, not an exact version",
		"dependency:maven:commons-io:commons-io@[2.0,3.0)":                   "version is a range, not an exact version",
	}
	if !reflect.DeepEqual(gaps, wantGaps) {
		t.Fatalf("gaps = %v", gaps)
	}
}

func TestGradleFixtureFindings(t *testing.T) {
	s := scanJava(t, "gradle")
	want := map[string][]string{
		"org.apache.logging.log4j:log4j-core@2.14.1":        {"GHSA-7rjr-3q55-vv33", "GHSA-8489-44mv-ggj8", "GHSA-jfh8-c2jp-5v3q", "GHSA-p6xc-xr62-6r2g"},
		"com.fasterxml.jackson.core:jackson-databind@2.9.8": {"GHSA-6fpp-rgj9-8rwc", "GHSA-mph4-vhrx-mv67"},
		"junit:junit@4.12": {"GHSA-269g-pwp5-87pp"},
	}
	if got := findingIDs(s); !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %v\nwant %v", got, want)
	}
	for _, f := range s.Findings.All() {
		if e := manifestEvidence(t, f); e.Source != "lockfile" {
			t.Errorf("%s evidence source = %q", f.Package, e.Source)
		}
	}
	if gaps := s.Findings.Gaps(); len(gaps) != 0 {
		t.Fatalf("gaps = %+v", gaps)
	}
}
