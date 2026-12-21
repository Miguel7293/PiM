package osint

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/store"
)

func TestVersionRangeEvidenceFollowsPackageCaseRules(t *testing.T) {
	affected := func(ecosystem, name, fixed string) store.Affected {
		return store.Affected{
			Package: store.Package{Ecosystem: ecosystem, Name: name},
			Ranges:  []store.Range{{Type: "SEMVER", Events: []map[string]string{{"introduced": "0"}, {"fixed": fixed}}}},
		}
	}
	for _, tc := range []struct {
		name, ecosystem, osv, dependency, version string
		affected                                  []store.Affected
		want                                      string
	}{
		{"crates.io", "cargo", "crates.io", "surrealdb", "2.1.0",
			[]store.Affected{affected("crates.io", "SurrealDB", "2.1.8")}, "SEMVER: introduced 0; fixed 2.1.8"},
		{"Packagist", "composer", "Packagist", "wwbn/avideo", "12.4.0",
			[]store.Affected{affected("Packagist", "WWBN/AVideo", "14.3.0")}, "SEMVER: introduced 0; fixed 14.3.0"},
		// npm names differing only in case are different packages.
		{"npm", "npm", "npm", "jsonstream", "1.0.0",
			[]store.Affected{affected("npm", "JSONStream", "9.0.0"), affected("npm", "jsonstream", "2.0.0")}, "SEMVER: introduced 0; fixed 2.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := store.Open(filepath.Join(t.TempDir(), "mirror.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			advisory := store.Vuln{ID: "GHSA-case", Affected: tc.affected}
			if err := db.ReplaceOSV(context.Background(), tc.osv, func(add func(store.Vuln) error) error { return add(advisory) }); err != nil {
				t.Fatal(err)
			}
			s := scan(dep(tc.dependency, tc.ecosystem, tc.version))
			if err := New(db).Run(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			all := s.Findings.All()
			if len(all) != 1 {
				t.Fatalf("findings = %+v, gaps = %+v", all, s.Findings.Gaps())
			}
			var got []string
			for _, e := range all[0].Evidence {
				if e.Kind == findings.VersionRange {
					got = append(got, e.Detail)
				}
			}
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("version range evidence = %q, want %q", got, tc.want)
			}
		})
	}
}
