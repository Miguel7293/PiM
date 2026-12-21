package store

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func packagistVuln(id, name string) Vuln {
	return Vuln{ID: id, Affected: []Affected{{Package: Package{"Packagist", name}, Versions: []string{"1.0.0"}}}}
}

func TestPackagistNamesMatchCaseInsensitively(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "mirror.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = replace(s, "Packagist", packagistVuln("GHSA-mixed", "Vendor/Pkg")); err != nil {
		t.Fatal(err)
	}
	if err = replace(s, "Maven", Vuln{ID: "GHSA-maven", Affected: []Affected{{Package: Package{"Maven", "Org.Acme:Lib"}, Versions: []string{"1.0.0"}}}}); err != nil {
		t.Fatal(err)
	}
	if err = replace(s, "crates.io", Vuln{ID: "GHSA-surreal", Affected: []Affected{{Package: Package{"crates.io", "SurrealDB"}, Versions: []string{"2.1.0"}}}}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"vendor/pkg", "Vendor/Pkg", "VENDOR/PKG"} {
		got, err := s.Lookup(Package{"Packagist", name}, "1.0.0")
		if err != nil || len(got) != 1 || got[0].ID != "GHSA-mixed" {
			t.Fatalf("Lookup(%q) = %v, %v", name, got, err)
		}
	}
	for _, name := range []string{"surrealdb", "SurrealDB"} {
		got, err := s.Lookup(Package{"crates.io", name}, "2.1.0")
		if err != nil || len(got) != 1 || got[0].ID != "GHSA-surreal" {
			t.Fatalf("crates.io Lookup(%q) = %v, %v", name, got, err)
		}
	}
	// Maven coordinates are case-sensitive and must stay that way.
	if got, err := s.Lookup(Package{"Maven", "org.acme:lib"}, "1.0.0"); err != nil || len(got) != 0 {
		t.Fatalf("maven lower-case lookup = %v, %v", got, err)
	}
	if got, err := s.Lookup(Package{"Maven", "Org.Acme:Lib"}, "1.0.0"); err != nil || len(got) != 1 {
		t.Fatalf("maven exact lookup = %v, %v", got, err)
	}
}

func TestPackagistLookupUsesIndex(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "mirror.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN SELECT v.payload,a.ranges,a.versions FROM affected_packages a JOIN vulns v ON v.source=a.source AND v.id=a.vuln_id WHERE a.source='OSV' AND a.ecosystem=? AND a.package=? ORDER BY v.id`, "Packagist", "vendor/pkg")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	joined := strings.Join(plan, "; ")
	if !strings.Contains(joined, "affected_package_lookup") || strings.Contains(joined, "SCAN a") {
		t.Fatalf("query plan does not use the lookup index: %s", joined)
	}
}

// TestMigrationLowersPackagistNames upgrades a database at the v1.0.0 schema
// (four migrations) that holds mixed-case Packagist and crates.io rows.
func TestMigrationLowersPackagistNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(strings.Join(migrations[:4], "") + `CREATE TABLE schema_version(version INTEGER PRIMARY KEY); INSERT INTO schema_version VALUES(1),(2),(3),(4);
INSERT INTO vulns VALUES('OSV','GHSA-a','{"id":"GHSA-a"}'),('OSV','GHSA-m','{"id":"GHSA-m"}'),('OSV','GHSA-c','{"id":"GHSA-c"}');
INSERT INTO affected_packages VALUES('OSV','GHSA-a','Packagist','WWBN/AVideo','[]','["1.0.0"]'),('OSV','GHSA-m','Maven','Org.Acme:Lib','[]','["1.0.0"]'),('OSV','GHSA-c','crates.io','SurrealDB','[]','["2.1.0"]');
INSERT INTO mirror_runs VALUES('OSV','Packagist','2026-01-01T00:00:00Z',1),('OSV','Maven','2026-01-01T00:00:00Z',1),('OSV','crates.io','2026-01-01T00:00:00Z',1);`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	names := map[string]string{}
	rows, err := s.db.Query(`SELECT ecosystem,package FROM affected_packages`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var eco, name string
		if err := rows.Scan(&eco, &name); err != nil {
			t.Fatal(err)
		}
		names[eco] = name
	}
	rows.Close()
	if names["Packagist"] != "wwbn/avideo" || names["crates.io"] != "surrealdb" || names["Maven"] != "Org.Acme:Lib" {
		t.Fatalf("names after migration = %v", names)
	}
	if got, err := s.Lookup(Package{"Packagist", "wwbn/avideo"}, "1.0.0"); err != nil || len(got) != 1 || got[0].ID != "GHSA-a" {
		t.Fatalf("lookup after migration = %v, %v", got, err)
	}
	if got, err := s.Lookup(Package{"crates.io", "surrealdb"}, "2.1.0"); err != nil || len(got) != 1 || got[0].ID != "GHSA-c" {
		t.Fatalf("crates.io lookup after migration = %v, %v", got, err)
	}
	var version int
	if err = s.db.QueryRow(`SELECT MAX(version) FROM schema_version`).Scan(&version); err != nil || version != len(migrations) {
		t.Fatalf("schema version = %d, %v", version, err)
	}
}

func TestCanonicalPackageName(t *testing.T) {
	for _, tc := range []struct{ eco, in, want string }{
		{"Packagist", "Studio-42/elFinder", "studio-42/elfinder"},
		{"Packagist", "vendor/pkg", "vendor/pkg"},
		{"crates.io", "SurrealDB", "surrealdb"},
		{"Maven", "Org.Acme:Lib", "Org.Acme:Lib"},
		{"npm", "JSONStream", "JSONStream"},
	} {
		if got := canonicalPackageName(tc.eco, tc.in); got != tc.want {
			t.Errorf("canonicalPackageName(%q, %q) = %q, want %q", tc.eco, tc.in, got, tc.want)
		}
	}
}

func TestSamePackage(t *testing.T) {
	for _, tc := range []struct {
		a, b Package
		want bool
	}{
		{Package{"Packagist", "WWBN/AVideo"}, Package{"Packagist", "wwbn/avideo"}, true},
		{Package{"crates.io", "surrealdb"}, Package{"crates.io", "SurrealDB"}, true},
		{Package{"npm", "JSONStream"}, Package{"npm", "jsonstream"}, false},
		{Package{"npm", "JSONStream"}, Package{"npm", "JSONStream"}, true},
		{Package{"Maven", "Org.Acme:Lib"}, Package{"Maven", "org.acme:lib"}, false},
		{Package{"crates.io", "demo"}, Package{"Packagist", "demo"}, false},
	} {
		if got := SamePackage(tc.a, tc.b); got != tc.want {
			t.Errorf("SamePackage(%v, %v) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}
