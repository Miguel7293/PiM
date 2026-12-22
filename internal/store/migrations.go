package store

import "fmt"

var migrations = []string{`
CREATE TABLE vulns (
 source TEXT NOT NULL,
 id TEXT NOT NULL,
 payload TEXT NOT NULL,
 PRIMARY KEY(source,id)
);
CREATE TABLE affected_packages (
 source TEXT NOT NULL,
 vuln_id TEXT NOT NULL,
 ecosystem TEXT NOT NULL,
 package TEXT NOT NULL,
 ranges TEXT NOT NULL,
 versions TEXT NOT NULL,
 FOREIGN KEY(source,vuln_id) REFERENCES vulns(source,id)
);
CREATE INDEX affected_package_lookup ON affected_packages(ecosystem,package);
CREATE TABLE lookups (
 ecosystem TEXT NOT NULL,
 package TEXT NOT NULL,
 version TEXT NOT NULL,
 result TEXT NOT NULL,
 PRIMARY KEY(ecosystem,package,version)
);
`, `
DROP TABLE lookups;
CREATE TABLE mirror_runs (
 source TEXT NOT NULL,
 ecosystem TEXT NOT NULL,
 fetched_at TEXT NOT NULL,
 vuln_count INTEGER NOT NULL
);
CREATE INDEX mirror_runs_ecosystem ON mirror_runs(source,ecosystem);
`, `
CREATE TABLE kev (
 cve_id TEXT PRIMARY KEY,
 vendor TEXT NOT NULL,
 product TEXT NOT NULL,
 name TEXT NOT NULL,
 date_added TEXT NOT NULL,
 due_date TEXT NOT NULL,
 known_ransomware INTEGER NOT NULL,
 notes TEXT NOT NULL
);
CREATE TABLE epss (
 cve_id TEXT PRIMARY KEY,
 score REAL NOT NULL,
 percentile REAL NOT NULL,
 score_date TEXT NOT NULL
);
`, `
CREATE TABLE nvd (
 cve_id TEXT PRIMARY KEY, published TEXT NOT NULL, last_modified TEXT NOT NULL,
 cvss3_score REAL, cvss3_vector TEXT, cvss3_severity TEXT,
 cvss4_score REAL, cvss4_vector TEXT, cvss4_severity TEXT,
 cwe_ids TEXT NOT NULL
);
CREATE TABLE sync_state (source TEXT PRIMARY KEY, cursor TEXT NOT NULL, synced_until TEXT NOT NULL);
`, `
CREATE TABLE projects (
 id TEXT PRIMARY KEY,
 path TEXT NOT NULL UNIQUE,
 name TEXT NOT NULL,
 ecosystem TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL
);
CREATE TABLE scans (
 id TEXT PRIMARY KEY,
 project_id TEXT NOT NULL REFERENCES projects(id),
 target TEXT NOT NULL,
 scope TEXT NOT NULL,
 ai_mode TEXT NOT NULL,
 ai_provider TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL,
 created_at TEXT NOT NULL,
 started_at TEXT NOT NULL DEFAULT '',
 finished_at TEXT NOT NULL DEFAULT '',
 error TEXT NOT NULL DEFAULT '',
 summary_json TEXT NOT NULL DEFAULT '',
 result_json TEXT NOT NULL DEFAULT '',
 events_json TEXT NOT NULL DEFAULT ''
);
CREATE INDEX scans_created ON scans(created_at);
CREATE INDEX scans_project ON scans(project_id,created_at);
`, `
-- Packagist and crates.io names are case-insensitive; see canonicalPackageName.
-- affected_package_lookup(ecosystem,package) keeps the lookup indexed.
UPDATE affected_packages SET package=lower(package) WHERE ecosystem IN ('Packagist','crates.io') AND package<>lower(package);
`, pomMigration}

func (s *SQLiteStore) migrate() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY)`); err != nil {
		return err
	}
	var version int
	if err = tx.QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_version`).Scan(&version); err != nil {
		return err
	}
	if version < 0 || version > len(migrations) {
		return fmt.Errorf("unsupported schema version %d", version)
	}
	for i := version; i < len(migrations); i++ {
		if _, err = tx.Exec(migrations[i]); err != nil {
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err = tx.Exec(`INSERT INTO schema_version(version) VALUES(?)`, i+1); err != nil {
			return err
		}
	}
	return tx.Commit()
}
