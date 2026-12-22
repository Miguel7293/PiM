package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func appendPom(t *testing.T, s *SQLiteStore, n int) {
	t.Helper()
	for i := range n {
		err := s.UpdatePomLog(context.Background(), func(PomLog) *PomEntry {
			return &PomEntry{At: time.Now(), ProjectID: "p", Event: "e", Actor: "a", Data: fmt.Sprint(i)}
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func openPom(t *testing.T) *SQLiteStore {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "pim.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func verifyPom(t *testing.T, s *SQLiteStore) error {
	t.Helper()
	log, err := s.PomLog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return log.Verify()
}

const dropPomTriggers = `DROP TRIGGER pom_log_no_update; DROP TRIGGER pom_log_no_delete; DROP TRIGGER pom_log_head_no_delete;`

func TestPomLogDetectsChanges(t *testing.T) {
	for name, change := range map[string]string{
		"time":           `UPDATE pom_log SET at='2020-01-01T00:00:00.000000000Z' WHERE seq=2`,
		"time format":    `UPDATE pom_log SET at=replace(at,'.',',') WHERE seq=2`,
		"project":        `UPDATE pom_log SET project_id='q' WHERE seq=2`,
		"event":          `UPDATE pom_log SET event='x' WHERE seq=2`,
		"actor":          `UPDATE pom_log SET actor='x' WHERE seq=2`,
		"data":           `UPDATE pom_log SET data='x' WHERE seq=2`,
		"shifted fields": `UPDATE pom_log SET project_id='pe', event='' WHERE seq=2`,
		"last hash":      `UPDATE pom_log SET hash='x' WHERE seq=3`,
		"first removed":  `DELETE FROM pom_log WHERE seq=1`,
		"middle removed": `DELETE FROM pom_log WHERE seq=2`,
		"end cut":        `DELETE FROM pom_log WHERE seq=3`,
		"emptied":        `DELETE FROM pom_log`,
		"renumbered":     `DELETE FROM pom_log WHERE seq=2; UPDATE pom_log SET seq=2 WHERE seq=3`,
		"head removed":   `DELETE FROM pom_log_head`,
		"head moved":     `UPDATE pom_log_head SET seq=2`,
		"head hash":      `UPDATE pom_log_head SET hash='x'`,
	} {
		t.Run(name, func(t *testing.T) {
			s := openPom(t)
			appendPom(t, s, 3)
			if err := verifyPom(t, s); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(dropPomTriggers + change); err != nil {
				t.Fatal(err)
			}
			if err := verifyPom(t, s); !errors.Is(err, ErrPomLogBroken) {
				t.Fatalf("change not detected: %v", err)
			}
			// A later entry must not make the log look right again.
			_ = s.UpdatePomLog(context.Background(), func(PomLog) *PomEntry { return &PomEntry{At: time.Now()} })
			if err := verifyPom(t, s); !errors.Is(err, ErrPomLogBroken) {
				t.Fatalf("append hid the change: %v", err)
			}
		})
	}
}

// The declared limit: the hashes use no secret, so whoever controls the file
// can cut the log and its head together.
func TestPomLogCutWithItsHeadIsNotDetected(t *testing.T) {
	s := openPom(t)
	appendPom(t, s, 3)
	if _, err := s.db.Exec(dropPomTriggers + `DELETE FROM pom_log WHERE seq=3; UPDATE pom_log_head SET seq=2, hash=(SELECT hash FROM pom_log WHERE seq=2)`); err != nil {
		t.Fatal(err)
	}
	if err := verifyPom(t, s); err != nil {
		t.Fatalf("the documented limit no longer holds, update the docs: %v", err)
	}
}

func TestPomLogIsAppendOnly(t *testing.T) {
	s := openPom(t)
	appendPom(t, s, 2)
	for _, change := range []string{`UPDATE pom_log SET data='x'`, `DELETE FROM pom_log`, `DELETE FROM pom_log_head`} {
		if _, err := s.db.Exec(change); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: %v", change, err)
		}
	}
	if err := s.UpdatePomLog(context.Background(), func(PomLog) *PomEntry { return nil }); err != nil {
		t.Fatal(err)
	}
	log, err := s.PomLog(context.Background())
	if err != nil || len(log.Entries) != 2 || log.Verify() != nil {
		t.Fatalf("log: %+v %v", log, err)
	}
}

// Separate stores on one file behave like separate processes.
func TestPomLogConcurrentStores(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pim.db")
	const stores, entries = 4, 10
	var wg sync.WaitGroup
	for range stores {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range entries {
				if err := s.UpdatePomLog(context.Background(), func(PomLog) *PomEntry { return &PomEntry{At: time.Now()} }); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	log, err := s.PomLog(context.Background())
	if err != nil || len(log.Entries) != stores*entries || log.Verify() != nil {
		t.Fatalf("%d entries, %v, %v", len(log.Entries), err, log.Verify())
	}
}

func dumpTables(t *testing.T, db *sql.DB, tables []string) map[string][]string {
	t.Helper()
	result := map[string][]string{}
	for _, table := range tables {
		rows, err := db.Query(`SELECT * FROM ` + table + ` ORDER BY rowid`)
		if err != nil {
			t.Fatal(err)
		}
		columns, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			values, dest := make([]any, len(columns)), make([]any, len(columns))
			for i := range values {
				dest[i] = &values[i]
			}
			if err := rows.Scan(dest...); err != nil {
				t.Fatal(err)
			}
			result[table] = append(result[table], fmt.Sprint(columns, values))
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
	}
	return result
}

func TestPomMigrationKeepsV120Data(t *testing.T) {
	const v120 = 6 // schema version of v1.2.0
	path := filepath.Join(t.TempDir(), "v120.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(strings.Join(migrations[:v120], "") + `
CREATE TABLE schema_version(version INTEGER PRIMARY KEY);
INSERT INTO schema_version VALUES(1),(2),(3),(4),(5),(6);
INSERT INTO vulns VALUES('OSV','GHSA-1','{"id":"GHSA-1"}');
INSERT INTO affected_packages VALUES('OSV','GHSA-1','npm','demo','[]','["1.0.0"]');
INSERT INTO mirror_runs VALUES('OSV','npm','2026-12-01T00:00:00Z',1);
INSERT INTO kev VALUES('CVE-1','v','p','n','d','d',1,'x');
INSERT INTO epss VALUES('CVE-1',0.5,0.6,'2026-12-01');
INSERT INTO nvd(cve_id,published,last_modified,cvss3_score,cwe_ids) VALUES('CVE-1','a','b',9.8,'[]');
INSERT INTO sync_state VALUES('NVD','c','2026-12-01T00:00:00Z');
INSERT INTO projects VALUES('abc','/x','x','npm','2026-12-01T00:00:00.000000000Z');
INSERT INTO scans(id,project_id,target,scope,ai_mode,status,created_at,result_json) VALUES('s','abc','/x','sc','none','completed','2026-12-01T00:00:00.000000000Z','{"findings":{}}');`)
	if err != nil {
		t.Fatal(err)
	}
	tables := []string{"vulns", "affected_packages", "mirror_runs", "kev", "epss", "nvd", "sync_state", "projects", "scans"}
	before := dumpTables(t, db, tables)
	for _, table := range tables {
		if len(before[table]) != 1 {
			t.Fatalf("%s has no sample row", table)
		}
	}
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if after := dumpTables(t, s.db, tables); !reflect.DeepEqual(before, after) {
		t.Fatalf("data changed:\n%v\n%v", before, after)
	}
	log, err := s.PomLog(context.Background())
	if err != nil || len(log.Entries) != 0 || log.Verify() != nil {
		t.Fatalf("new log: %+v %v", log, err)
	}
}
