package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

type NVDRecord struct {
	CVEID, Published, LastModified string
	CVSS3Score                     *float64
	CVSS3Vector, CVSS3Severity     string
	CVSS4Score                     *float64
	CVSS4Vector, CVSS4Severity     string
	CWEIDs                         []string
}

type NVDSyncState struct{ Cursor, SyncedUntil string }

func (s *SQLiteStore) NVDState(ctx context.Context) (NVDSyncState, error) {
	var state NVDSyncState
	err := s.db.QueryRowContext(ctx, `SELECT cursor,synced_until FROM sync_state WHERE source='NVD'`).Scan(&state.Cursor, &state.SyncedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return state, nil
	}
	if err != nil {
		return state, fmt.Errorf("read NVD state: %w", err)
	}
	return state, nil
}

// SaveNVDPage atomically persists a page and its next cursor.
func (s *SQLiteStore) SaveNVDPage(ctx context.Context, records []NVDRecord, state NVDSyncState) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin NVD page: %w", err)
	}
	defer tx.Rollback()
	for _, r := range records {
		id, err := NormalizeCVE(r.CVEID)
		if err != nil {
			return err
		}
		if r.CWEIDs == nil {
			r.CWEIDs = []string{}
		}
		cwes, err := json.Marshal(r.CWEIDs)
		if err != nil {
			return fmt.Errorf("encode CWEs: %w", err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO nvd VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET published=excluded.published,last_modified=excluded.last_modified,cvss3_score=excluded.cvss3_score,cvss3_vector=excluded.cvss3_vector,cvss3_severity=excluded.cvss3_severity,cvss4_score=excluded.cvss4_score,cvss4_vector=excluded.cvss4_vector,cvss4_severity=excluded.cvss4_severity,cwe_ids=excluded.cwe_ids`, id, r.Published, r.LastModified, r.CVSS3Score, r.CVSS3Vector, r.CVSS3Severity, r.CVSS4Score, r.CVSS4Vector, r.CVSS4Severity, string(cwes))
		if err != nil {
			return fmt.Errorf("save NVD record: %w", err)
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO sync_state VALUES('NVD',?,?) ON CONFLICT(source) DO UPDATE SET cursor=excluded.cursor,synced_until=excluded.synced_until`, state.Cursor, state.SyncedUntil)
	if err != nil {
		return fmt.Errorf("save NVD state: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit NVD page: %w", err)
	}
	return nil
}

func (s *SQLiteStore) NVD(cveID string) (NVDRecord, bool, error) {
	id, err := NormalizeCVE(cveID)
	if err != nil {
		return NVDRecord{}, false, fmt.Errorf("lookup NVD: %w", err)
	}
	r := NVDRecord{CVEID: id}
	var cwes string
	err = s.db.QueryRow(`SELECT published,last_modified,cvss3_score,cvss3_vector,cvss3_severity,cvss4_score,cvss4_vector,cvss4_severity,cwe_ids FROM nvd WHERE cve_id=?`, id).Scan(&r.Published, &r.LastModified, &r.CVSS3Score, &r.CVSS3Vector, &r.CVSS3Severity, &r.CVSS4Score, &r.CVSS4Vector, &r.CVSS4Severity, &cwes)
	if errors.Is(err, sql.ErrNoRows) {
		return NVDRecord{}, false, nil
	}
	if err != nil {
		return NVDRecord{}, false, fmt.Errorf("lookup NVD: %w", err)
	}
	if err = json.Unmarshal([]byte(cwes), &r.CWEIDs); err != nil {
		return NVDRecord{}, false, fmt.Errorf("decode NVD CWEs: %w", err)
	}
	return r, true, nil
}
