package settings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"time"
)

// The store has no read methods for record counts or per-ecosystem runs, so
// this file reads mirror_runs, sync_state and the mirror tables directly,
// through a connection that SQLite refuses to write with.

func openReadOnly(path string) (*sql.DB, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve mirror path: %w", err)
	}
	db, err := sql.Open("sqlite", absolute+"?_pragma=query_only(1)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, fmt.Errorf("open mirror for reading: %w", err)
	}
	return db, nil
}

type mirrorRun struct {
	at    *time.Time
	count int64
}

type mirrorData struct {
	osv            map[string]mirrorRun // by ecosystem
	nvd, kev, epss mirrorRun
	nvdPartial     bool
}

func (s *Service) readMirrors(ctx context.Context) (mirrorData, error) {
	data := mirrorData{osv: map[string]mirrorRun{}}
	rows, err := s.db.QueryContext(ctx, `SELECT source, ecosystem, fetched_at, vuln_count FROM mirror_runs`)
	if err != nil {
		return data, fmt.Errorf("read mirror runs: %w", err)
	}
	defer rows.Close()
	latest := func(run mirrorRun, at time.Time, count int64) mirrorRun {
		if run.at == nil || at.After(*run.at) {
			return mirrorRun{at: &at, count: count}
		}
		return run
	}
	for rows.Next() {
		var source, ecosystem, fetched string
		var count int64
		if err := rows.Scan(&source, &ecosystem, &fetched, &count); err != nil {
			return data, fmt.Errorf("read mirror runs: %w", err)
		}
		// fetched_at strings do not sort as times (trailing zeros of the
		// fraction are trimmed), so compare parsed values.
		at, err := time.Parse(time.RFC3339Nano, fetched)
		if err != nil {
			return data, fmt.Errorf("read mirror runs: %w", err)
		}
		at = at.UTC()
		switch source {
		case "OSV":
			data.osv[ecosystem] = latest(data.osv[ecosystem], at, count)
		case "KEV":
			data.kev = latest(data.kev, at, count)
		case "EPSS":
			data.epss = latest(data.epss, at, count)
		}
	}
	if err := rows.Err(); err != nil {
		return data, fmt.Errorf("read mirror runs: %w", err)
	}
	// KEV and EPSS replace their table on every run, so the run count is the
	// table size; NVD accumulates pages and records progress in sync_state.
	var cursor, until string
	err = s.db.QueryRowContext(ctx, `SELECT cursor, synced_until FROM sync_state WHERE source='NVD'`).Scan(&cursor, &until)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return data, fmt.Errorf("read NVD state: %w", err)
	}
	if at, err := time.Parse(time.RFC3339Nano, until); err == nil {
		at = at.UTC()
		data.nvd.at = &at
	}
	data.nvdPartial = cursor != ""
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM nvd`).Scan(&data.nvd.count); err != nil {
		return data, fmt.Errorf("count NVD records: %w", err)
	}
	return data, nil
}
