package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ScanStatus is the lifecycle state of a persisted scan.
type ScanStatus string

const (
	ScanQueued    ScanStatus = "queued"
	ScanRunning   ScanStatus = "running"
	ScanCompleted ScanStatus = "completed"
	ScanFailed    ScanStatus = "failed"
)

// Project is a scanned target directory, identified by its absolute path.
type Project struct {
	ID        string
	Path      string
	Name      string
	Ecosystem string
	CreatedAt time.Time
}

// ScanRecord is one scan as stored. Times are zero until they happen; the
// JSON fields are empty until the scan finishes.
type ScanRecord struct {
	ID         string
	ProjectID  string
	Target     string
	Scope      string
	AIMode     string
	AIProvider string
	Status     ScanStatus
	CreatedAt  time.Time
	StartedAt  time.Time
	FinishedAt time.Time
	Error      string
	Summary    []byte
	Result     []byte
	Events     []byte
}

// ScanQuery selects scans, newest first. An empty ProjectID or Status matches
// any; WithResult also loads Result and Events, which can be large.
type ScanQuery struct {
	ProjectID  string
	Status     ScanStatus
	Limit      int
	Offset     int
	WithResult bool
}

// timeLayout has fixed width so stored times sort as text.
const timeLayout = "2006-01-02T15:04:05.000000000Z"

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(timeLayout)
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(timeLayout, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse stored time: %w", err)
	}
	return t, nil
}

// SaveProject inserts p or updates its name and, when not empty, its ecosystem.
func (s *SQLiteStore) SaveProject(ctx context.Context, p Project) error {
	if p.ID == "" || p.Path == "" {
		return errors.New("save project: ID and path are required")
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO projects(id,path,name,ecosystem,created_at) VALUES(?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET name=excluded.name, ecosystem=CASE WHEN excluded.ecosystem='' THEN projects.ecosystem ELSE excluded.ecosystem END`,
		p.ID, p.Path, p.Name, p.Ecosystem, formatTime(p.CreatedAt))
	if err != nil {
		return fmt.Errorf("save project: %w", err)
	}
	return nil
}

// Project returns the project with id; ok is false when there is none.
func (s *SQLiteStore) Project(ctx context.Context, id string) (p Project, ok bool, err error) {
	var created string
	err = s.db.QueryRowContext(ctx, `SELECT id,path,name,ecosystem,created_at FROM projects WHERE id=?`, id).
		Scan(&p.ID, &p.Path, &p.Name, &p.Ecosystem, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return Project{}, false, nil
	}
	if err != nil {
		return Project{}, false, fmt.Errorf("read project: %w", err)
	}
	if p.CreatedAt, err = parseTime(created); err != nil {
		return Project{}, false, fmt.Errorf("read project: %w", err)
	}
	return p, true, nil
}

// Projects lists every project by name.
func (s *SQLiteStore) Projects(ctx context.Context) ([]Project, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,path,name,ecosystem,created_at FROM projects ORDER BY name, path`)
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	defer rows.Close()
	result := []Project{}
	for rows.Next() {
		var p Project
		var created string
		if err := rows.Scan(&p.ID, &p.Path, &p.Name, &p.Ecosystem, &created); err != nil {
			return nil, fmt.Errorf("list projects: %w", err)
		}
		if p.CreatedAt, err = parseTime(created); err != nil {
			return nil, fmt.Errorf("list projects: %w", err)
		}
		result = append(result, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	return result, nil
}

// CreateScan stores a new scan. Its project must already exist.
func (s *SQLiteStore) CreateScan(ctx context.Context, r ScanRecord) error {
	if r.ID == "" || r.ProjectID == "" {
		return errors.New("create scan: ID and project are required")
	}
	if r.Status == "" {
		r.Status = ScanQueued
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO scans(id,project_id,target,scope,ai_mode,ai_provider,status,created_at,started_at,finished_at,error,summary_json,result_json,events_json)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.ProjectID, r.Target, r.Scope, r.AIMode, r.AIProvider, string(r.Status), formatTime(r.CreatedAt),
		formatTime(r.StartedAt), formatTime(r.FinishedAt), r.Error, string(r.Summary), string(r.Result), string(r.Events))
	if err != nil {
		return fmt.Errorf("create scan: %w", err)
	}
	return nil
}

// StartScan moves a queued scan to running.
func (s *SQLiteStore) StartScan(ctx context.Context, id string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE scans SET status=?, started_at=? WHERE id=? AND status=?`,
		string(ScanRunning), formatTime(at), id, string(ScanQueued))
	if err != nil {
		return fmt.Errorf("start scan: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("start scan: %w", err)
	} else if n == 0 {
		return fmt.Errorf("start scan %q: not queued", id)
	}
	return nil
}

// FinishScan records the final state of a scan that is queued or running.
// Status must be completed or failed.
func (s *SQLiteStore) FinishScan(ctx context.Context, r ScanRecord) error {
	if r.Status != ScanCompleted && r.Status != ScanFailed {
		return fmt.Errorf("finish scan: invalid final status %q", r.Status)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE scans SET status=?, finished_at=?, error=?, summary_json=?, result_json=?, events_json=?
WHERE id=? AND status IN (?,?)`,
		string(r.Status), formatTime(r.FinishedAt), r.Error, string(r.Summary), string(r.Result), string(r.Events),
		r.ID, string(ScanQueued), string(ScanRunning))
	if err != nil {
		return fmt.Errorf("finish scan: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("finish scan: %w", err)
	} else if n == 0 {
		return fmt.Errorf("finish scan %q: already finished or missing", r.ID)
	}
	return nil
}

// FailInterrupted marks scans left queued or running by a previous process as
// failed with reason; they can never finish. It returns how many changed.
func (s *SQLiteStore) FailInterrupted(ctx context.Context, at time.Time, reason string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE scans SET status=?, finished_at=?, error=? WHERE status IN (?,?)`,
		string(ScanFailed), formatTime(at), reason, string(ScanQueued), string(ScanRunning))
	if err != nil {
		return 0, fmt.Errorf("fail interrupted scans: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("fail interrupted scans: %w", err)
	}
	return n, nil
}

const scanColumns = `id,project_id,target,scope,ai_mode,ai_provider,status,created_at,started_at,finished_at,error,summary_json`

func scanRecord(scan func(...any) error, withResult bool) (ScanRecord, error) {
	var r ScanRecord
	var status, created, started, finished, summary, result, events string
	dest := []any{&r.ID, &r.ProjectID, &r.Target, &r.Scope, &r.AIMode, &r.AIProvider, &status, &created, &started, &finished, &r.Error, &summary}
	if withResult {
		dest = append(dest, &result, &events)
	}
	if err := scan(dest...); err != nil {
		return ScanRecord{}, err
	}
	r.Status = ScanStatus(status)
	var err error
	if r.CreatedAt, err = parseTime(created); err != nil {
		return ScanRecord{}, err
	}
	if r.StartedAt, err = parseTime(started); err != nil {
		return ScanRecord{}, err
	}
	if r.FinishedAt, err = parseTime(finished); err != nil {
		return ScanRecord{}, err
	}
	for _, field := range []struct {
		text string
		dst  *[]byte
	}{{summary, &r.Summary}, {result, &r.Result}, {events, &r.Events}} {
		if field.text != "" {
			*field.dst = []byte(field.text)
		}
	}
	return r, nil
}

// Scan returns the scan with id, including its result and events.
func (s *SQLiteStore) Scan(ctx context.Context, id string) (ScanRecord, bool, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+scanColumns+`,result_json,events_json FROM scans WHERE id=?`, id)
	r, err := scanRecord(row.Scan, true)
	if errors.Is(err, sql.ErrNoRows) {
		return ScanRecord{}, false, nil
	}
	if err != nil {
		return ScanRecord{}, false, fmt.Errorf("read scan: %w", err)
	}
	return r, true, nil
}

// Scans lists scans newest first. A Limit of zero or less means 20.
func (s *SQLiteStore) Scans(ctx context.Context, q ScanQuery) ([]ScanRecord, error) {
	if q.Limit <= 0 {
		q.Limit = 20
	}
	if q.Offset < 0 {
		q.Offset = 0
	}
	columns := scanColumns
	if q.WithResult {
		columns += ",result_json,events_json"
	}
	var where []string
	var args []any
	if q.ProjectID != "" {
		where = append(where, "project_id=?")
		args = append(args, q.ProjectID)
	}
	if q.Status != "" {
		where = append(where, "status=?")
		args = append(args, string(q.Status))
	}
	query := `SELECT ` + columns + ` FROM scans`
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, " AND ")
	}
	query += ` ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?`
	args = append(args, q.Limit, q.Offset)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list scans: %w", err)
	}
	defer rows.Close()
	result := []ScanRecord{}
	for rows.Next() {
		r, err := scanRecord(rows.Scan, q.WithResult)
		if err != nil {
			return nil, fmt.Errorf("list scans: %w", err)
		}
		result = append(result, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list scans: %w", err)
	}
	return result, nil
}

// MirrorUpdates returns when each local mirror was last refreshed, keyed by
// lower-case source name (osv, nvd, kev, epss). Mirrors never updated are absent.
func (s *SQLiteStore) MirrorUpdates(ctx context.Context) (map[string]time.Time, error) {
	result := map[string]time.Time{}
	rows, err := s.db.QueryContext(ctx, `SELECT source, MAX(fetched_at) FROM mirror_runs GROUP BY source`)
	if err != nil {
		return nil, fmt.Errorf("read mirror runs: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var source, fetched string
		if err := rows.Scan(&source, &fetched); err != nil {
			return nil, fmt.Errorf("read mirror runs: %w", err)
		}
		t, err := time.Parse(time.RFC3339Nano, fetched)
		if err != nil {
			return nil, fmt.Errorf("read mirror runs: %w", err)
		}
		result[strings.ToLower(source)] = t.UTC()
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read mirror runs: %w", err)
	}
	rows.Close() // the store has a single connection
	if _, ok := result["nvd"]; !ok {
		// The NVD client records its progress in sync_state instead of mirror_runs.
		var until string
		err := s.db.QueryRowContext(ctx, `SELECT synced_until FROM sync_state WHERE source='NVD'`).Scan(&until)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("read NVD state: %w", err)
		}
		if t, err := time.Parse(time.RFC3339Nano, until); err == nil {
			result["nvd"] = t.UTC()
		}
	}
	return result, nil
}
