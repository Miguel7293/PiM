package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"
)

// pomMigration creates the PoM log. The triggers stop accidental changes, not
// someone who can edit the database file. pom_log_head repeats the last entry
// so that removing entries from the end is noticed too.
const pomMigration = `
CREATE TABLE pom_log (
 seq INTEGER PRIMARY KEY,
 at TEXT NOT NULL,
 project_id TEXT NOT NULL,
 event TEXT NOT NULL,
 actor TEXT NOT NULL,
 data TEXT NOT NULL,
 prev_hash TEXT NOT NULL,
 hash TEXT NOT NULL
);
CREATE TABLE pom_log_head (
 id INTEGER PRIMARY KEY CHECK(id=1),
 seq INTEGER NOT NULL,
 hash TEXT NOT NULL
);
INSERT INTO pom_log_head(id,seq,hash) VALUES(1,0,'');
CREATE TRIGGER pom_log_no_update BEFORE UPDATE ON pom_log BEGIN SELECT RAISE(ABORT,'pom_log is append-only'); END;
CREATE TRIGGER pom_log_no_delete BEFORE DELETE ON pom_log BEGIN SELECT RAISE(ABORT,'pom_log is append-only'); END;
CREATE TRIGGER pom_log_head_no_delete BEFORE DELETE ON pom_log_head BEGIN SELECT RAISE(ABORT,'pom_log is append-only'); END;
`

// ErrPomLogBroken means the PoM log does not match its chain of hashes.
var ErrPomLogBroken = errors.New("PoM log is broken")

// PomEntry is one entry of the PoM log. The store sets Seq, PrevHash and Hash.
type PomEntry struct {
	Seq       int64
	At        time.Time
	ProjectID string
	Event     string
	Actor     string
	Data      string
	PrevHash  string
	Hash      string
}

// PomLog is the whole log, oldest entry first, and the recorded head.
type PomLog struct {
	Entries  []PomEntry
	HeadSeq  int64
	HeadHash string
	hasHead  bool
}

// computeHash covers every field and the previous hash. Lengths are written
// before the values so that two different entries never hash the same bytes.
func (e PomEntry) computeHash() string {
	h := sha256.New()
	for _, field := range []string{"pim-pom-log-v1", strconv.FormatInt(e.Seq, 10), formatTime(e.At), e.ProjectID, e.Event, e.Actor, e.Data, e.PrevHash} {
		fmt.Fprintf(h, "%d:", len(field))
		io.WriteString(h, field)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Verify checks the chain and the head. It detects entries that were changed,
// removed, reordered or cut from the end. It cannot detect a rewrite of the
// whole log together with its head, because the hashes use no secret.
func (l PomLog) Verify() error {
	prev := ""
	for i, e := range l.Entries {
		if e.Seq != int64(i)+1 || e.PrevHash != prev || e.Hash != e.computeHash() {
			return fmt.Errorf("%w at entry %d", ErrPomLogBroken, i+1)
		}
		prev = e.Hash
	}
	if !l.hasHead || l.HeadSeq != int64(len(l.Entries)) || l.HeadHash != prev {
		return fmt.Errorf("%w: its end does not match the recorded head", ErrPomLogBroken)
	}
	return nil
}

// PomLog reads the log. Callers must Verify it before trusting it.
func (s *SQLiteStore) PomLog(ctx context.Context) (PomLog, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return PomLog{}, fmt.Errorf("begin PoM log read: %w", err)
	}
	defer tx.Rollback()
	return readPomLog(ctx, tx)
}

// UpdatePomLog calls decide with the current log and appends the entry it
// returns, all in one write transaction, so no other process can change the log
// between the decision and the entry. A nil entry appends nothing. decide must
// not use the store.
//
// The entry follows the recorded head, not the last row: appending to a log
// that was cut leaves a gap, so it never hides the cut.
func (s *SQLiteStore) UpdatePomLog(ctx context.Context, decide func(PomLog) *PomEntry) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin PoM log update: %w", err)
	}
	defer tx.Rollback()
	// Writing first takes the write lock before the log is read.
	if _, err = tx.ExecContext(ctx, `UPDATE pom_log_head SET seq=seq`); err != nil {
		return fmt.Errorf("lock PoM log: %w", err)
	}
	log, err := readPomLog(ctx, tx)
	if err != nil {
		return err
	}
	entry := decide(log)
	if entry == nil {
		return nil
	}
	if !log.hasHead {
		return fmt.Errorf("append to PoM log: %w: no head", ErrPomLogBroken)
	}
	e := *entry
	e.At = e.At.UTC().Round(0)
	e.Seq, e.PrevHash = log.HeadSeq+1, log.HeadHash
	e.Hash = e.computeHash()
	if _, err = tx.ExecContext(ctx, `INSERT INTO pom_log(seq,at,project_id,event,actor,data,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?)`,
		e.Seq, formatTime(e.At), e.ProjectID, e.Event, e.Actor, e.Data, e.PrevHash, e.Hash); err != nil {
		return fmt.Errorf("append to PoM log: %w", err)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE pom_log_head SET seq=?, hash=? WHERE id=1`, e.Seq, e.Hash); err != nil {
		return fmt.Errorf("update PoM log head: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit PoM log: %w", err)
	}
	return nil
}

func readPomLog(ctx context.Context, tx *sql.Tx) (PomLog, error) {
	var log PomLog
	err := tx.QueryRowContext(ctx, `SELECT seq,hash FROM pom_log_head WHERE id=1`).Scan(&log.HeadSeq, &log.HeadHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return PomLog{}, fmt.Errorf("read PoM log head: %w", err)
	}
	log.hasHead = err == nil
	rows, err := tx.QueryContext(ctx, `SELECT seq,at,project_id,event,actor,data,prev_hash,hash FROM pom_log ORDER BY seq`)
	if err != nil {
		return PomLog{}, fmt.Errorf("read PoM log: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var e PomEntry
		var at string
		if err := rows.Scan(&e.Seq, &at, &e.ProjectID, &e.Event, &e.Actor, &e.Data, &e.PrevHash, &e.Hash); err != nil {
			return PomLog{}, fmt.Errorf("read PoM log: %w", err)
		}
		// An altered time stays zero, which Verify reports as a broken entry
		// instead of making the rest of the log unreadable.
		if t, err := parseTime(at); err == nil && formatTime(t) == at {
			e.At = t
		}
		log.Entries = append(log.Entries, e)
	}
	if err := rows.Err(); err != nil {
		return PomLog{}, fmt.Errorf("read PoM log: %w", err)
	}
	return log, nil
}
