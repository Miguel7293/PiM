package main

import (
	"context"
	"database/sql"
	"io"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

const fixture = "../../../testdata/e2e/mirror/mirror.json"

// isolate points the default data directory at a temporary folder, so no
// test can touch the real one even if --db handling regresses.
func isolate(t *testing.T) {
	t.Helper()
	t.Setenv("PIM_DATA_DIR", t.TempDir())
}

func TestRunLoadsFixture(t *testing.T) {
	isolate(t)
	db := filepath.Join(t.TempDir(), "data", "pim.db")
	if err := run(context.Background(), []string{"--db", db, "--mirror", fixture}, io.Discard); err != nil {
		t.Fatal(err)
	}
	conn, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, table := range []string{"vulns", "nvd", "kev", "epss"} {
		var n int
		if err := conn.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if n == 0 {
			t.Errorf("table %s is empty", table)
		}
	}
	// Loading twice must replace, not fail or duplicate.
	if err := run(context.Background(), []string{"--db", db, "--mirror", fixture}, io.Discard); err != nil {
		t.Fatalf("second load: %v", err)
	}
}

func TestRunRequiresDB(t *testing.T) {
	isolate(t)
	if err := run(context.Background(), []string{"--mirror", fixture}, io.Discard); err == nil {
		t.Fatal("expected error without --db")
	}
}

func TestRunRejectsMissingFixture(t *testing.T) {
	isolate(t)
	db := filepath.Join(t.TempDir(), "pim.db")
	missing := filepath.Join(t.TempDir(), "missing.json")
	if err := run(context.Background(), []string{"--db", db, "--mirror", missing}, io.Discard); err == nil {
		t.Fatal("expected error for missing fixture")
	}
}
