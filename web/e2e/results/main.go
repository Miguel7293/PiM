// Command results saves one invented result of each kind in the latest completed
// scan of a database, so the web smoke test can show them. It runs no check.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/store"
)

func main() {
	db := flag.String("db", "", "path to the database of the smoke test")
	flag.Parse()
	if err := run(context.Background(), *db); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, db string) (err error) {
	// An empty path would make store.Open use the real data directory.
	if db == "" {
		return errors.New("--db is required")
	}
	s, err := store.Open(db)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() { err = errors.Join(err, s.Close()) }()

	records, err := s.Scans(ctx, store.ScanQuery{Status: store.ScanCompleted, Limit: 1, WithResult: true})
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return errors.New("there is no completed scan")
	}
	var scan struct {
		Findings struct {
			Findings []findings.Finding `json:"findings"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(records[0].Result, &scan); err != nil {
		return fmt.Errorf("decode scan: %w", err)
	}
	results := invented()
	for _, f := range scan.Findings.Findings {
		if len(results) == 0 {
			break
		}
		// The list hides these at first.
		if f.Status == findings.Unsupported {
			continue
		}
		if _, err := s.SaveValidation(ctx, records[0].ID, f.ID, results[0]); err != nil {
			return err
		}
		results = results[1:]
	}
	if len(results) > 0 {
		return errors.New("the scan has too few findings")
	}
	return nil
}

// invented has values as long as the format allows, to look for overflows.
func invented() []findings.Validation {
	at := time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC)
	base := findings.Validation{
		Check:        "invented-check-" + strings.Repeat("x", 49),
		ImageDigest:  "sha256:" + strings.Repeat("0123456789abcdef", 4),
		AuthorizedBy: "persona-inventada-" + strings.Repeat("con-un-nombre-muy-largo-", 4) + "<b>&_*",
		At:           &at,
	}
	confirmed, refuted, inconclusive := base, base, base
	confirmed.Result, confirmed.Detail = findings.Confirmed, "control: HTTP 200, marker absent; check: HTTP 200, marker present"
	refuted.Result, refuted.Detail = findings.Refuted, "control: HTTP 200, marker absent; check: HTTP 200, marker absent"
	inconclusive.Result, inconclusive.Reason, inconclusive.Detail = findings.Inconclusive, "check_missing", strings.Repeat("d", findings.MaxValidationDetail)
	return []findings.Validation{confirmed, refuted, inconclusive}
}
