// Package store provides an offline SQLite vulnerability mirror.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Miguel7293/PiM/internal/datadir"

	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("ecosystem is not mirrored")

type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

func (p Package) Validate(version string) error {
	if strings.TrimSpace(p.Ecosystem) == "" || strings.TrimSpace(p.Name) == "" || strings.TrimSpace(version) == "" {
		return errors.New("ecosystem, package name and version are required")
	}
	return nil
}

// Vuln is a potential finding. Version matching can produce false positives;
// verification of exploitability is outside this package's scope.
type Vuln struct {
	ID       string     `json:"id"`
	Aliases  []string   `json:"aliases,omitempty"`
	Summary  string     `json:"summary,omitempty"`
	Affected []Affected `json:"affected,omitempty"`
	// Withdrawn is when OSV retracted the advisory; blank means it is in force.
	// Mirrors downloaded before this field existed need OSV reingestion.
	Withdrawn string `json:"withdrawn,omitempty"`
	// Existing mirrors require OSV reingestion to populate this field.
	DatabaseSpecific DatabaseSpecific `json:"database_specific,omitempty"`
}

type DatabaseSpecific struct {
	CWEIDs []string `json:"cwe_ids,omitempty"`
}

type Affected struct {
	Package  Package  `json:"package"`
	Ranges   []Range  `json:"ranges,omitempty"`
	Versions []string `json:"versions,omitempty"`
}

type Range struct {
	Type   string              `json:"type"`
	Repo   string              `json:"repo,omitempty"`
	Events []map[string]string `json:"events"`
}

type Store interface {
	Lookup(Package, string) ([]Vuln, error)
}

type SQLiteStore struct{ db *sql.DB }

// Open accepts a database file path. Empty uses the user data directory.
// Call Close when finished.
func Open(path string) (*SQLiteStore, error) {
	if path == "" {
		dir, err := datadir.Resolve()
		if err != nil {
			return nil, fmt.Errorf("resolve mirror directory: %w", err)
		}
		path = filepath.Join(dir, "pim.db")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve mirror path: %w", err)
	}
	if err = os.MkdirAll(filepath.Dir(absolute), 0700); err != nil {
		return nil, fmt.Errorf("create mirror directory: %w", err)
	}
	db, err := sql.Open("sqlite", absolute)
	if err != nil {
		return nil, fmt.Errorf("open mirror: %w", err)
	}
	db.SetMaxOpenConns(1)
	s := &SQLiteStore{db: db}
	if _, err = db.Exec("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;"); err == nil {
		err = s.migrate()
	}
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize mirror: %w", err)
	}
	return s, nil
}

func (s *SQLiteStore) Close() error { return s.db.Close() }

// Lookup evaluates only locally stored evidence and never contacts a source.
func (s *SQLiteStore) Lookup(pkg Package, version string) ([]Vuln, error) {
	if err := pkg.Validate(version); err != nil {
		return nil, fmt.Errorf("lookup mirror: %w", err)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin lookup: %w", err)
	}
	defer tx.Rollback()
	var exists int
	if err = tx.QueryRow(`SELECT 1 FROM mirror_runs WHERE source='OSV' AND ecosystem=? LIMIT 1`, pkg.Ecosystem).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("read mirror metadata: %w", err)
	}
	rows, err := tx.Query(`SELECT v.payload,a.ranges,a.versions FROM affected_packages a JOIN vulns v ON v.source=a.source AND v.id=a.vuln_id WHERE a.source='OSV' AND a.ecosystem=? AND a.package=? ORDER BY v.id`, pkg.Ecosystem, canonicalPackageName(pkg.Ecosystem, pkg.Name))
	if err != nil {
		return nil, fmt.Errorf("query affected packages: %w", err)
	}
	defer rows.Close()
	result := []Vuln{}
	seen := map[string]bool{}
	for rows.Next() {
		var payload, ranges, versions string
		if err := rows.Scan(&payload, &ranges, &versions); err != nil {
			return nil, fmt.Errorf("read affected package: %w", err)
		}
		a := Affected{Package: pkg}
		var v Vuln
		for _, item := range []struct {
			data string
			dst  any
		}{{payload, &v}, {ranges, &a.Ranges}, {versions, &a.Versions}} {
			if err := json.Unmarshal([]byte(item.data), item.dst); err != nil {
				return nil, fmt.Errorf("decode mirror: %w", err)
			}
		}
		if !seen[v.ID] && matches(a, version) {
			result = append(result, v)
			seen[v.ID] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read mirror: %w", err)
	}
	return result, nil
}

// canonicalPackageName is the form affected_packages stores and Lookup
// queries, so the lookup stays an exact match on affected_package_lookup.
// Composer and crates.io package names are case-insensitive, yet OSV keeps
// some advisories under mixed case ("WWBN/AVideo", "SurrealDB") while
// composer.lock and Cargo.lock write them in lower case. Other ecosystems are
// stored as OSV writes them: PyPI names already arrive in PEP 503 form, and
// Go, npm and Maven names are case-sensitive.
func canonicalPackageName(ecosystem, name string) string {
	switch ecosystem {
	case "Packagist", "crates.io":
		return asciiLower(name)
	}
	return name
}

// SamePackage reports whether a and b name the same package under their
// ecosystem's case rules. Advisory payloads keep the spelling OSV uses, so
// compare them with this rather than with ==.
func SamePackage(a, b Package) bool {
	return a.Ecosystem == b.Ecosystem &&
		canonicalPackageName(a.Ecosystem, a.Name) == canonicalPackageName(b.Ecosystem, b.Name)
}

// asciiLower matches SQLite's lower(), which migration 6 uses on stored rows;
// Composer and crates.io names are ASCII, so nothing else needs folding.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// ReplaceOSV consumes one record at a time in a single ecosystem transaction.
// The producer must return any decoding error so the previous snapshot survives.
// Withdrawn advisories are neither stored nor counted, and one stored by an
// earlier update stops matching in every ecosystem, not only in this one.
// Which ecosystems are mirrored is decided by sources.Ecosystems; the store
// only rejects names that cannot be an OSV ecosystem.
func (s *SQLiteStore) ReplaceOSV(ctx context.Context, ecosystem string, produce func(func(Vuln) error) error) error {
	if ecosystem == "" || strings.TrimSpace(ecosystem) != ecosystem || strings.ContainsAny(ecosystem, "/\\") {
		return fmt.Errorf("unsupported ecosystem %q", ecosystem)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin mirror update: %w", err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM affected_packages WHERE source='OSV' AND ecosystem=?`, ecosystem); err != nil {
		return fmt.Errorf("clear ecosystem: %w", err)
	}
	count := 0
	seen := map[string]bool{}
	withdrawn := []string{}
	err = produce(func(v Vuln) error {
		if strings.TrimSpace(v.ID) == "" || seen[v.ID] {
			return fmt.Errorf("invalid or duplicate vulnerability ID %q", v.ID)
		}
		seen[v.ID] = true
		payload, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("encode vulnerability: %w", err)
		}
		if strings.TrimSpace(v.Withdrawn) != "" {
			// Mark an older row instead of deleting it: the foreign key has no
			// index on vuln_id, so each delete would scan affected_packages.
			if _, err = tx.ExecContext(ctx, `UPDATE vulns SET payload=? WHERE source='OSV' AND id=?`, string(payload), v.ID); err != nil {
				return fmt.Errorf("mark withdrawn vulnerability: %w", err)
			}
			withdrawn = append(withdrawn, v.ID)
			return nil
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO vulns(source,id,payload) VALUES('OSV',?,?) ON CONFLICT(source,id) DO UPDATE SET payload=excluded.payload`, v.ID, string(payload)); err != nil {
			return fmt.Errorf("store vulnerability: %w", err)
		}
		for _, a := range v.Affected {
			if a.Package.Ecosystem != ecosystem {
				continue
			}
			if strings.TrimSpace(a.Package.Name) == "" {
				return errors.New("empty affected package name")
			}
			ranges, _ := json.Marshal(a.Ranges)
			versions, _ := json.Marshal(a.Versions)
			if _, err = tx.ExecContext(ctx, `INSERT INTO affected_packages(source,vuln_id,ecosystem,package,ranges,versions) VALUES('OSV',?,?,?,?,?)`, v.ID, ecosystem, canonicalPackageName(ecosystem, a.Package.Name), string(ranges), string(versions)); err != nil {
				return fmt.Errorf("store affected package: %w", err)
			}
		}
		count++
		return nil
	})
	if err != nil {
		return fmt.Errorf("replace OSV ecosystem: %w", err)
	}
	if len(withdrawn) > 0 {
		ids, err := json.Marshal(withdrawn)
		if err != nil {
			return fmt.Errorf("encode withdrawn IDs: %w", err)
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM affected_packages WHERE source='OSV' AND vuln_id IN (SELECT value FROM json_each(?))`, string(ids)); err != nil {
			return fmt.Errorf("remove withdrawn vulnerabilities: %w", err)
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO mirror_runs(source,ecosystem,fetched_at,vuln_count) VALUES('OSV',?,?,?)`, ecosystem, time.Now().UTC().Format(time.RFC3339Nano), count); err != nil {
		return fmt.Errorf("record mirror run: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit mirror: %w", err)
	}
	return nil
}
