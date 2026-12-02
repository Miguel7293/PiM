// Command gen extracts an offline fixture from an existing mirror, without modifying it.
package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Miguel7293/PiM/internal/e2e"
	"github.com/Miguel7293/PiM/internal/store"
	_ "modernc.org/sqlite"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	path := flag.String("db", "", "path to the source mirror")
	flag.Parse()
	if *path == "" {
		return errors.New("--db is required")
	}
	return generate(*path, "testdata/e2e/juice-shop/package-lock.json", "testdata/e2e/mirror/mirror.json")
}
func generate(path, lockPath, output string) error {
	data, err := os.ReadFile(lockPath)
	if err != nil {
		return fmt.Errorf("read lockfile: %w", err)
	}
	var lock struct {
		Packages map[string]json.RawMessage `json:"packages"`
	}
	if err = json.Unmarshal(data, &lock); err != nil {
		return fmt.Errorf("parse lockfile: %w", err)
	}
	packages := map[string]bool{}
	for key := range lock.Packages {
		i := strings.LastIndex(key, "node_modules/")
		if i >= 0 {
			packages[key[i+len("node_modules/"):]] = true
		}
	}
	if len(packages) == 0 {
		return errors.New("lockfile has no npm packages")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	u := url.URL{Scheme: "file", Opaque: filepath.ToSlash(abs), RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return err
	}
	defer db.Close()
	if err = db.Ping(); err != nil {
		return fmt.Errorf("open source mirror: %w", err)
	}
	var m e2e.Mirror
	names := make([]string, 0, len(packages))
	for name := range packages {
		names = append(names, name)
	}
	sort.Strings(names)
	ids := map[string]store.Vuln{}
	for _, name := range names {
		rows, err := db.Query(`SELECT DISTINCT v.payload FROM affected_packages a JOIN vulns v ON v.source=a.source AND v.id=a.vuln_id WHERE a.source='OSV' AND a.ecosystem='npm' AND a.package=? ORDER BY v.id`, name)
		if err != nil {
			return err
		}
		for rows.Next() {
			var raw string
			var v store.Vuln
			if err = rows.Scan(&raw); err != nil {
				rows.Close()
				return err
			}
			if err = json.Unmarshal([]byte(raw), &v); err != nil {
				rows.Close()
				return err
			}
			ids[v.ID] = v
		}
		if err = rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
	}
	if len(ids) == 0 {
		return errors.New("no OSV records found; npm mirror missing or empty")
	}
	keys := make([]string, 0, len(ids))
	for id := range ids {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	cves := map[string]bool{}
	for _, id := range keys {
		v := ids[id]
		m.OSV = append(m.OSV, v)
		for _, alias := range append(append([]string{}, v.Aliases...), v.ID) {
			if normalized, err := store.NormalizeCVE(alias); err == nil {
				cves[normalized] = true
			}
		}
	}
	keys = keys[:0]
	for id := range cves {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	for _, id := range keys {
		var n store.NVDRecord
		n.CVEID = id
		var cwes string
		var s3, s4 sql.NullFloat64
		err = db.QueryRow(`SELECT published,last_modified,cvss3_score,COALESCE(cvss3_vector,''),COALESCE(cvss3_severity,''),cvss4_score,COALESCE(cvss4_vector,''),COALESCE(cvss4_severity,''),cwe_ids FROM nvd WHERE cve_id=?`, id).Scan(&n.Published, &n.LastModified, &s3, &n.CVSS3Vector, &n.CVSS3Severity, &s4, &n.CVSS4Vector, &n.CVSS4Severity, &cwes)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			if s3.Valid {
				n.CVSS3Score = &s3.Float64
			}
			if s4.Valid {
				n.CVSS4Score = &s4.Float64
			}
			if err = json.Unmarshal([]byte(cwes), &n.CWEIDs); err != nil {
				return err
			}
			m.NVD = append(m.NVD, n)
		}
		var k store.KEVEntry
		k.CVEID = id
		var ransom int
		err = db.QueryRow(`SELECT vendor,product,name,date_added,due_date,known_ransomware,notes FROM kev WHERE cve_id=?`, id).Scan(&k.Vendor, &k.Product, &k.Name, &k.DateAdded, &k.DueDate, &ransom, &k.Notes)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			k.KnownRansomware = ransom != 0
			m.KEV = append(m.KEV, k)
		}
		var e store.EPSSScore
		e.CVEID = id
		err = db.QueryRow(`SELECT score,percentile,score_date FROM epss WHERE cve_id=?`, id).Scan(&e.Score, &e.Percentile, &e.ScoreDate)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			if m.EPSSDate != "" && m.EPSSDate != e.ScoreDate {
				return errors.New("mixed EPSS dates")
			}
			m.EPSSDate = e.ScoreDate
			m.EPSS = append(m.EPSS, e)
		}
	}
	rows, err := db.Query(`SELECT source,ecosystem,MAX(fetched_at) FROM mirror_runs WHERE (source='OSV' AND ecosystem='npm') OR source IN ('KEV','EPSS') GROUP BY source,ecosystem ORDER BY source,ecosystem`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var r e2e.Run
		if err = rows.Scan(&r.Source, &r.Ecosystem, &r.FetchedAt); err != nil {
			rows.Close()
			return err
		}
		m.Runs = append(m.Runs, r)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	data, err = json.Marshal(m)
	if err != nil {
		return err
	}
	if len(data) >= 5_000_000 {
		return fmt.Errorf("fixture exceeds 5 MB: %d bytes", len(data))
	}
	if err = os.MkdirAll(filepath.Dir(output), 0755); err != nil {
		return err
	}
	if err = os.WriteFile(output, append(data, '\n'), 0644); err != nil {
		return err
	}
	fmt.Printf("wrote %s: %d OSV, %d NVD, %d KEV, %d EPSS, %d bytes\n", output, len(m.OSV), len(m.NVD), len(m.KEV), len(m.EPSS), len(data))
	return nil
}
