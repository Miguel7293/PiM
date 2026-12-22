package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Miguel7293/PiM/internal/e2e"
	"github.com/Miguel7293/PiM/internal/store"
)

func TestGenerateSelectsPackagesAndCVEs(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "source.db")
	s, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	vulns := []store.Vuln{
		{ID: "GHSA-included", Aliases: []string{"CVE-2020-1234"}, Affected: []store.Affected{{Package: store.Package{Ecosystem: "npm", Name: "@scope/one"}, Versions: []string{"1.0.0"}}}},
		{ID: "GHSA-withdrawn", Withdrawn: "2023-01-27T21:51:55Z", Affected: []store.Affected{{Package: store.Package{Ecosystem: "npm", Name: "@scope/one"}, Versions: []string{"1.0.0"}}}},
		{ID: "GHSA-excluded", Aliases: []string{"CVE-2020-5678"}, Affected: []store.Affected{{Package: store.Package{Ecosystem: "npm", Name: "other"}, Versions: []string{"1.0.0"}}}},
	}
	if err = s.ReplaceOSV(ctx, "npm", func(add func(store.Vuln) error) error {
		for _, v := range vulns {
			if err := add(v); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveNVDPage(ctx, []store.NVDRecord{{CVEID: "CVE-2020-1234"}, {CVEID: "CVE-2020-5678"}}, store.NVDSyncState{}); err != nil {
		t.Fatal(err)
	}
	if err = s.ReplaceEPSS(ctx, "2026-12-01", func(add func(store.EPSSScore) error) error {
		return add(store.EPSSScore{CVEID: "CVE-2020-1234", Score: 0.2, Percentile: 0.3})
	}); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(dir, "package-lock.json")
	if err = os.WriteFile(lock, []byte(`{"packages":{"node_modules/@scope/one":{},"node_modules/parent/node_modules/@scope/one":{}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "mirror.json")
	if err = generate(dbPath, lock, output); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var mirror e2e.Mirror
	if err = json.Unmarshal(raw, &mirror); err != nil {
		t.Fatal(err)
	}
	if len(mirror.OSV) != 1 || mirror.OSV[0].ID != "GHSA-included" || len(mirror.NVD) != 1 || mirror.NVD[0].CVEID != "CVE-2020-1234" || len(mirror.EPSS) != 1 || mirror.EPSSDate != "2026-12-01" {
		t.Fatalf("unexpected fixture: %+v", mirror)
	}
	second := filepath.Join(dir, "second.json")
	if err = generate(dbPath, lock, second); err != nil {
		t.Fatal(err)
	}
	again, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(again) {
		t.Fatal("fixture generation is not deterministic")
	}
}
func TestGenerateRejectsMissingMirror(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "lock.json")
	if err := os.WriteFile(lock, []byte(`{"packages":{"node_modules/a":{}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(dir, "missing.db")
	if err := generate(db, lock, filepath.Join(dir, "mirror.json")); err == nil {
		t.Fatal("missing source mirror was accepted")
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Fatalf("source mirror was created: %v", err)
	}
}
