package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/agents/reporter"
	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/scanrun"
	"github.com/Miguel7293/PiM/internal/store"
)

const fixtureRoot = "../../testdata/e2e"

type expectedFinding struct {
	Package       string `json:"package"`
	Version       string `json:"version"`
	Vulnerability string `json:"vulnerability"`
	Source        string `json:"source"`
	Advisory      string `json:"advisory"`
}
type metrics struct {
	Total                    int                       `json:"total"`
	BySeverity               map[findings.Severity]int `json:"by_severity"`
	ByStatus                 map[findings.Status]int   `json:"by_status"`
	Expected                 int                       `json:"expected"`
	ExpectedFound            int                       `json:"expected_found"`
	Recall                   float64                   `json:"recall"`
	Unexpected               int                       `json:"unexpected"`
	UnexpectedUnsupported    int                       `json:"unexpected_unsupported"`
	GapCount                 int                       `json:"gap_count"`
	Gaps                     []findings.Gap            `json:"gaps"`
	AttackPaths              int                       `json:"attack_paths"`
	TacticsWithFindingsCount int                       `json:"tactics_with_findings_count"`
	TacticsWithFindings      []string                  `json:"tactics_with_findings"`
	Missing                  []expectedFinding         `json:"missing"`
}

func loadMirror(t *testing.T, s *store.SQLiteStore) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fixtureRoot, "mirror", "mirror.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m Mirror
	if err = json.Unmarshal(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}), &m); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err = s.ReplaceOSV(ctx, "npm", func(add func(store.Vuln) error) error {
		for _, v := range m.OSV {
			if err := add(v); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveNVDPage(ctx, m.NVD, store.NVDSyncState{}); err != nil {
		t.Fatal(err)
	}
	if err = s.ReplaceKEV(ctx, func(add func(store.KEVEntry) error) error {
		for _, v := range m.KEV {
			if err := add(v); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err = s.ReplaceEPSS(ctx, m.EPSSDate, func(add func(store.EPSSScore) error) error {
		for _, v := range m.EPSS {
			if err := add(v); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
func expected(t *testing.T) []expectedFinding {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fixtureRoot, "juice-shop", "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var entries []expectedFinding
	if err = json.Unmarshal(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}), &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("empty expected set")
	}
	for _, e := range entries {
		if e.Package == "" || e.Version == "" || e.Vulnerability == "" || !strings.HasPrefix(e.Source, "https://") {
			t.Fatalf("invalid expected entry: %+v", e)
		}
	}
	return entries
}
func scan(t *testing.T, s *store.SQLiteStore) ([]byte, metrics) {
	t.Helper()
	target, err := filepath.Abs(filepath.Join(fixtureRoot, "juice-shop"))
	if err != nil {
		t.Fatal(err)
	}
	scan := &orchestrator.Scan{ID: "e2e", Target: target, Scope: "offline Juice Shop fixture", StartedAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), Findings: &findings.Set{}}
	if err = scanrun.Run(context.Background(), scan, s, nil, nil); err != nil {
		t.Fatal(err)
	}
	scan.Target = "juice-shop"
	var report bytes.Buffer
	if err = reporter.WriteJSON(&report, scan); err != nil {
		t.Fatal(err)
	}
	entries := expected(t)
	m := metrics{BySeverity: map[findings.Severity]int{}, ByStatus: map[findings.Status]int{}, Expected: len(entries), Gaps: scan.Findings.Gaps(), AttackPaths: len(scan.Paths), TacticsWithFindings: []string{}, Missing: []expectedFinding{}}
	found := make([]bool, len(entries))
	for _, f := range scan.Findings.All() {
		m.Total++
		m.BySeverity[f.Severity]++
		m.ByStatus[f.Status]++
		match := false
		for i, e := range entries {
			if f.Package != e.Package || f.Version != e.Version {
				continue
			}
			if f.VulnID == e.Vulnerability || contains(f.Aliases, e.Vulnerability) {
				match = true
				found[i] = true
			}
		}
		if !match {
			m.Unexpected++
			if f.Status == findings.Unsupported {
				m.UnexpectedUnsupported++
			}
		}
	}
	for i, ok := range found {
		if ok {
			m.ExpectedFound++
		} else {
			m.Missing = append(m.Missing, entries[i])
		}
	}
	m.Recall = float64(m.ExpectedFound) / float64(m.Expected)
	m.GapCount = len(m.Gaps)
	for _, tactic := range scan.Coverage.Tactics {
		if tactic.Findings > 0 {
			m.TacticsWithFindings = append(m.TacticsWithFindings, tactic.ID)
		}
	}
	m.TacticsWithFindingsCount = len(m.TacticsWithFindings)
	return report.Bytes(), m
}
func contains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
func golden(t *testing.T, name string, data []byte) {
	t.Helper()
	path := filepath.Join(fixtureRoot, "juice-shop", name)
	if os.Getenv("PIM_E2E_UPDATE") == "1" {
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, want) {
		t.Errorf("%s differs from golden; inspect changes and regenerate with PIM_E2E_UPDATE=1", name)
	}
}
func TestJuiceShopOffline(t *testing.T) {
	if os.Getenv("PIM_E2E_DB") != "" {
		t.Skip("full mirror mode")
	}
	s, err := store.Open(filepath.Join(t.TempDir(), "mirror.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	loadMirror(t, s)
	report, m := scan(t, s)
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	t.Logf("metrics: %s", data)
	if m.Recall < 1 {
		t.Errorf("recall %.3f below threshold 1.0", m.Recall)
	}
	golden(t, "metrics.golden.json", data)
	golden(t, "report.golden.json", report)
}
func TestJuiceShopFullMirror(t *testing.T) {
	path := os.Getenv("PIM_E2E_DB")
	if path == "" {
		t.Skip("set PIM_E2E_DB to test a full mirror")
	}
	// Work on a copy because store.Open performs migrations and may write metadata.
	in, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	copyPath := filepath.Join(t.TempDir(), "mirror.db")
	out, err := os.Create(copyPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(out, in)
	closeErr := out.Close()
	if err != nil {
		t.Fatal(err)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	s, err := store.Open(copyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, m := scan(t, s)
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("full mirror metrics:\n%s", data)
}
