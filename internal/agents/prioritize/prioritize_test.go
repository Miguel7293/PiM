package prioritize

import (
	"context"
	"errors"
	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/store"
	"path/filepath"
	"reflect"
	"testing"
)

func ptr(v float64) *float64 { return &v }
func TestPriority(t *testing.T) {
	for _, tc := range []struct {
		cvss *float64
		epss float64
		kev  bool
		want float64
	}{
		{nil, 0, false, 30}, {ptr(0), 0, false, 0}, {ptr(10), 1, false, 100}, {ptr(10), 0, false, 60}, {ptr(0), 1, false, 40}, {ptr(3.3), 0.123, false, 24.7}, {nil, 0, true, 95}, {ptr(10), 1, true, 100},
	} {
		if got := priority(tc.cvss, tc.epss, tc.kev); got != tc.want {
			t.Errorf("priority(%v,%v,%v)=%v want %v", tc.cvss, tc.epss, tc.kev, got, tc.want)
		}
	}
}

type fake struct {
	n    store.NVDRecord
	e    store.EPSSScore
	k    store.KEVEntry
	fail string
}

func (f fake) NVD(string) (store.NVDRecord, bool, error) {
	if f.fail == "nvd" {
		return f.n, false, errors.New("broken")
	}
	return f.n, true, nil
}
func (f fake) EPSS(string) (store.EPSSScore, bool, error) {
	if f.fail == "epss" {
		return f.e, false, errors.New("broken")
	}
	return f.e, true, nil
}
func (f fake) KEV(string) (store.KEVEntry, bool, error) {
	if f.fail == "kev" {
		return f.k, false, errors.New("broken")
	}
	return f.k, true, nil
}
func scanWith(t *testing.T, vuln string, aliases ...string) *orchestrator.Scan {
	t.Helper()
	s := &orchestrator.Scan{Findings: &findings.Set{}}
	if err := s.Findings.Add(findings.Finding{ComponentID: "pkg", VulnID: vuln, Aliases: aliases, Severity: findings.Unknown, Status: findings.Candidate, Agent: "osint", Evidence: []findings.Evidence{{Kind: findings.Advisory, Source: "OSV"}}}); err != nil {
		t.Fatal(err)
	}
	return s
}
func TestEnrich(t *testing.T) {
	src := fake{n: store.NVDRecord{CVSS3Score: ptr(9.8), CVSS3Vector: "CVSS:3.1/test", CVSS4Score: ptr(1), CWEIDs: []string{"CWE-79"}}, e: store.EPSSScore{Score: 0.7, ScoreDate: "2026-01-01"}, k: store.KEVEntry{DateAdded: "2025-01-01", KnownRansomware: true}}
	s := scanWith(t, "OSV-1", "CVE-2025-1234")
	if err := New(src).Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	f := s.Findings.All()[0]
	if f.Severity != findings.Critical || f.Score.CVSS != 9.8 || f.Score.CVSSVector != "CVSS:3.1/test" || f.Score.EPSS != 0.7 || !f.Score.KEV || f.Score.Priority != 95 {
		t.Fatalf("%+v", f)
	}
	if len(f.Techniques) != 2 || f.Techniques[0].ID != "CWE-79" || f.Techniques[0].Name == "" || len(f.Evidence) != 4 {
		t.Fatalf("%+v", f)
	}
	s = scanWith(t, "OSV-1")
	before := s.Findings.All()
	if err := New(src).Run(context.Background(), s); err != nil || !reflect.DeepEqual(before, s.Findings.All()) {
		t.Fatal(err)
	}
	for _, name := range []string{"nvd", "epss", "kev"} {
		src.fail = name
		if err := New(src).Run(context.Background(), scanWith(t, "CVE-2025-1234")); err == nil {
			t.Errorf("%s error ignored", name)
		}
	}
}
func TestSQLite(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.SaveNVDPage(ctx, []store.NVDRecord{{CVEID: "CVE-2025-1234", CVSS4Score: ptr(8), CVSS4Vector: "v4", CWEIDs: []string{"CWE-79", "CWE-89", "CWE-999999"}}}, store.NVDSyncState{}); err != nil {
		t.Fatal(err)
	}
	if err = db.ReplaceEPSS(ctx, "2026-01-01", func(emit func(store.EPSSScore) error) error {
		return emit(store.EPSSScore{CVEID: "CVE-2025-1234", Score: 0.5})
	}); err != nil {
		t.Fatal(err)
	}
	if err = db.ReplaceKEV(ctx, func(emit func(store.KEVEntry) error) error { return emit(store.KEVEntry{CVEID: "CVE-2025-1234"}) }); err != nil {
		t.Fatal(err)
	}
	s := scanWith(t, "CVE-2025-1234")
	if err = New(db).Run(ctx, s); err != nil {
		t.Fatal(err)
	}
	f := s.Findings.All()[0]
	if f.Severity != findings.High || f.Score.CVSSVector != "v4" || f.Score.Priority != 95 {
		t.Fatalf("%+v", f)
	}
	var owasp []findings.Technique
	for _, technique := range f.Techniques {
		if technique.Framework == findings.OWASP {
			owasp = append(owasp, technique)
		}
	}
	if want := []findings.Technique{{Framework: findings.OWASP, ID: "A03", Name: "Injection"}}; !reflect.DeepEqual(owasp, want) {
		t.Fatalf("OWASP techniques = %+v, want %+v", owasp, want)
	}
}

func TestOWASPMapping(t *testing.T) {
	for _, tc := range []struct {
		name string
		cwes []string
		want []findings.Technique
	}{
		{"shared category", []string{"CWE-79", "CWE-89"}, []findings.Technique{{Framework: findings.OWASP, ID: "A03", Name: "Injection"}}},
		{"unmapped", []string{"CWE-999999"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := scanWith(t, "CVE-2025-1234")
			agent := New(fake{n: store.NVDRecord{CWEIDs: tc.cwes}})
			for i := 0; i < 2; i++ {
				if err := agent.Run(context.Background(), s); err != nil {
					t.Fatal(err)
				}
			}
			var got []findings.Technique
			for _, technique := range s.Findings.All()[0].Techniques {
				if technique.Framework == findings.OWASP {
					got = append(got, technique)
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("OWASP techniques = %+v, want %+v", got, tc.want)
			}
		})
	}
}
