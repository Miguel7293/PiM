package reporter_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/api/scans"
	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/store"
)

// A result is saved after its scan has finished, and the next report has it.
func TestReportHasResultSavedLater(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(filepath.Join(t.TempDir(), "pim.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	const id, project = "0123456789abcdef0123456789abcdef", "0123456789ab"
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	scan := &orchestrator.Scan{ID: id, Target: "/p", StartedAt: at, Findings: &findings.Set{}}
	err = scan.Findings.Add(findings.Finding{ID: "a", ComponentID: "dependency:npm:x@1.0.0", Package: "x", Version: "1.0.0",
		VulnID: "GHSA-aaaa-bbbb-cccc", Severity: findings.High, Status: findings.Candidate, Agent: "osint",
		Evidence: []findings.Evidence{{Kind: findings.Manifest}}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := json.Marshal(scan)
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{
		s.SaveProject(ctx, store.Project{ID: project, Path: "/p", Name: "p", CreatedAt: at}),
		s.CreateScan(ctx, store.ScanRecord{ID: id, ProjectID: project, Target: "/p", AIMode: "none", CreatedAt: at}),
		s.StartScan(ctx, id, at),
		s.FinishScan(ctx, store.ScanRecord{ID: id, Status: store.ScanCompleted, FinishedAt: at, Result: result, Summary: []byte(`{}`), Events: []byte(`[]`)}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	svc, err := scans.New(scans.Options{Store: s})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	report := func(format string) string {
		t.Helper()
		rec := httptest.NewRecorder()
		svc.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/scans/"+id+"/report?format="+format, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", format, rec.Code, rec.Body)
		}
		return rec.Body.String()
	}

	wants := map[string]string{"md": "No concluyente", "html": "No concluyente", "json": `"reason": "time_limit"`}
	for format, want := range wants {
		if strings.Contains(report(format), want) {
			t.Errorf("%s: has %q before it is saved", format, want)
		}
	}
	if _, err := s.SaveValidation(ctx, id, "a", findings.Validation{Result: findings.Inconclusive, Reason: "time_limit"}); err != nil {
		t.Fatal(err)
	}
	for format, want := range wants {
		if !strings.Contains(report(format), want) {
			t.Errorf("%s: no %q after it is saved", format, want)
		}
	}
}
