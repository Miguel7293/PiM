package scans

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/agents/prioritize"
	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/store"
)

func TestValidationThroughStoreAndAPI(t *testing.T) {
	const scanID, projectID = "0123456789abcdef0123456789abcdef", "0123456789ab"
	at := time.Date(2026, 1, 3, 4, 5, 6, 0, time.UTC)
	want := &findings.Validation{Result: findings.Inconclusive, Reason: "timeout", Check: "ghsa-aaaa-bbbb-cccc",
		ImageDigest: "sha256:" + strings.Repeat("0a", 32), AuthorizedBy: "ana", At: &at, Detail: "control 200, check 504"}
	checked := finding("checked", findings.High, 80, false, "")
	checked.Validation = want

	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	storeScan(t, s, store.Project{ID: projectID, Path: "/p", Name: "p"}, scanID, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		store.ScanCompleted, []findings.Finding{checked, finding("plain", findings.Low, 10, false, "")}, nil)
	svc := newService(t, s, newGate().execute)
	get := func(path string, dst any) {
		t.Helper()
		rec := httptest.NewRecorder()
		svc.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", path, rec.Code, rec.Body)
		}
		if n := strings.Count(rec.Body.String(), `"validation"`); n != 1 {
			t.Fatalf("%s mentions validation %d times: %s", path, n, rec.Body)
		}
		if err := json.Unmarshal(rec.Body.Bytes(), dst); err != nil {
			t.Fatal(err)
		}
	}
	check := func(path string, fs []findings.Finding) {
		t.Helper()
		if len(fs) != 2 {
			t.Fatalf("%s: %d findings", path, len(fs))
		}
		for _, f := range fs {
			if f.ID == "checked" && !reflect.DeepEqual(f.Validation, want) || f.ID == "plain" && f.Validation != nil {
				t.Errorf("%s: %s validation = %+v", path, f.ID, f.Validation)
			}
		}
	}

	var result storedScan
	get("/api/scans/"+scanID+"/result", &result)
	check("result", result.Findings.Findings)

	// The report rebuilds the scan from its stored JSON.
	var report storedFindings
	get("/api/scans/"+scanID+"/report?format=json", &report)
	check("report", report.Findings)

	var dash struct {
		Findings []findings.Finding `json:"priority_findings"`
	}
	get("/api/projects/"+projectID+"/dashboard", &dash)
	check("dashboard", dash.Findings)
}

func TestPriorityIgnoresValidation(t *testing.T) {
	prioritized := func(v *findings.Validation) findings.Finding {
		t.Helper()
		f := finding("a", findings.Unknown, 0, false, "")
		f.VulnID, f.Validation = "CVE-2024-1234", v
		scan := &orchestrator.Scan{Findings: &findings.Set{}}
		if err := scan.Findings.Add(f); err != nil {
			t.Fatal(err)
		}
		if err := prioritize.New(fixedSources{}).Run(context.Background(), scan); err != nil {
			t.Fatal(err)
		}
		return scan.Findings.All()[0]
	}
	base := prioritized(nil)
	if base.Score.Priority == 0 {
		t.Fatal("finding was not prioritized")
	}
	for _, result := range []findings.ValidationResult{findings.Confirmed, findings.Refuted, findings.Inconclusive} {
		got := prioritized(&findings.Validation{Result: result, Reason: "code"})
		if got.Score != base.Score || got.Severity != base.Severity || got.Status != base.Status {
			t.Errorf("%s: %+v %s %s, want %+v %s %s", result, got.Score, got.Severity, got.Status, base.Score, base.Severity, base.Status)
		}
		if a, b := riskScore([]findings.Finding{got}), riskScore([]findings.Finding{base}); a != b {
			t.Errorf("%s: risk %v, want %v", result, a, b)
		}
	}
}
