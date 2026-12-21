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

func TestUsageThroughStoreAndAPI(t *testing.T) {
	const scanID, projectID = "0123456789abcdef0123456789abcdef", "0123456789ab"
	want := &findings.Usage{State: findings.FunctionUsed, Function: "template",
		Locations: []findings.UsageLocation{{File: "src/a.js", Line: 2}, {File: "src/a.js", Line: 10}}, LocationsTotal: 30}
	used := finding("used", findings.High, 80, false, "")
	used.Usage = want

	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	storeScan(t, s, store.Project{ID: projectID, Path: "/p", Name: "p"}, scanID, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		store.ScanCompleted, []findings.Finding{used, finding("plain", findings.Low, 10, false, "")}, nil)
	svc := newService(t, s, newGate().execute)
	get := func(path string, dst any) {
		t.Helper()
		rec := httptest.NewRecorder()
		svc.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", path, rec.Code, rec.Body)
		}
		if n := strings.Count(rec.Body.String(), `"usage"`); n != 1 {
			t.Fatalf("%s mentions usage %d times: %s", path, n, rec.Body)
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
			if f.ID == "used" && !reflect.DeepEqual(f.Usage, want) || f.ID == "plain" && f.Usage != nil {
				t.Errorf("%s: %s usage = %+v", path, f.ID, f.Usage)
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

// A scan saved before usage existed must rebuild to the very same bytes.
func TestStoredScanWithoutUsage(t *testing.T) {
	const old = `{"id":"s","target":"/t","scope":"x","started_at":"2026-01-02T03:04:05Z","structure":null,"findings":{"findings":[` +
		`{"id":"a","component_id":"dependency:npm:b@1","vuln_id":"V","severity":"high","score":{"cvss":7.5},` +
		`"evidence":[{"kind":"advisory","source":"OSV","detail":"V","location":""}],"status":"supported","agent":"osint"}]}}`
	stored, err := decodeStored([]byte(old))
	if err != nil {
		t.Fatal(err)
	}
	scan, err := stored.scan()
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(scan)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != old {
		t.Fatalf("round trip:\n got %s\nwant %s", got, old)
	}
}

type fixedSources struct{}

func (fixedSources) NVD(string) (store.NVDRecord, bool, error) {
	score := 7.5
	return store.NVDRecord{CVSS3Score: &score}, true, nil
}
func (fixedSources) EPSS(string) (store.EPSSScore, bool, error) {
	return store.EPSSScore{Score: 0.5}, true, nil
}
func (fixedSources) KEV(string) (store.KEVEntry, bool, error) { return store.KEVEntry{}, false, nil }

func TestPriorityIgnoresUsage(t *testing.T) {
	prioritized := func(u *findings.Usage) findings.Finding {
		t.Helper()
		f := finding("a", findings.Unknown, 0, false, "")
		f.VulnID, f.Usage = "CVE-2024-1234", u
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
	at := []findings.UsageLocation{{File: "a.js", Line: 1}}
	for _, u := range []findings.Usage{
		{State: findings.FunctionUsed, Function: "f", Locations: at},
		{State: findings.PackageUsed, Locations: at},
		{State: findings.ViaDependency, Via: "v", Locations: at},
		{State: findings.NotFound},
		{State: findings.UsageUnknown, Reason: "parse_error"},
	} {
		got := prioritized(&u)
		if got.Score != base.Score || got.Severity != base.Severity {
			t.Errorf("%s: %+v %s, want %+v %s", u.State, got.Score, got.Severity, base.Score, base.Severity)
		}
		if a, b := riskScore([]findings.Finding{got}), riskScore([]findings.Finding{base}); a != b {
			t.Errorf("%s: risk %v, want %v", u.State, a, b)
		}
	}
}
