package scans

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/store"
)

func finding(id string, sev findings.Severity, priority float64, kev bool, fixed string) findings.Finding {
	f := findings.Finding{ID: id, ComponentID: "dependency:npm:" + id + "@1.0.0", Package: id, Version: "1.0.0", VulnID: "V-" + id,
		Severity: sev, Score: findings.Score{Priority: priority, KEV: kev}, Status: findings.Candidate, Agent: "osint",
		Evidence: []findings.Evidence{{Kind: findings.Advisory, Source: "OSV", Detail: "V-" + id}}}
	if fixed != "" {
		f.Evidence = append(f.Evidence, findings.Evidence{Kind: findings.VersionRange, Source: "OSV", Detail: "SEMVER: introduced 0; fixed " + fixed})
	}
	return f
}

// storeScan records a finished scan of project p as the runner would.
func storeScan(t *testing.T, s *store.SQLiteStore, p store.Project, id string, at time.Time, status store.ScanStatus, fs []findings.Finding, gaps []findings.Gap) {
	t.Helper()
	ctx := context.Background()
	if err := s.SaveProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateScan(ctx, store.ScanRecord{ID: id, ProjectID: p.ID, Target: p.Path, AIMode: "none", CreatedAt: at}); err != nil {
		t.Fatal(err)
	}
	if err := s.StartScan(ctx, id, at); err != nil {
		t.Fatal(err)
	}
	scan := &orchestrator.Scan{ID: id, Target: p.Path, StartedAt: at, Structure: &graph.StructureGraph{}, Findings: &findings.Set{}}
	for _, f := range fs {
		if err := scan.Findings.Add(f); err != nil {
			t.Fatal(err)
		}
	}
	for _, g := range gaps {
		if err := scan.Findings.AddGap(g); err != nil {
			t.Fatal(err)
		}
	}
	record := store.ScanRecord{ID: id, Status: status, FinishedAt: at.Add(1500 * time.Millisecond), Events: []byte(`[]`)}
	if status == store.ScanCompleted {
		record.Result, _ = json.Marshal(scan)
		record.Summary, _ = json.Marshal(summarize(fs, gaps, nil))
	} else {
		record.Error = "cancelled"
	}
	if err := s.FinishScan(ctx, record); err != nil {
		t.Fatal(err)
	}
}

func TestDashboardHistory(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	svc, err := New(Options{Store: s, Execute: newGate().execute, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	app := store.Project{ID: ProjectID("/work/app"), Path: "/work/app", Name: "app", Ecosystem: "npm"}
	other := store.Project{ID: ProjectID("/work/other"), Path: "/work/other", Name: "other", Ecosystem: "Go"}
	day := 24 * time.Hour
	storeScan(t, s, app, "a1", now.Add(-3*day), store.ScanCompleted,
		[]findings.Finding{finding("x", findings.Critical, 95, true, "2.0.0"), finding("y", findings.High, 60, false, "")}, nil)
	storeScan(t, s, app, "a2", now.Add(-2*day), store.ScanFailed, nil, nil)
	storeScan(t, s, other, "o1", now.Add(-1*day), store.ScanCompleted, nil, nil)
	storeScan(t, s, app, "a3", now.Add(-time.Hour), store.ScanCompleted,
		[]findings.Finding{finding("y", findings.High, 60, false, "1.5.0")}, []findings.Gap{{ComponentID: "dependency:npm:z@1", Agent: "osint", Reason: "r"}})

	d, found, err := svc.dashboard(context.Background(), app.ID)
	if err != nil || !found {
		t.Fatalf("dashboard: %v %v", found, err)
	}
	if len(d.History) != 2 || d.History[0].ScanID != "a1" || d.History[1].ScanID != "a3" {
		t.Fatalf("history = %+v", d.History)
	}
	if d.LatestScan.ID != "a3" || d.LatestScan.DurationMS != 1500 || d.FindingsTotal != 1 || d.Project.Ecosystem != "npm" {
		t.Fatalf("latest = %+v, total %d", d.LatestScan, d.FindingsTotal)
	}
	k := d.Kpis
	if !equal(k.Critical.Series, 1, 0) || !equal(k.High.Series, 1, 1) || !equal(k.KEV.Series, 1, 0) || !equal(k.Fixable.Series, 1, 1) || !equal(k.Unassessed.Series, 0, 1) {
		t.Fatalf("kpis = %+v", k)
	}
	if k.Risk.Value != 30 || k.Risk.Previous != k.Risk.Series[0] || !k.Risk.PreviousAt.Equal(now.Add(-3*day)) || k.Risk.Series[0] != 48 {
		t.Fatalf("risk = %+v", k.Risk)
	}
	if len(d.PriorityFindings) != 1 || d.PriorityFindings[0].FixedIn != "1.5.0" || d.TopPath != nil || len(d.Owasp) != 10 || d.Owasp[9].ID != "A10" {
		t.Fatalf("dashboard = %+v", d)
	}
	if len(d.Agents) != 5 || d.Agents[0].Status != "skipped" {
		t.Fatalf("agents = %+v", d.Agents)
	}
	var outcomes []string
	for _, r := range d.RecentScans {
		outcomes = append(outcomes, r.ID+":"+r.Outcome)
	}
	if want := []string{"a3:warnings", "o1:no_findings", "a2:failed", "a1:completed"}; !equalStrings(outcomes, want) {
		t.Fatalf("recent = %v, want %v", outcomes, want)
	}
	for _, m := range d.Mirrors {
		if m.ID != "methodology" && (!m.Stale || m.UpdatedAt != nil) {
			t.Fatalf("empty mirror %+v", m)
		}
	}

	if _, found, err := svc.dashboard(context.Background(), "000000000000"); found || err != nil {
		t.Fatalf("unknown project: %v %v", found, err)
	}
	empty := store.Project{ID: ProjectID("/work/empty"), Path: "/work/empty", Name: "empty"}
	if err := s.SaveProject(context.Background(), empty); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.dashboard(context.Background(), empty.ID); !errors.Is(err, errNoCompleted) {
		t.Fatalf("project without scans: %v", err)
	}
}

func equal(series []float64, want ...float64) bool {
	if len(series) != len(want) {
		return false
	}
	for i := range want {
		if series[i] != want[i] {
			return false
		}
	}
	return true
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestRiskScore(t *testing.T) {
	unsupported := finding("u", findings.Critical, 100, true, "")
	unsupported.Status = findings.Unsupported
	critical := finding("critical", findings.Critical, 96, true, "")
	critical.Status = findings.Supported
	unknown := finding("unknown", findings.Unknown, 30, false, "")
	many := make([]findings.Finding, 61)
	for i := range many {
		many[i] = unknown
	}
	strongUnknown := unknown
	strongUnknown.Status = findings.Supported
	strongUnknown.Score.Priority = 90
	for _, tt := range []struct {
		name string
		in   []findings.Finding
		want float64
	}{
		{"none", nil, 0},
		{"only rejected", []findings.Finding{unsupported}, 0},
		{"candidate", []findings.Finding{finding("a", findings.High, 62.4, false, "")}, 31},
		{"unscored uses severity", []findings.Finding{finding("a", findings.Medium, 0, false, "")}, 23},
		{"real unknowns", many, 21},
		{"unknown cap", []findings.Finding{strongUnknown}, 40},
		{"supported critical kev", []findings.Finding{critical}, 96},
		{"mixed", []findings.Finding{finding("a", findings.High, 60, false, ""), critical, unknown, unsupported}, 96},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := riskScore(tt.in); got != tt.want {
				t.Errorf("riskScore = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestUnknownCounts(t *testing.T) {
	all := []findings.Finding{finding("a", findings.Unknown, 30, false, ""), finding("b", findings.High, 60, false, "")}
	if got := countSeverities(all); got.Unknown != 1 || got.High != 1 {
		t.Fatalf("history counts = %+v", got)
	}
	got := components(all, nil)
	for _, c := range got {
		if c.Name == "a" && c.Counts.Unknown != 1 {
			t.Fatalf("component counts = %+v", c.Counts)
		}
	}
	data, err := json.Marshal(DashboardData{FindingsTotal: len(all), History: []HistoryEntry{{Counts: countSeverities(all)}}, Components: got})
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		FindingsTotal int `json:"findings_total"`
		History       []struct {
			Counts map[string]int `json:"counts"`
		} `json:"history"`
		Components []struct {
			Counts map[string]int `json:"counts"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.FindingsTotal != 2 || decoded.History[0].Counts["unknown"] != 1 || len(decoded.Components) != 2 {
		t.Fatalf("dashboard JSON = %s", data)
	}
	for _, c := range decoded.Components {
		if _, ok := c.Counts["unknown"]; !ok {
			t.Fatalf("missing unknown in component JSON: %s", data)
		}
	}
}

func TestFixedIn(t *testing.T) {
	f := finding("a", findings.High, 1, false, "")
	f.Evidence = append(f.Evidence,
		findings.Evidence{Kind: findings.VersionRange, Detail: "SEMVER: introduced 0; fixed 1.10.0, version 0.9.0; SEMVER: introduced 2.0.0; fixed 1.9.2"},
		findings.Evidence{Kind: findings.Advisory, Detail: "fixed 0.0.1"})
	if got := fixedIn(f); got != "1.9.2" {
		t.Fatalf("fixedIn = %q", got)
	}
	if got := fixedIn(finding("b", findings.Low, 1, false, "")); got != "" {
		t.Fatalf("no fix = %q", got)
	}
	for _, tt := range []struct {
		a, b string
		less bool
	}{{"1.9.2", "1.10.0", true}, {"v2.0.0", "1.0.0", false}, {"1.0.0-beta", "1.0.0-rc", true}, {"1.0", "1.0.1", true}} {
		if got := compareVersions(tt.a, tt.b) < 0; got != tt.less {
			t.Errorf("%s < %s = %v", tt.a, tt.b, got)
		}
	}
}

func TestOwaspCounts(t *testing.T) {
	a := finding("a", findings.High, 1, false, "")
	a.Techniques = []findings.Technique{{Framework: findings.OWASP, ID: "A03:2021"}, {Framework: findings.OWASP, ID: "A03"}, {Framework: findings.OWASP, ID: "A01:2017"}}
	b := finding("b", findings.High, 1, false, "")
	b.Techniques = []findings.Technique{{Framework: findings.CWE, ID: "CWE-287"}}
	got := map[string]int{}
	for _, c := range owaspCounts([]findings.Finding{a, b}) {
		got[c.ID] = c.Count
	}
	if len(got) != 10 || got["A03"] != 1 || got["A01"] != 0 || got["A07"] != 1 {
		t.Fatalf("owasp = %v", got)
	}
}

func TestAgentRuns(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	events := []orchestrator.Event{
		{Time: t0, Agent: "recon", Kind: orchestrator.Started},
		{Time: t0.Add(time.Second), Agent: "recon", Kind: orchestrator.Finished},
		{Time: t0.Add(time.Second), Agent: "verifier", Kind: orchestrator.Started},
		{Time: t0.Add(2 * time.Second), Agent: "verifier", Kind: orchestrator.Finished},
		{Time: t0.Add(2 * time.Second), Agent: "verifier", Kind: orchestrator.Started},
		{Time: t0.Add(4 * time.Second), Agent: "verifier", Kind: orchestrator.Failed},
	}
	data, _ := json.Marshal(events)
	runs := agentRuns(data, &storedScan{Findings: &storedFindings{}})
	byName := map[string]AgentRun{}
	for _, r := range runs {
		byName[r.Agent] = r
	}
	if byName["recon"].Status != "done" || byName["recon"].DurationMS != 1000 || byName["osint"].Status != "skipped" ||
		byName["verifier"].Status != "failed" || byName["verifier"].DurationMS != 3000 {
		t.Fatalf("runs = %+v", runs)
	}
	for _, r := range runs {
		if r.Metrics == nil {
			t.Fatalf("%s has nil metrics", r.Agent)
		}
	}
}
