package scans

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/methodology"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/store"
)

// The types below are the dashboard contract of web/src/api/dashboard.ts;
// keep the two in step.

// SeverityCounts includes unknown severities in history and component counts.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

type DashboardProject struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type ScanRef struct {
	ID         string    `json:"id"`
	StartedAt  time.Time `json:"started_at"`
	DurationMS int64     `json:"duration_ms"`
}

type KpiSeries struct {
	Value  float64   `json:"value"`
	Series []float64 `json:"series"`
}

type RiskKpi struct {
	KpiSeries
	Previous   float64   `json:"previous"`
	PreviousAt time.Time `json:"previous_at"`
}

type DashboardKpis struct {
	Risk       RiskKpi   `json:"risk"`
	Critical   KpiSeries `json:"critical"`
	High       KpiSeries `json:"high"`
	KEV        KpiSeries `json:"kev"`
	Fixable    KpiSeries `json:"fixable"`
	Unassessed KpiSeries `json:"unassessed"`
}

type HistoryEntry struct {
	ScanID    string         `json:"scan_id"`
	StartedAt time.Time      `json:"started_at"`
	Counts    SeverityCounts `json:"counts"`
}

type RiskPoint struct {
	FindingID string            `json:"finding_id"`
	Package   string            `json:"package"`
	Version   string            `json:"version"`
	VulnID    string            `json:"vuln_id"`
	Severity  findings.Severity `json:"severity"`
	CVSS      float64           `json:"cvss"`
	EPSS      float64           `json:"epss"`
	KEV       bool              `json:"kev"`
	Priority  float64           `json:"priority"`
}

type PriorityFinding struct {
	findings.Finding
	FixedIn string `json:"fixed_in,omitempty"`
}

type PathFinding struct {
	ID       string            `json:"id"`
	Package  string            `json:"package"`
	Version  string            `json:"version"`
	VulnID   string            `json:"vuln_id"`
	Severity findings.Severity `json:"severity"`
}

type TopPath struct {
	graph.AttackPath
	Findings []PathFinding `json:"findings"`
}

type OwaspCount struct {
	ID    string `json:"id"`
	Count int    `json:"count"`
}

type ComponentImpact struct {
	ComponentID string         `json:"component_id"`
	Name        string         `json:"name"`
	Version     string         `json:"version"`
	Direct      bool           `json:"direct"`
	Counts      SeverityCounts `json:"counts"`
}

type AgentRun struct {
	Agent      string         `json:"agent"`
	Status     string         `json:"status"`
	DurationMS int64          `json:"duration_ms"`
	Metrics    map[string]int `json:"metrics"`
}

type MirrorStatus struct {
	ID        string     `json:"id"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	Version   string     `json:"version,omitempty"`
	Stale     bool       `json:"stale"`
}

type RecentScan struct {
	ID         string         `json:"id"`
	Project    string         `json:"project"`
	Ecosystem  string         `json:"ecosystem"`
	StartedAt  time.Time      `json:"started_at"`
	AIMode     string         `json:"ai_mode"`
	AIProvider string         `json:"ai_provider,omitempty"`
	Counts     SeverityCounts `json:"counts"`
	Outcome    string         `json:"outcome"`
}

type DashboardData struct {
	GeneratedAt      time.Time                     `json:"generated_at"`
	Project          DashboardProject              `json:"project"`
	LatestScan       ScanRef                       `json:"latest_scan"`
	Kpis             DashboardKpis                 `json:"kpis"`
	History          []HistoryEntry                `json:"history"`
	RiskPoints       []RiskPoint                   `json:"risk_points"`
	PriorityFindings []PriorityFinding             `json:"priority_findings"`
	FindingsTotal    int                           `json:"findings_total"`
	TopPath          *TopPath                      `json:"top_path"`
	PathsTotal       int                           `json:"paths_total"`
	Coverage         []orchestrator.TacticCoverage `json:"coverage"`
	Owasp            []OwaspCount                  `json:"owasp"`
	Components       []ComponentImpact             `json:"components"`
	Agents           []AgentRun                    `json:"agents"`
	Mirrors          []MirrorStatus                `json:"mirrors"`
	RecentScans      []RecentScan                  `json:"recent_scans"`
}

const (
	historyLimit     = 30
	recentLimit      = 10
	priorityLimit    = 7
	componentLimit   = 6
	mirrorStaleAfter = 7 * 24 * time.Hour
)

// pipelineAgents lists the agents of a scan in the order they run.
var pipelineAgents = []string{"recon", "osint", "prioritize", "attackgraph", "verifier"}

var errNoCompleted = errors.New("the project has no completed scans")

// dashboard builds the dashboard of project id from its completed scans.
func (s *Service) dashboard(ctx context.Context, id string) (*DashboardData, bool, error) {
	project, ok, err := s.store.Project(ctx, id)
	if err != nil || !ok {
		return nil, ok, err
	}
	records, err := s.store.Scans(ctx, store.ScanQuery{ProjectID: id, Status: store.ScanCompleted, Limit: historyLimit, WithResult: true})
	if err != nil {
		return nil, true, err
	}
	if len(records) == 0 {
		return nil, true, errNoCompleted
	}
	slices.Reverse(records) // oldest first
	scans := make([]*storedScan, len(records))
	for i, r := range records {
		if scans[i], err = decodeStored(r.Result); err != nil {
			return nil, true, err
		}
	}
	latestRecord, latest := records[len(records)-1], scans[len(scans)-1]
	all := latest.Findings.Findings

	d := &DashboardData{
		GeneratedAt:   s.now(),
		Project:       DashboardProject{ID: project.ID, Name: project.Name, Ecosystem: project.Ecosystem},
		LatestScan:    ScanRef{ID: latestRecord.ID, StartedAt: startedAt(latestRecord), DurationMS: duration(latestRecord)},
		FindingsTotal: len(all),
		PathsTotal:    len(latest.Paths),
		Coverage:      []orchestrator.TacticCoverage{},
	}
	if latest.Coverage != nil {
		d.Coverage = append(d.Coverage, latest.Coverage.Tactics...)
	}

	var risk, critical, high, kev, fixable, unassessed []float64
	for i, sc := range scans {
		counts := countSeverities(sc.Findings.Findings)
		d.History = append(d.History, HistoryEntry{ScanID: records[i].ID, StartedAt: startedAt(records[i]), Counts: counts})
		risk = append(risk, riskScore(sc.Findings.Findings))
		critical = append(critical, float64(counts.Critical))
		high = append(high, float64(counts.High))
		kev = append(kev, float64(countKEV(sc.Findings.Findings)))
		fixable = append(fixable, float64(countFixable(sc.Findings.Findings)))
		unassessed = append(unassessed, float64(countUnassessed(sc.Findings.Gaps)))
	}
	previous := len(scans) - 1
	if previous > 0 {
		previous--
	}
	d.Kpis = DashboardKpis{
		Risk:       RiskKpi{KpiSeries: kpi(risk), Previous: risk[previous], PreviousAt: d.History[previous].StartedAt},
		Critical:   kpi(critical),
		High:       kpi(high),
		KEV:        kpi(kev),
		Fixable:    kpi(fixable),
		Unassessed: kpi(unassessed),
	}

	d.RiskPoints = riskPoints(all)
	d.PriorityFindings = priorityFindings(all)
	d.TopPath = topPath(latest.Paths, all)
	d.Owasp = owaspCounts(all)
	d.Components = components(all, latest.Structure)
	d.Agents = agentRuns(latestRecord.Events, latest)
	if d.Mirrors, err = s.mirrors(ctx); err != nil {
		return nil, true, err
	}
	if d.RecentScans, err = s.recentScans(ctx); err != nil {
		return nil, true, err
	}
	return d, true, nil
}

func kpi(series []float64) KpiSeries {
	return KpiSeries{Value: series[len(series)-1], Series: series}
}

func startedAt(r store.ScanRecord) time.Time {
	if r.StartedAt.IsZero() {
		return r.CreatedAt
	}
	return r.StartedAt
}

func duration(r store.ScanRecord) int64 {
	if r.StartedAt.IsZero() || r.FinishedAt.IsZero() {
		return 0
	}
	return r.FinishedAt.Sub(r.StartedAt).Milliseconds()
}

func countSeverities(all []findings.Finding) SeverityCounts {
	var c SeverityCounts
	for _, f := range all {
		c = addCount(c, f.Severity)
	}
	return c
}

func countKEV(all []findings.Finding) int {
	n := 0
	for _, f := range all {
		if f.Score.KEV {
			n++
		}
	}
	return n
}

func countFixable(all []findings.Finding) int {
	n := 0
	for _, f := range all {
		if fixedIn(f) != "" {
			n++
		}
	}
	return n
}

func countUnassessed(gaps []findings.Gap) int {
	seen := map[string]bool{}
	for _, g := range gaps {
		seen[g.ComponentID] = true
	}
	return len(seen)
}

// severityPriority stands in for findings the prioritize agent did not score.
var severityPriority = map[findings.Severity]float64{findings.Critical: 90, findings.High: 70, findings.Medium: 45, findings.Low: 20}

func priorityOf(f findings.Finding) float64 {
	if f.Score.Priority > 0 {
		return f.Score.Priority
	}
	return severityPriority[f.Severity]
}

// riskScore starts with the highest confidence-weighted priority (supported 1,
// candidate 0.5), then compounds 5% of the remaining gap in proportion to
// priority for at most ten more findings. Unsupported findings do not count.
// When all contributing findings have unknown severity, the score is capped at 40.
func riskScore(all []findings.Finding) float64 {
	type contribution struct {
		priority float64
		unknown  bool
	}
	var contributions []contribution
	for _, f := range all {
		if f.Status == findings.Unsupported {
			continue
		}
		weight := 1.0
		if f.Status == findings.Candidate {
			weight = 0.5
		}
		p := math.Min(100, math.Max(0, priorityOf(f))) * weight
		if p > 0 {
			contributions = append(contributions, contribution{p, f.Severity == findings.Unknown})
		}
	}
	if len(contributions) == 0 {
		return 0
	}
	sort.Slice(contributions, func(i, j int) bool { return contributions[i].priority > contributions[j].priority })
	if len(contributions) > 11 {
		contributions = contributions[:11]
	}
	risk := contributions[0].priority
	allUnknown := contributions[0].unknown
	for _, c := range contributions[1:] {
		risk += (100 - risk) * c.priority / 100 * 0.05
		allUnknown = allUnknown && c.unknown
	}
	if allUnknown {
		risk = math.Min(risk, 40)
	}
	return math.Round(risk)
}

func riskPoints(all []findings.Finding) []RiskPoint {
	points := make([]RiskPoint, 0, len(all))
	for _, f := range all {
		points = append(points, RiskPoint{FindingID: f.ID, Package: f.Package, Version: f.Version, VulnID: f.VulnID, Severity: f.Severity,
			CVSS: f.Score.CVSS, EPSS: f.Score.EPSS, KEV: f.Score.KEV, Priority: f.Score.Priority})
	}
	return points
}

var severityWeight = map[findings.Severity]int{findings.Critical: 1000, findings.High: 100, findings.Medium: 10, findings.Low: 1}

// priorityFindings lists by severity first, then priority within a severity.
func priorityFindings(all []findings.Finding) []PriorityFinding {
	sorted := slices.Clone(all)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if severityWeight[a.Severity] != severityWeight[b.Severity] {
			return severityWeight[a.Severity] > severityWeight[b.Severity]
		}
		if priorityOf(a) != priorityOf(b) {
			return priorityOf(a) > priorityOf(b)
		}
		return a.ID < b.ID
	})
	if len(sorted) > priorityLimit {
		sorted = sorted[:priorityLimit]
	}
	result := make([]PriorityFinding, 0, len(sorted))
	for _, f := range sorted {
		result = append(result, PriorityFinding{Finding: f, FixedIn: fixedIn(f)})
	}
	return result
}

// fixedPattern reads the "fixed" events that the osint agent writes into its
// version_range evidence, e.g. "SEMVER: introduced 0; fixed 1.2.3".
var fixedPattern = regexp.MustCompile(`\bfixed ([^\s,;]+)`)

// fixedIn returns the lowest fixed version cited by f's evidence, or "".
func fixedIn(f findings.Finding) string {
	lowest := ""
	for _, e := range f.Evidence {
		if e.Kind != findings.VersionRange {
			continue
		}
		for _, m := range fixedPattern.FindAllStringSubmatch(e.Detail, -1) {
			if lowest == "" || compareVersions(m[1], lowest) < 0 {
				lowest = m[1]
			}
		}
	}
	return lowest
}

// compareVersions orders dotted versions numerically where it can; it only
// has to pick the lowest of a few fixed versions for display.
func compareVersions(a, b string) int {
	pa := strings.FieldsFunc(strings.TrimPrefix(a, "v"), func(r rune) bool { return r == '.' || r == '-' || r == '+' })
	pb := strings.FieldsFunc(strings.TrimPrefix(b, "v"), func(r rune) bool { return r == '.' || r == '-' || r == '+' })
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, errX := strconv.Atoi(pa[i])
		y, errY := strconv.Atoi(pb[i])
		switch {
		case errX == nil && errY == nil && x != y:
			return x - y
		case (errX != nil || errY != nil) && pa[i] != pb[i]:
			return strings.Compare(pa[i], pb[i])
		}
	}
	return len(pa) - len(pb)
}

func topPath(paths []graph.AttackPath, all []findings.Finding) *TopPath {
	if len(paths) == 0 {
		return nil
	}
	byID := map[string]findings.Finding{}
	for _, f := range all {
		byID[f.ID] = f
	}
	top := &TopPath{AttackPath: paths[0], Findings: []PathFinding{}}
	seen := map[string]bool{}
	for _, step := range top.Steps {
		id := step.Attrs["finding"]
		f, ok := byID[id]
		if !ok || seen[id] {
			continue
		}
		seen[id] = true
		top.Findings = append(top.Findings, PathFinding{ID: f.ID, Package: f.Package, Version: f.Version, VulnID: f.VulnID, Severity: f.Severity})
	}
	return top
}

// owaspCounts counts findings per OWASP Top 10 (2021) category, from OWASP
// techniques and from the categories of their CWEs. Rejected findings do not count.
func owaspCounts(all []findings.Finding) []OwaspCount {
	counts := map[string]int{}
	for _, f := range all {
		if f.Status == findings.Unsupported {
			continue
		}
		seen := map[string]bool{}
		for _, t := range f.Techniques {
			switch t.Framework {
			case findings.OWASP:
				id, year, _ := strings.Cut(t.ID, ":")
				if year == "" || year == "2021" {
					seen[id] = true
				}
			case findings.CWE:
				for _, c := range methodology.OWASPForCWE(t.ID) {
					if c.Year == "2021" {
						seen[c.ID] = true
					}
				}
			}
		}
		for id := range seen {
			counts[id]++
		}
	}
	result := make([]OwaspCount, 0, 10)
	for i := 1; i <= 10; i++ {
		id := "A" + strconv.Itoa(100 + i)[1:]
		result = append(result, OwaspCount{ID: id, Count: counts[id]})
	}
	return result
}

func components(all []findings.Finding, structure *storedGraph) []ComponentImpact {
	direct := map[string]bool{}
	if structure != nil {
		for _, e := range structure.Edges {
			if e.Kind == graph.DependsOn && strings.HasPrefix(e.From, "component:") {
				direct[e.To] = true
			}
		}
	}
	byComponent := map[string]*ComponentImpact{}
	var order []string
	for _, f := range all {
		c, ok := byComponent[f.ComponentID]
		if !ok {
			c = &ComponentImpact{ComponentID: f.ComponentID, Name: f.Package, Version: f.Version, Direct: direct[f.ComponentID]}
			byComponent[f.ComponentID] = c
			order = append(order, f.ComponentID)
		}
		c.Counts = addCount(c.Counts, f.Severity)
	}
	result := make([]ComponentImpact, 0, len(order))
	for _, id := range order {
		result = append(result, *byComponent[id])
	}
	sort.SliceStable(result, func(i, j int) bool {
		a, b := weighted(result[i].Counts), weighted(result[j].Counts)
		if a != b {
			return a > b
		}
		return result[i].ComponentID < result[j].ComponentID
	})
	if len(result) > componentLimit {
		result = result[:componentLimit]
	}
	return result
}

func addCount(c SeverityCounts, s findings.Severity) SeverityCounts {
	switch s {
	case findings.Critical:
		c.Critical++
	case findings.High:
		c.High++
	case findings.Medium:
		c.Medium++
	case findings.Low:
		c.Low++
	case findings.Unknown:
		c.Unknown++
	}
	return c
}

func weighted(c SeverityCounts) int {
	return c.Critical*1000 + c.High*100 + c.Medium*10 + c.Low
}

// agentRuns derives each agent's status and time from the scan's events.
// Agents that never started are skipped; an agent that ran several rounds
// adds up its time.
func agentRuns(eventsJSON []byte, sc *storedScan) []AgentRun {
	var events []orchestrator.Event
	if len(eventsJSON) > 0 {
		// Unreadable events only leave the agents without times.
		_ = json.Unmarshal(eventsJSON, &events)
	}
	runs := map[string]*AgentRun{}
	order := slices.Clone(pipelineAgents)
	for _, name := range pipelineAgents {
		runs[name] = &AgentRun{Agent: name, Status: "skipped", Metrics: map[string]int{}}
	}
	started := map[string]time.Time{}
	for _, e := range events {
		run, ok := runs[e.Agent]
		if !ok {
			run = &AgentRun{Agent: e.Agent, Status: "skipped", Metrics: map[string]int{}}
			runs[e.Agent] = run
			order = append(order, e.Agent)
		}
		switch e.Kind {
		case orchestrator.Started:
			started[e.Agent] = e.Time
			if run.Status == "skipped" {
				run.Status = "done"
			}
		case orchestrator.Finished, orchestrator.Failed:
			if t, ok := started[e.Agent]; ok {
				run.DurationMS += e.Time.Sub(t).Milliseconds()
				delete(started, e.Agent)
			}
			if e.Kind == orchestrator.Failed {
				run.Status = "failed"
			}
		}
	}
	fillMetrics(runs, sc)
	result := make([]AgentRun, 0, len(order))
	for _, name := range order {
		result = append(result, *runs[name])
	}
	return result
}

// fillMetrics sets the numbers each agent's summary line shows.
func fillMetrics(runs map[string]*AgentRun, sc *storedScan) {
	recon := runs["recon"].Metrics
	recon["dependencies"], recon["entrypoints"] = 0, 0
	if sc.Structure != nil {
		for _, n := range sc.Structure.Nodes {
			switch n.Kind {
			case graph.Dependency:
				recon["dependencies"]++
			case graph.Entrypoint:
				recon["entrypoints"]++
			}
		}
	}
	osint := runs["osint"].Metrics
	osint["matches"], osint["unassessed"] = 0, 0
	for _, f := range sc.Findings.Findings {
		if f.Agent == "osint" {
			osint["matches"]++
		}
	}
	unassessed := map[string]bool{}
	for _, g := range sc.Findings.Gaps {
		if g.Agent == "osint" {
			unassessed[g.ComponentID] = true
		}
	}
	osint["unassessed"] = len(unassessed)
	techniques := map[string]bool{}
	if sc.Attack != nil {
		for _, e := range sc.Attack.Edges {
			if t := e.Attrs["technique"]; t != "" {
				techniques[t] = true
			}
		}
	}
	runs["attackgraph"].Metrics["paths"] = len(sc.Paths)
	runs["attackgraph"].Metrics["techniques"] = len(techniques)
	verifier := runs["verifier"].Metrics
	verifier["supported"], verifier["unsupported"] = 0, 0
	for _, f := range sc.Findings.Findings {
		switch f.Status {
		case findings.Supported:
			verifier["supported"]++
		case findings.Unsupported:
			verifier["unsupported"]++
		}
	}
}

func (s *Service) mirrors(ctx context.Context) ([]MirrorStatus, error) {
	updates, err := s.store.MirrorUpdates(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now()
	result := make([]MirrorStatus, 0, 5)
	for _, id := range []string{"osv", "nvd", "kev", "epss"} {
		m := MirrorStatus{ID: id, Stale: true}
		if t, ok := updates[id]; ok {
			m.UpdatedAt = &t
			m.Stale = now.Sub(t) > mirrorStaleAfter
		}
		result = append(result, m)
	}
	// Same layout as the UI shows it: "v20.1 · 3.9 · 5.0" (ATT&CK, CAPEC, CWE).
	var versions []string
	sources := methodology.Sources()
	slices.Reverse(sources)
	for _, src := range sources {
		if strings.HasPrefix(src.Name, "ATT&CK") {
			versions = append(versions, "v"+src.Version)
		} else {
			versions = append(versions, src.Version)
		}
	}
	return append(result, MirrorStatus{ID: "methodology", Version: strings.Join(versions, " · ")}), nil
}

// recentScans lists the latest finished scans of every project.
func (s *Service) recentScans(ctx context.Context) ([]RecentScan, error) {
	projects, err := s.store.Projects(ctx)
	if err != nil {
		return nil, err
	}
	byID := map[string]store.Project{}
	for _, p := range projects {
		byID[p.ID] = p
	}
	result := []RecentScan{}
	for _, status := range []store.ScanStatus{store.ScanCompleted, store.ScanFailed} {
		records, err := s.store.Scans(ctx, store.ScanQuery{Status: status, Limit: recentLimit})
		if err != nil {
			return nil, err
		}
		for _, r := range records {
			var sum Summary
			if len(r.Summary) > 0 {
				// A missing summary only shows the scan with zero counts.
				_ = json.Unmarshal(r.Summary, &sum)
			}
			p := byID[r.ProjectID]
			result = append(result, RecentScan{ID: r.ID, Project: p.Name, Ecosystem: p.Ecosystem, StartedAt: startedAt(r),
				AIMode: r.AIMode, AIProvider: r.AIProvider, Counts: sum.Counts, Outcome: outcome(r, sum)})
		}
	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].StartedAt.After(result[j].StartedAt) })
	if len(result) > recentLimit {
		result = result[:recentLimit]
	}
	return result, nil
}

func outcome(r store.ScanRecord, sum Summary) string {
	switch {
	case r.Status == store.ScanFailed:
		return "failed"
	case sum.Gaps > 0:
		return "warnings"
	case sum.Findings == 0:
		return "no_findings"
	default:
		return "completed"
	}
}
