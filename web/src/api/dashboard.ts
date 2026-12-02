/*
 * Contract of the main dashboard.
 *
 * The scan API (task 019) serves this object unchanged as JSON from
 *
 *     GET /api/projects/{id}/dashboard
 *
 * Field names follow the Go JSON style (snake_case). Times are RFC 3339 in
 * UTC; scores use the same scales as findings.Score (CVSS 0-10, EPSS 0-1).
 * Every series is ordered oldest to newest and has one value per entry of
 * `history`, so the last value is the latest scan's.
 *
 * dashboardSample.ts holds a typed example of this object for tests.
 */
import { apiJSON } from './client';
import type { AttackPath, Finding, Severity, TacticCoverage } from './types';

/** The four rated severities that charts and counters break down. */
export type RatedSeverity = 'critical' | 'high' | 'medium' | 'low';

export const RATED_SEVERITIES: readonly RatedSeverity[] = ['critical', 'high', 'medium', 'low'];

/** Rated severities plus "unknown": findings whose advisory has no rating. */
export type CountedSeverity = RatedSeverity | 'unknown';

/** Bottom to top of a stacked chart: unknown goes last, on top. */
export const COUNTED_SEVERITIES: readonly CountedSeverity[] = [...RATED_SEVERITIES, 'unknown'];

export type SeverityCounts = Record<CountedSeverity, number>;

export interface DashboardProject {
  id: string;
  name: string;
  ecosystem: string;
}

export interface ScanRef {
  id: string;
  started_at: string;
  duration_ms: number;
}

/** A counter and its value at each scan in `history`. */
export interface KpiSeries {
  value: number;
  series: number[];
}

/** Project risk 0-100: combines severity, exploit probability and KEV. */
export interface RiskKpi extends KpiSeries {
  /** Score of the scan used for the trend, and when it ran. */
  previous: number;
  previous_at: string;
}

export interface DashboardKpis {
  risk: RiskKpi;
  critical: KpiSeries;
  high: KpiSeries;
  /** Findings listed in CISA KEV (actively exploited). */
  kev: KpiSeries;
  /** Findings with a fixed version available. */
  fixable: KpiSeries;
  /** Components that could not be assessed (findings.Gap). */
  unassessed: KpiSeries;
}

/** Findings per severity in one past scan. */
export interface HistoryEntry {
  scan_id: string;
  started_at: string;
  counts: SeverityCounts;
}

/** One finding placed by CVSS (severity) and EPSS (exploit probability). */
export interface RiskPoint {
  finding_id: string;
  package: string;
  version: string;
  vuln_id: string;
  severity: Severity;
  /** 0 when the advisory has no CVSS score (Go sends the zero value). */
  cvss: number;
  epss: number;
  kev: boolean;
  priority: number;
}

/** A finding in the priority table, with the version that fixes it. */
export interface PriorityFinding extends Finding {
  /** Lowest fixed version; absent when there is no fix yet. */
  fixed_in?: string;
}

/** The finding a path step relies on (graph edge attr "finding"). */
export interface PathFinding {
  id: string;
  package: string;
  version: string;
  vuln_id: string;
  severity: Severity;
}

/** The highest-priority attack path, with the findings its steps cite. */
export interface TopPath extends AttackPath {
  findings: PathFinding[];
}

/** OWASP Top 10 (2021) category and its number of findings. */
export interface OwaspCount {
  id: string;
  count: number;
}

export interface ComponentImpact {
  component_id: string;
  name: string;
  version: string;
  /** Declared in the manifest (direct) or pulled in by another (transitive). */
  direct: boolean;
  counts: SeverityCounts;
}

export type AgentRunStatus = 'done' | 'failed' | 'skipped';

/** One agent of the latest run; metrics fill its translated summary. */
export interface AgentRun {
  agent: string;
  status: AgentRunStatus;
  duration_ms: number;
  metrics: Record<string, number>;
}

/** A local mirror of a public database, or the data bundled with PiM. */
export interface MirrorStatus {
  id: string;
  /** Last download; absent for data bundled with the binary. */
  updated_at?: string;
  /** Version of bundled data. */
  version?: string;
  stale: boolean;
}

export type AiMode = 'none' | 'local' | 'cloud';
export type ScanOutcome = 'completed' | 'no_findings' | 'warnings' | 'failed';

export interface RecentScan {
  id: string;
  project: string;
  ecosystem: string;
  started_at: string;
  ai_mode: AiMode;
  /** Model provider name, e.g. the local runtime; absent when ai_mode is none. */
  ai_provider?: string;
  counts: SeverityCounts;
  outcome: ScanOutcome;
}

export interface DashboardData {
  generated_at: string;
  project: DashboardProject;
  latest_scan: ScanRef;
  kpis: DashboardKpis;
  history: HistoryEntry[];
  risk_points: RiskPoint[];
  priority_findings: PriorityFinding[];
  findings_total: number;
  top_path: TopPath | null;
  paths_total: number;
  coverage: TacticCoverage[];
  owasp: OwaspCount[];
  components: ComponentImpact[];
  agents: AgentRun[];
  mirrors: MirrorStatus[];
  recent_scans: RecentScan[];
}

/**
 * Dashboard of a project. Rejects with ApiError 404 when the project is
 * unknown or has no completed scan yet.
 */
export function getDashboard(projectId: string, signal?: AbortSignal): Promise<DashboardData> {
  return apiJSON(`/api/projects/${encodeURIComponent(projectId)}/dashboard`, { signal });
}

export function totalCount(counts: SeverityCounts): number {
  return COUNTED_SEVERITIES.reduce((sum, severity) => sum + (counts[severity] ?? 0), 0);
}

/** Whether a risk point has a CVSS score and so a place on the CVSS axis. */
export function hasCvss(point: RiskPoint): boolean {
  return point.cvss > 0;
}
