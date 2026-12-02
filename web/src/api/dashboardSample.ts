// Typed sample for the dashboard until the scan API (task 019) exists.
// Nothing here comes from a real project. Every aggregate is derived from the
// one list of findings below, so the sections agree with each other.
import type {
  AgentRun,
  ComponentImpact,
  DashboardData,
  HistoryEntry,
  MirrorStatus,
  OwaspCount,
  PriorityFinding,
  RatedSeverity,
  RecentScan,
  RiskPoint,
  SeverityCounts,
  TopPath,
} from './dashboard';
import type { FindingStatus, TacticCoverage } from './types';

interface SampleFinding {
  id: string;
  pkg: string;
  version: string;
  vuln: string;
  severity: RatedSeverity;
  cvss: number;
  epss: number;
  kev?: boolean;
  fixedIn?: string;
  status?: FindingStatus;
}

const findings: SampleFinding[] = [
  { id: 'f01', pkg: 'jsonwebtoken', version: '0.4.0', vuln: 'CVE-2015-9235', severity: 'critical', cvss: 9.8, epss: 0.71, kev: true, fixedIn: '4.2.2', status: 'supported' },
  { id: 'f02', pkg: 'express-jwt', version: '0.1.3', vuln: 'CVE-2020-15084', severity: 'critical', cvss: 9.1, epss: 0.52, fixedIn: '6.0.0' },
  { id: 'f03', pkg: 'marsdb', version: '0.6.11', vuln: 'GHSA-5mrr-rgp6-x4gr', severity: 'high', cvss: 8.1, epss: 0.04 },
  { id: 'f04', pkg: 'jsonwebtoken', version: '0.4.0', vuln: 'CVE-2022-23540', severity: 'high', cvss: 7.5, epss: 0.09, fixedIn: '9.0.0' },
  { id: 'f05', pkg: 'lodash', version: '4.17.20', vuln: 'CVE-2021-23337', severity: 'high', cvss: 7.2, epss: 0.18, fixedIn: '4.17.21', status: 'supported' },
  { id: 'f06', pkg: 'moment', version: '2.0.0', vuln: 'CVE-2022-24785', severity: 'high', cvss: 7.5, epss: 0.12, fixedIn: '2.29.2', status: 'unsupported' },
  { id: 'f07', pkg: 'express-jwt', version: '0.1.3', vuln: 'GHSA-6g6m-m6h5-w9gf', severity: 'high', cvss: 7.4, epss: 0.07, fixedIn: '6.0.0' },
  { id: 'f08', pkg: 'jquery', version: '2.2.4', vuln: 'CVE-2020-11022', severity: 'medium', cvss: 6.1, epss: 0.22, fixedIn: '3.5.0' },
  { id: 'f09', pkg: 'jquery', version: '2.2.4', vuln: 'CVE-2020-11023', severity: 'medium', cvss: 6.1, epss: 0.15, fixedIn: '3.5.0' },
  { id: 'f10', pkg: 'sanitize-html', version: '1.4.2', vuln: 'CVE-2016-1000237', severity: 'medium', cvss: 6.1, epss: 0.03, fixedIn: '1.4.3' },
  { id: 'f11', pkg: 'sanitize-html', version: '1.4.2', vuln: 'CVE-2017-16016', severity: 'medium', cvss: 6.1, epss: 0.02 },
  { id: 'f12', pkg: 'express', version: '4.17.1', vuln: 'CVE-2024-29041', severity: 'medium', cvss: 6.1, epss: 0.06, fixedIn: '4.19.2' },
  { id: 'f13', pkg: 'minimist', version: '0.0.8', vuln: 'CVE-2020-7598', severity: 'medium', cvss: 5.6, epss: 0.02, fixedIn: '0.2.1' },
  { id: 'f14', pkg: 'lodash', version: '4.17.20', vuln: 'CVE-2020-28500', severity: 'medium', cvss: 5.3, epss: 0.04, fixedIn: '4.17.21' },
  { id: 'f15', pkg: 'moment', version: '2.0.0', vuln: 'CVE-2017-18214', severity: 'medium', cvss: 5.3, epss: 0.03, fixedIn: '2.19.3' },
  { id: 'f16', pkg: 'jsonwebtoken', version: '0.4.0', vuln: 'CVE-2022-23541', severity: 'medium', cvss: 5.0, epss: 0.01, fixedIn: '9.0.0' },
  { id: 'f17', pkg: 'debug', version: '2.6.8', vuln: 'CVE-2017-16137', severity: 'low', cvss: 3.7, epss: 0.01, fixedIn: '2.6.9' },
  { id: 'f18', pkg: 'ms', version: '0.7.1', vuln: 'CVE-2017-20162', severity: 'low', cvss: 3.1, epss: 0.03, fixedIn: '2.0.0' },
  { id: 'f19', pkg: 'jquery', version: '2.2.4', vuln: 'CVE-2015-9251', severity: 'low', cvss: 3.4, epss: 0.02 },
  { id: 'f20', pkg: 'cookie', version: '0.4.0', vuln: 'CVE-2024-47764', severity: 'low', cvss: 3.7, epss: 0.01, fixedIn: '0.7.0' },
];

const direct = new Set(['jsonwebtoken', 'express-jwt', 'marsdb', 'sanitize-html', 'express', 'moment']);

// Same ordering idea as the prioritize agent: KEV first, then CVSS x EPSS.
function priority(f: SampleFinding): number {
  return Math.round((f.cvss * f.epss * 10 + (f.kev ? 50 : 0)) * 10) / 10;
}

function countBySeverity(list: { severity: RatedSeverity }[]): SeverityCounts {
  const counts: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  for (const f of list) counts[f.severity] += 1;
  return counts;
}

const current = countBySeverity(findings);

// Older scans, oldest first; the latest scan is appended from `findings`.
const pastScans: [string, SeverityCounts][] = [
  ['2026-10-26T09:30:00Z', { critical: 3, high: 7, medium: 11, low: 5, unknown: 0 }],
  ['2026-11-02T09:30:00Z', { critical: 3, high: 7, medium: 10, low: 5, unknown: 0 }],
  ['2026-11-09T09:30:00Z', { critical: 3, high: 6, medium: 10, low: 4, unknown: 0 }],
  ['2026-11-16T09:30:00Z', { critical: 2, high: 6, medium: 10, low: 4, unknown: 0 }],
  ['2026-11-20T09:30:00Z', { critical: 2, high: 6, medium: 9, low: 4, unknown: 0 }],
  ['2026-11-24T09:30:00Z', { critical: 2, high: 5, medium: 9, low: 4, unknown: 0 }],
  ['2026-11-28T09:30:00Z', { critical: 2, high: 5, medium: 9, low: 4, unknown: 0 }],
];

const latestScan = { id: 'scan-0008', started_at: '2026-12-01T09:42:00Z', duration_ms: 72_000 };

const history: HistoryEntry[] = [
  ...pastScans.map(([started_at, counts], i) => ({ scan_id: `scan-000${i + 1}`, started_at, counts })),
  { scan_id: latestScan.id, started_at: latestScan.started_at, counts: current },
];

const riskSeries = [91, 90, 88, 84, 83, 80, 87, 78];
const kevSeries = [1, 1, 1, 1, 1, 1, 1, 1];
const fixableSeries = [22, 21, 19, 18, 17, 17, 17, findings.filter((f) => f.fixedIn).length];
const unassessedSeries = [1, 1, 2, 2, 2, 3, 3, 3];

const riskPoints: RiskPoint[] = findings.map((f) => ({
  finding_id: f.id,
  package: f.pkg,
  version: f.version,
  vuln_id: f.vuln,
  severity: f.severity,
  cvss: f.cvss,
  epss: f.epss,
  kev: f.kev ?? false,
  priority: priority(f),
}));

const weight: Record<RatedSeverity, number> = { critical: 1000, high: 100, medium: 10, low: 1 };

// The table lists by severity first, then by priority within a severity.
const priorityFindings: PriorityFinding[] = [...findings]
  .sort((a, b) => weight[b.severity] - weight[a.severity] || priority(b) - priority(a))
  .slice(0, 7)
  .map((f) => ({
    id: f.id,
    component_id: `npm:${f.pkg}@${f.version}`,
    ecosystem: 'npm',
    package: f.pkg,
    version: f.version,
    vuln_id: f.vuln,
    severity: f.severity,
    score: { cvss: f.cvss, epss: f.epss, kev: f.kev || undefined, priority: priority(f) },
    evidence: [
      { kind: 'manifest', source: 'package-lock.json', detail: `${f.pkg} ${f.version}`, location: 'package-lock.json' },
      { kind: 'advisory', source: 'OSV', detail: f.vuln, location: 'mirror' },
    ],
    status: f.status ?? 'candidate',
    agent: 'osint',
    fixed_in: f.fixedIn,
  }));

const byId = new Map(findings.map((f) => [f.id, f]));

function pathFinding(id: string) {
  const f = byId.get(id);
  if (!f) throw new Error(`sample path cites unknown finding ${id}`);
  return { id: f.id, package: f.pkg, version: f.version, vuln_id: f.vuln, severity: f.severity };
}

const pathSteps: [string, string, string, string][] = [
  ['state:none', 'state:foothold', 'T1190', 'f01'],
  ['state:foothold', 'state:privileged', 'T1550', 'f02'],
  ['state:privileged', 'state:code-exec', 'T1059', 'f05'],
  ['state:code-exec', 'state:data', 'T1005', 'f03'],
];

const topPath: TopPath = {
  states: ['state:none', ...pathSteps.map(([, to]) => to)],
  steps: pathSteps.map(([from, to, technique, finding]) => ({
    from,
    to,
    kind: 'attack_step',
    attrs: { technique, finding },
  })),
  priority: 7,
  findings: [...new Set(pathSteps.map(([, , , id]) => id))].map(pathFinding),
};

// ATT&CK Enterprise v20.1 tactics in matrix order (as in internal/methodology).
const tactics: [string, string, boolean, number][] = [
  ['TA0043', 'Reconnaissance', false, 0],
  ['TA0042', 'Resource Development', false, 0],
  ['TA0001', 'Initial Access', true, 6],
  ['TA0002', 'Execution', true, 4],
  ['TA0003', 'Persistence', false, 0],
  ['TA0004', 'Privilege Escalation', true, 3],
  ['TA0005', 'Stealth', true, 0],
  ['TA0112', 'Defense Impairment', true, 0],
  ['TA0006', 'Credential Access', true, 3],
  ['TA0007', 'Discovery', false, 0],
  ['TA0008', 'Lateral Movement', false, 0],
  ['TA0009', 'Collection', true, 2],
  ['TA0011', 'Command and Control', false, 0],
  ['TA0010', 'Exfiltration', false, 0],
  ['TA0040', 'Impact', true, 1],
];

const coverage: TacticCoverage[] = tactics.map(([id, name, reviewed, count]) => ({
  id,
  name,
  reviewed,
  findings: count,
}));

const owasp: OwaspCount[] = [
  { id: 'A01', count: 3 },
  { id: 'A02', count: 2 },
  { id: 'A03', count: 6 },
  { id: 'A04', count: 0 },
  { id: 'A05', count: 1 },
  { id: 'A06', count: findings.length },
  { id: 'A07', count: 3 },
  { id: 'A08', count: 2 },
  { id: 'A09', count: 0 },
  { id: 'A10', count: 0 },
];

function components(): ComponentImpact[] {
  const groups = new Map<string, SampleFinding[]>();
  for (const f of findings) {
    const key = `${f.pkg}@${f.version}`;
    groups.set(key, [...(groups.get(key) ?? []), f]);
  }
  return [...groups.values()]
    .flatMap((list): ComponentImpact[] => {
      const first = list[0];
      if (!first) return [];
      return [{
        component_id: `npm:${first.pkg}@${first.version}`,
        name: first.pkg,
        version: first.version,
        direct: direct.has(first.pkg),
        counts: countBySeverity(list),
      }];
    })
    .sort((a, b) => score(b.counts) - score(a.counts))
    .slice(0, 6);
}

function score(counts: SeverityCounts): number {
  return (Object.keys(weight) as RatedSeverity[]).reduce((sum, s) => sum + counts[s] * weight[s], 0);
}

const agents: AgentRun[] = [
  { agent: 'recon', status: 'done', duration_ms: 2_100, metrics: { dependencies: 1124, entrypoints: 4 } },
  { agent: 'osint', status: 'done', duration_ms: 6_400, metrics: { matches: findings.length, unassessed: 3 } },
  { agent: 'prioritize', status: 'done', duration_ms: 800, metrics: {} },
  { agent: 'attackgraph', status: 'done', duration_ms: 31_000, metrics: { paths: 2, techniques: 11 } },
  {
    agent: 'verifier',
    status: 'done',
    duration_ms: 28_000,
    metrics: {
      supported: findings.filter((f) => f.status === 'supported').length,
      unsupported: findings.filter((f) => f.status === 'unsupported').length,
    },
  },
  { agent: 'reporter', status: 'done', duration_ms: 1_200, metrics: {} },
];

const mirrors: MirrorStatus[] = [
  { id: 'osv', updated_at: '2026-12-01T07:40:00Z', stale: false },
  { id: 'nvd', updated_at: '2026-12-01T07:40:00Z', stale: false },
  { id: 'kev', updated_at: '2026-12-01T07:40:00Z', stale: false },
  { id: 'epss', updated_at: '2026-11-28T09:00:00Z', stale: true },
  { id: 'methodology', version: 'v20.1 · 3.9 · 5.0', stale: false },
];

const recentScans: RecentScan[] = [
  { id: latestScan.id, project: 'juice-shop', ecosystem: 'npm', started_at: latestScan.started_at, ai_mode: 'local', ai_provider: 'Ollama', counts: current, outcome: 'completed' },
  { id: 'scan-pim-0003', project: 'pim', ecosystem: 'Go', started_at: '2026-11-30T18:05:00Z', ai_mode: 'none', counts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 }, outcome: 'no_findings' },
  { id: 'scan-pagos-0011', project: 'api-pagos', ecosystem: 'Go', started_at: '2026-11-28T11:20:00Z', ai_mode: 'cloud', ai_provider: 'Anthropic', counts: { critical: 0, high: 2, medium: 4, low: 0, unknown: 0 }, outcome: 'warnings' },
  { id: 'scan-portal-0002', project: 'portal-web', ecosystem: 'npm', started_at: '2026-11-27T16:48:00Z', ai_mode: 'local', ai_provider: 'Ollama', counts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 }, outcome: 'failed' },
];

function last(series: number[]): number {
  return series[series.length - 1] ?? 0;
}

/** The sample dashboard. Every project gets the same data under its own id. */
export function sampleDashboard(projectId: string): DashboardData {
  return {
    generated_at: '2026-12-01T09:43:12Z',
    project: { id: projectId, name: 'juice-shop', ecosystem: 'npm' },
    latest_scan: latestScan,
    kpis: {
      risk: { value: last(riskSeries), series: riskSeries, previous: 87, previous_at: '2026-11-28T09:30:00Z' },
      critical: { value: current.critical, series: history.map((h) => h.counts.critical) },
      high: { value: current.high, series: history.map((h) => h.counts.high) },
      kev: { value: findings.filter((f) => f.kev).length, series: kevSeries },
      fixable: { value: last(fixableSeries), series: fixableSeries },
      unassessed: { value: last(unassessedSeries), series: unassessedSeries },
    },
    history,
    risk_points: riskPoints,
    priority_findings: priorityFindings,
    findings_total: findings.length,
    top_path: topPath,
    paths_total: 2,
    coverage,
    owasp,
    components: components(),
    agents,
    mirrors,
    recent_scans: recentScans,
  };
}
