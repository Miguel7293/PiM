// Pure logic of the findings page: filters with facet counters, sorting and
// what the detail derives from a scan result. Kept free of React so the
// rules can be tested on their own.
import type { CountedSeverity } from '../../api/dashboard';
import type { AttackPath, Finding, FindingStatus, Framework, Graph, Severity, Technique } from '../../api/types';

export const FILTER_SEVERITIES: readonly CountedSeverity[] = ['critical', 'high', 'medium', 'low', 'unknown'];
export const FILTER_STATUSES: readonly FindingStatus[] = ['candidate', 'supported', 'unsupported'];
export const FRAMEWORKS: readonly Framework[] = ['CWE', 'CAPEC', 'ATTACK', 'OWASP'];
export const SORT_KEYS = ['priority', 'cvss', 'epss', 'package'] as const;

export type SortKey = (typeof SORT_KEYS)[number];

export interface Filters {
  severity: CountedSeverity | 'all';
  status: FindingStatus | 'all';
  kev: 'kev' | 'all';
  framework: Framework | 'all';
  query: string;
  /** Findings the verifier dismissed ("unsupported") are hidden unless set. */
  showDismissed: boolean;
}

export const DEFAULT_FILTERS: Filters = {
  severity: 'all',
  status: 'all',
  kev: 'all',
  framework: 'all',
  query: '',
  showDismissed: false,
};

type Facet = 'severity' | 'status' | 'kev' | 'framework';

/** Severity bucket of the filter: "none" (CVSS 0) counts as unknown, as on the dashboard. */
export function severityBucket(severity: Severity): CountedSeverity {
  return severity === 'none' ? 'unknown' : severity;
}

function matchesQuery(f: Finding, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  return [f.package ?? '', f.vuln_id, ...(f.aliases ?? [])].some((text) => text.toLowerCase().includes(q));
}

function matchesFacet(f: Finding, facet: Facet, value: string): boolean {
  if (value === 'all') return true;
  switch (facet) {
    case 'severity':
      return severityBucket(f.severity) === value;
    case 'status':
      return f.status === value;
    case 'kev':
      return f.score.kev === true;
    case 'framework':
      return (f.techniques ?? []).some((t) => t.framework === value);
  }
}

/** Whether f passes every filter except `skip` (used for the facet counters). */
function matches(f: Finding, filters: Filters, skip?: Facet): boolean {
  if (!filters.showDismissed && f.status === 'unsupported') return false;
  if (!matchesQuery(f, filters.query)) return false;
  for (const facet of ['severity', 'status', 'kev', 'framework'] as const) {
    if (facet !== skip && !matchesFacet(f, facet, filters[facet])) return false;
  }
  return true;
}

export function filterFindings(all: Finding[], filters: Filters): Finding[] {
  return all.filter((f) => matches(f, filters));
}

export interface FacetCounts {
  severity: Record<CountedSeverity | 'all', number>;
  status: Record<FindingStatus | 'all', number>;
  kev: Record<'kev' | 'all', number>;
  framework: Record<Framework | 'all', number>;
  /** Dismissed findings that the search and other filters would show. */
  dismissed: number;
}

/**
 * Counts what each filter option would show if picked, given the search and
 * the other facets: the usual faceted-search rule, so counters never promise
 * a number the list will not show.
 */
export function facetCounts(all: Finding[], filters: Filters): FacetCounts {
  const count = (facet: Facet, value: string) =>
    all.filter((f) => matches(f, filters, facet) && matchesFacet(f, facet, value)).length;
  const options = <K extends string>(facet: Facet, values: readonly K[]) =>
    Object.fromEntries(['all', ...values].map((v) => [v, count(facet, v)])) as Record<K | 'all', number>;
  return {
    severity: options('severity', FILTER_SEVERITIES),
    status: options('status', FILTER_STATUSES),
    kev: options('kev', ['kev'] as const),
    framework: options('framework', FRAMEWORKS),
    dismissed: all.filter((f) => f.status === 'unsupported' && matches(f, { ...filters, showDismissed: true }, 'status'))
      .length,
  };
}

const severityRank: Record<Severity, number> = { critical: 5, high: 4, medium: 3, low: 2, none: 1, unknown: 0 };

function byNumberDesc(a: number | undefined, b: number | undefined): number {
  // Unknown values (absent in the JSON) always go last.
  if (a === undefined || b === undefined) return a === b ? 0 : a === undefined ? 1 : -1;
  return b - a;
}

function tieBreak(a: Finding, b: Finding): number {
  return severityRank[b.severity] - severityRank[a.severity] || a.id.localeCompare(b.id);
}

export function sortFindings(list: Finding[], key: SortKey): Finding[] {
  const compare: Record<SortKey, (a: Finding, b: Finding) => number> = {
    priority: (a, b) => byNumberDesc(a.score.priority, b.score.priority),
    cvss: (a, b) => byNumberDesc(a.score.cvss, b.score.cvss),
    epss: (a, b) => byNumberDesc(a.score.epss, b.score.epss),
    package: (a, b) => (a.package ?? '').localeCompare(b.package ?? '') || compareVersions(a.version ?? '', b.version ?? ''),
  };
  return [...list].sort((a, b) => compare[key](a, b) || tieBreak(a, b));
}

// The osint agent writes "fixed" events into its version_range evidence,
// e.g. "SEMVER: introduced 0; fixed 1.2.3" (same rule as the Go dashboard).
const fixedPattern = /\bfixed ([^\s,;]+)/g;

/** The lowest version that fixes f according to its range evidence, or undefined. */
export function fixedIn(f: Finding): string | undefined {
  let lowest: string | undefined;
  for (const e of f.evidence) {
    if (e.kind !== 'version_range') continue;
    for (const m of e.detail.matchAll(fixedPattern)) {
      const v = m[1] ?? '';
      if (lowest === undefined || compareVersions(v, lowest) < 0) lowest = v;
    }
  }
  return lowest;
}

/** Orders dotted versions numerically where it can, like the Go side. */
export function compareVersions(a: string, b: string): number {
  const parts = (v: string) => v.replace(/^v/, '').split(/[.+-]/).filter(Boolean);
  const pa = parts(a);
  const pb = parts(b);
  for (let i = 0; i < pa.length && i < pb.length; i++) {
    const x = pa[i] ?? '';
    const y = pb[i] ?? '';
    const nx = /^\d+$/.test(x) ? Number(x) : NaN;
    const ny = /^\d+$/.test(y) ? Number(y) : NaN;
    if (!Number.isNaN(nx) && !Number.isNaN(ny)) {
      if (nx !== ny) return nx - ny;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return pa.length - pb.length;
}

export interface Relation {
  /** Declared by the project itself (direct) or pulled in by another dependency. */
  direct: boolean;
  /** Used only in development, so not reachable in production. */
  dev: boolean;
}

/** How the finding's component is used, from the structure graph; undefined if unknown. */
export function relationOf(structure: Graph | null, componentId: string): Relation | undefined {
  const node = structure?.nodes.find((n) => n.id === componentId);
  if (!structure || !node || node.kind !== 'dependency') return undefined;
  const direct = structure.edges.some(
    (e) => e.kind === 'depends_on' && e.to === componentId && e.from.startsWith('component:'),
  );
  const scopes = (node.attrs?.scope ?? '').split(',').map((s) => s.trim());
  return { direct, dev: scopes.includes('dev') && !scopes.includes('prod') };
}

/** IDs of the findings that some attack path step relies on. */
export function findingsInPaths(paths: AttackPath[] | undefined): Set<string> {
  const ids = new Set<string>();
  for (const path of paths ?? []) {
    for (const step of path.steps) {
      const id = step.attrs?.finding;
      if (id) ids.add(id);
    }
  }
  return ids;
}

/** Techniques grouped by framework, in FRAMEWORKS order, without duplicates. */
export function groupTechniques(techniques: Technique[] | undefined): [Framework, Technique[]][] {
  return FRAMEWORKS.map((framework): [Framework, Technique[]] => {
    const seen = new Set<string>();
    const list = (techniques ?? []).filter((t) => {
      if (t.framework !== framework || seen.has(t.id)) return false;
      seen.add(t.id);
      return true;
    });
    return [framework, list];
  }).filter(([, list]) => list.length > 0);
}
