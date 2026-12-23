// Pure logic of the findings page: filters with facet counters, sorting and
// what the detail derives from a scan result. Kept free of React so the
// rules can be tested on their own.
import type { CountedSeverity } from '../../api/dashboard';
import type {
  AttackPath,
  Evidence,
  EvidenceKind,
  Finding,
  FindingStatus,
  Framework,
  Graph,
  Scan,
  Severity,
  Technique,
  UsageState,
  ValidationResult,
} from '../../api/types';

export const FILTER_SEVERITIES: readonly CountedSeverity[] = ['critical', 'high', 'medium', 'low', 'unknown'];
export const FILTER_STATUSES: readonly FindingStatus[] = ['candidate', 'supported', 'unsupported'];
export const FRAMEWORKS: readonly Framework[] = ['CWE', 'CAPEC', 'ATTACK', 'OWASP'];
/**
 * From the clearest use to none. An unknown use goes before not_found: it may
 * still be one.
 */
export const USAGE_STATES: readonly UsageState[] = [
  'function_used',
  'package_used',
  'via_dependency',
  'unknown',
  'not_found',
];
/** Inconclusive is apart from refuted: it proves nothing. */
export const VALIDATION_RESULTS: readonly ValidationResult[] = ['confirmed', 'inconclusive', 'refuted'];
export const SORT_KEYS = ['priority', 'cvss', 'epss', 'package', 'usage'] as const;

export type SortKey = (typeof SORT_KEYS)[number];

export interface Filters {
  severity: CountedSeverity | 'all';
  status: FindingStatus | 'all';
  kev: 'kev' | 'all';
  framework: Framework | 'all';
  usage: UsageState | 'all';
  validation: ValidationResult | 'all';
  query: string;
  /** Findings the verifier dismissed ("unsupported") are hidden unless set. */
  showDismissed: boolean;
}

export const DEFAULT_FILTERS: Filters = {
  severity: 'all',
  status: 'all',
  kev: 'all',
  framework: 'all',
  usage: 'all',
  validation: 'all',
  query: '',
  showDismissed: false,
};

const FACETS = ['severity', 'status', 'kev', 'framework', 'usage', 'validation'] as const;
type Facet = (typeof FACETS)[number];

/**
 * Query parameters that hold the filters, so a filtered list can be linked
 * (e.g. /findings?status=unsupported). "dismissed" keeps the "show dismissed"
 * toggle when no status filter implies it.
 */
export const FILTER_PARAMS = {
  severity: 'severity',
  status: 'status',
  kev: 'kev',
  framework: 'framework',
  usage: 'usage',
  validation: 'validation',
  query: 'q',
  showDismissed: 'dismissed',
} as const;

const TRUE_VALUES = ['1', 'true', 'kev', 'yes'];

function pick<T extends string>(values: readonly T[], raw: string | null): T | 'all' {
  const wanted = (raw ?? '').trim().toLowerCase();
  return values.find((v) => v.toLowerCase() === wanted) ?? 'all';
}

/** Reads the filters from a URL query; unknown values fall back to "all". */
export function filtersFromParams(params: URLSearchParams): Filters {
  const status = pick(FILTER_STATUSES, params.get(FILTER_PARAMS.status));
  return {
    severity: pick(FILTER_SEVERITIES, params.get(FILTER_PARAMS.severity)),
    status,
    kev: TRUE_VALUES.includes((params.get(FILTER_PARAMS.kev) ?? '').toLowerCase()) ? 'kev' : 'all',
    framework: pick(FRAMEWORKS, params.get(FILTER_PARAMS.framework)),
    usage: pick(USAGE_STATES, params.get(FILTER_PARAMS.usage)),
    validation: pick(VALIDATION_RESULTS, params.get(FILTER_PARAMS.validation)),
    query: params.get(FILTER_PARAMS.query) ?? '',
    // Asking for dismissed findings only makes sense with them shown.
    showDismissed: status === 'unsupported' || TRUE_VALUES.includes(params.get(FILTER_PARAMS.showDismissed) ?? ''),
  };
}

/** Writes the filters into params, leaving out defaults and other parameters untouched. */
export function writeFilters(params: URLSearchParams, filters: Filters): URLSearchParams {
  const set = (name: string, value: string | undefined) => {
    if (value) params.set(name, value);
    else params.delete(name);
  };
  const facet = (value: string) => (value === 'all' ? undefined : value);
  set(FILTER_PARAMS.severity, facet(filters.severity));
  set(FILTER_PARAMS.status, facet(filters.status));
  set(FILTER_PARAMS.kev, filters.kev === 'kev' ? '1' : undefined);
  set(FILTER_PARAMS.framework, facet(filters.framework));
  set(FILTER_PARAMS.usage, facet(filters.usage));
  set(FILTER_PARAMS.validation, facet(filters.validation));
  set(FILTER_PARAMS.query, filters.query || undefined);
  set(FILTER_PARAMS.showDismissed, filters.showDismissed && filters.status !== 'unsupported' ? '1' : undefined);
  return params;
}

/** Severity bucket of the filter: "none" (CVSS 0) counts as unknown, as on the dashboard. */
export function severityBucket(severity: Severity): CountedSeverity {
  return severity === 'none' ? 'unknown' : severity;
}

/**
 * How the project uses the package, or undefined when the scan does not say:
 * another ecosystem, or a scan from before this analysis. A state from a newer
 * server counts as unknown.
 */
export function usageState(f: Finding): UsageState | undefined {
  if (!f.usage) return undefined;
  return USAGE_STATES.includes(f.usage.state) ? f.usage.state : 'unknown';
}

/**
 * What a check on a copy of the application showed, or undefined if there was
 * none. A result from a newer server counts as inconclusive.
 */
export function validationResult(f: Finding): ValidationResult | undefined {
  if (!f.validation) return undefined;
  return VALIDATION_RESULTS.includes(f.validation.result) ? f.validation.result : 'inconclusive';
}

/** Whether some finding of the scan was checked, whatever the result. */
export function hasResults(scan: Scan): boolean {
  return scan.findings?.findings.some((f) => f.validation) ?? false;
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
    case 'usage':
      return usageState(f) === value;
    case 'validation':
      return validationResult(f) === value;
  }
}

/** Whether f passes every filter except `skip` (used for the facet counters). */
function matches(f: Finding, filters: Filters, skip?: Facet): boolean {
  if (!filters.showDismissed && f.status === 'unsupported') return false;
  if (!matchesQuery(f, filters.query)) return false;
  for (const facet of FACETS) {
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
  usage: Record<UsageState | 'all', number>;
  validation: Record<ValidationResult | 'all', number>;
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
    usage: options('usage', USAGE_STATES),
    validation: options('validation', VALIDATION_RESULTS),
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

function usageRank(f: Finding): number {
  const state = usageState(f);
  return state ? USAGE_STATES.indexOf(state) : USAGE_STATES.length;
}

export function sortFindings(list: Finding[], key: SortKey): Finding[] {
  const compare: Record<SortKey, (a: Finding, b: Finding) => number> = {
    priority: (a, b) => byNumberDesc(a.score.priority, b.score.priority),
    cvss: (a, b) => byNumberDesc(a.score.cvss, b.score.cvss),
    epss: (a, b) => byNumberDesc(a.score.epss, b.score.epss),
    package: (a, b) => (a.package ?? '').localeCompare(b.package ?? '') || compareVersions(a.version ?? '', b.version ?? ''),
    usage: (a, b) => usageRank(a) - usageRank(b) || byNumberDesc(a.score.priority, b.score.priority),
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
  /** Used only in development, so not present in production. */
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

/** "package@version" as the list and the detail show it. */
export function packageVersion(f: Finding): string {
  return [f.package ?? f.component_id, f.version].filter(Boolean).join('@');
}

/** A score with fixed decimals, or undefined when the JSON leaves it out. */
export function formatScore(value: number | undefined, digits: number): string | undefined {
  return value === undefined ? undefined : value.toFixed(digits);
}

export const EVIDENCE_KINDS: readonly EvidenceKind[] = ['manifest', 'advisory', 'version_range', 'reachability', 'model'];

/** Evidence grouped by kind, in EVIDENCE_KINDS order, leaving out empty kinds. */
export function groupEvidence(evidence: Evidence[]): [EvidenceKind, Evidence[]][] {
  return EVIDENCE_KINDS.map((kind): [EvidenceKind, Evidence[]] => [kind, evidence.filter((e) => e.kind === kind)]).filter(
    ([, list]) => list.length > 0,
  );
}

// How the verifier starts the evidence of a development-only dependency.
export const DEV_ONLY_DETAIL = 'solo dependencia de desarrollo';

/** Whether reachability evidence says that the package never gets to production. */
export function isDevOnly(evidence: Evidence[]): boolean {
  return evidence.length > 0 && evidence.every((e) => e.kind === 'reachability' && e.detail.startsWith(DEV_ONLY_DETAIL));
}

/** Where a score in the scores block came from, as its evidence says. */
export interface ScoreSource {
  source: string;
  /** http(s) URL from the evidence; links never point anywhere else. */
  url?: string;
  date?: string;
}

/** A finding's evidence, split into the blocks of the detail. */
export interface EvidenceLayout {
  /** Cells by kind in EVIDENCE_KINDS order; "advisory" holds only advisory IDs. */
  groups: [EvidenceKind, Evidence[]][];
  cvssSource?: ScoreSource;
  epssSource?: ScoreSource;
  /** Evidence no block knows how to show, kept as it came. */
  other: Evidence[];
}

/** The URL if it is an absolute http(s) URL, otherwise undefined. */
export function externalURL(value: string): string | undefined {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : undefined;
  } catch {
    return undefined;
  }
}

// Detail formats written by the osint and prioritize agents.
const NVD_DETAIL = /^CVSS (\d+(?:\.\d+)?); vector (.*)$/;
const EPSS_DETAIL = /^probability (\S+); date (.*)$/;
const CWE_DETAIL = /^CWE segun OSV: (CWE-\d+)$/;

/**
 * Splits the evidence so nothing is repeated: NVD and EPSS evidence becomes
 * the source line of the score it produced, and OSV's CWE notes are dropped
 * because the mapping already lists them. Anything that does not match
 * what the finding already shows goes to `other`, so no data is lost.
 */
export function layoutEvidence(f: Finding): EvidenceLayout {
  const cwes = new Set((f.techniques ?? []).filter((t) => t.framework === 'CWE').map((t) => t.id));
  const layout: EvidenceLayout = { groups: [], other: [] };
  const advisories: Evidence[] = [];
  for (const e of f.evidence.filter((e) => e.kind === 'advisory')) {
    const url = externalURL(e.location);
    if (e.source === 'NVD' && !layout.cvssSource) {
      const m = NVD_DETAIL.exec(e.detail);
      const sameScore = f.score.cvss !== undefined && Number(m?.[1]) === Number(f.score.cvss.toFixed(1));
      if (m && sameScore && m[2] === (f.score.cvss_vector ?? '') && (url || !e.location)) {
        layout.cvssSource = { source: e.source, url };
        continue;
      }
    }
    if (e.source === 'EPSS' && !layout.epssSource) {
      const m = EPSS_DETAIL.exec(e.detail);
      if (m?.[2] !== undefined && f.score.epss !== undefined && Number(m[1]) === f.score.epss && (url || !e.location)) {
        layout.epssSource = { source: e.source, url, date: m[2] };
        continue;
      }
    }
    if (e.source === 'OSV') {
      const cwe = CWE_DETAIL.exec(e.detail);
      if (cwe && cwes.has(cwe[1] ?? '') && !e.location) continue;
      if (!cwe && e.detail.trim() !== '') {
        advisories.push(e);
        continue;
      }
    }
    layout.other.push(e);
  }
  for (const [kind, list] of groupEvidence(f.evidence)) {
    if (kind !== 'advisory') layout.groups.push([kind, list]);
    else if (advisories.length > 0) layout.groups.push([kind, advisories]);
  }
  return layout;
}
