// Pure logic of the reports page: the plain-language summary, gap reasons
// and coverage states, derived from a scan result without React.
import { COUNTED_SEVERITIES, type SeverityCounts } from '../../api/dashboard';
import type { Finding, Gap, Scan, TacticCoverage } from '../../api/types';
import { fixedIn, severityBucket, sortFindings } from '../findings/model';

export interface ReportSummary {
  /** Findings not dismissed by the verifier. */
  total: number;
  counts: SeverityCounts;
  kev: number;
  paths: number;
  gaps: number;
  /** Findings the verifier dismissed ("unsupported"). */
  dismissed: number;
  /** Whether some finding was checked on a copy of the application. */
  checked: boolean;
  /** The highest-priority finding still standing, the one to act on first. */
  top?: Finding;
  /** Lowest version that fixes `top`, if its evidence names one. */
  topFix?: string;
}

export function summarize(scan: Scan): ReportSummary {
  const all = scan.findings?.findings ?? [];
  const kept = all.filter((f) => f.status !== 'unsupported');
  const counts = Object.fromEntries(COUNTED_SEVERITIES.map((s) => [s, 0])) as SeverityCounts;
  for (const f of kept) counts[severityBucket(f.severity)] += 1;
  const top = sortFindings(kept, 'priority')[0];
  return {
    total: kept.length,
    counts,
    kev: kept.filter((f) => f.score.kev === true).length,
    paths: scan.paths?.length ?? 0,
    gaps: scan.findings?.gaps?.length ?? 0,
    dismissed: all.length - kept.length,
    checked: all.some((f) => f.validation),
    top,
    topFix: top ? fixedIn(top) : undefined,
  };
}

/** Gap reasons the page can explain; anything else shows the agent's text. */
export type GapKind = 'range' | 'notMirrored' | 'unsupportedEcosystem' | 'noCwe' | 'other';

export const GAP_KINDS: readonly GapKind[] = ['range', 'notMirrored', 'unsupportedEcosystem', 'noCwe', 'other'];

// Reasons as the Go agents write them (internal/agents/osint, attackgraph).
const reasonPatterns: [RegExp, GapKind][] = [
  [/version (is a )?range/i, 'range'],
  [/not mirrored/i, 'notMirrored'],
  [/unsupported ecosystem/i, 'unsupportedEcosystem'],
  [/no CWE/i, 'noCwe'],
];

export function gapKind(reason: string): GapKind {
  return reasonPatterns.find(([pattern]) => pattern.test(reason))?.[1] ?? 'other';
}

/** "dependency:npm:file-type@^16" -> "file-type@^16"; other IDs stay as they are. */
export function componentLabel(componentId: string): string {
  const m = componentId.match(/^dependency:[^:]+:(.+)$/);
  return m?.[1] ?? componentId;
}

export function gapsOf(scan: Scan): Gap[] {
  return scan.findings?.gaps ?? [];
}

export type TacticState = 'hit' | 'clean' | 'off';

export function tacticState(c: TacticCoverage): TacticState {
  if (!c.reviewed) return 'off';
  return c.findings > 0 ? 'hit' : 'clean';
}
