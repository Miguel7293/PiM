// Scan results for the reports tests, built on the findings fixture.
import type { ScanView } from '../../api/scans';
import type { Gap, Scan, TacticCoverage } from '../../api/types';
import { fixtureScan } from '../findings/fixture';

// The 15 enterprise tactics of ATT&CK v20, in matrix order.
const TACTIC_IDS = [
  'TA0043', 'TA0042', 'TA0001', 'TA0002', 'TA0003', 'TA0004', 'TA0005', 'TA0112',
  'TA0006', 'TA0007', 'TA0008', 'TA0009', 'TA0011', 'TA0010', 'TA0040',
];

/** TA0001 and TA0002 have findings, TA0005 was reviewed clean, the rest not reviewed. */
export const tactics: TacticCoverage[] = TACTIC_IDS.map((id) => ({
  id,
  name: `Tactic ${id}`,
  reviewed: ['TA0001', 'TA0002', 'TA0005'].includes(id),
  findings: id === 'TA0001' ? 2 : id === 'TA0002' ? 1 : 0,
}));

// Reasons exactly as the Go agents write them.
export const gaps: Gap[] = [
  { component_id: 'dependency:npm:file-type@^16', agent: 'osint', reason: 'version is a range, not an exact version' },
  { component_id: 'dependency:pypi:requests@2.0.0', agent: 'osint', reason: 'ecosystem not mirrored' },
  { component_id: 'dependency:maven:log4j@2.14', agent: 'osint', reason: 'unsupported ecosystem' },
  { component_id: 'dependency:npm:lodash@4.17.20', agent: 'attackgraph', reason: 'no CWE to map' },
  { component_id: 'component:frontend', agent: 'recon', reason: 'subproject skipped' },
];

export const reportScan: Scan = {
  ...fixtureScan,
  scope: 'internal lab repository, static analysis only',
  coverage: { tactics },
  findings: { findings: fixtureScan.findings?.findings ?? [], gaps },
};

export function scanView(id: string, startedAt: string, findings: number, status: ScanView['status'] = 'completed'): ScanView {
  return {
    id,
    project_id: 'juice-shop',
    target: '/src/juice-shop',
    scope: 'internal lab repository, static analysis only',
    ai_mode: 'none',
    status,
    created_at: startedAt,
    started_at: startedAt,
    summary: {
      findings,
      counts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
      kev: 0,
      gaps: 0,
      paths: 0,
    },
  };
}
