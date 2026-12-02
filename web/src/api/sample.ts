// Typed sample data for the page skeletons until the scan API (task 019)
// exists. Nothing here comes from a real project.
import type { Finding, Scan, Severity, TacticCoverage } from './types';

export interface SampleProject {
  id: string;
  name: string;
  ecosystem: string;
}

export const sampleProjects: SampleProject[] = [
  { id: 'juice-shop', name: 'juice-shop', ecosystem: 'npm' },
  { id: 'pim', name: 'pim', ecosystem: 'Go' },
  { id: 'api-pagos', name: 'api-pagos', ecosystem: 'Go' },
];

function finding(
  id: string,
  pkg: string,
  version: string,
  vulnId: string,
  severity: Severity,
  cvss: number,
  epss: number,
  kev = false,
): Finding {
  return {
    id,
    component_id: `npm:${pkg}@${version}`,
    ecosystem: 'npm',
    package: pkg,
    version,
    vuln_id: vulnId,
    severity,
    score: { cvss, epss, kev: kev || undefined, priority: Math.round(cvss * epss * 100) / 10 },
    evidence: [
      { kind: 'manifest', source: 'package-lock.json', detail: `${pkg} ${version}`, location: 'package-lock.json' },
      { kind: 'advisory', source: 'OSV', detail: vulnId, location: 'mirror' },
    ],
    status: 'candidate',
    agent: 'vuln-matcher',
  };
}

const sampleFindings: Finding[] = [
  finding('f01', 'jsonwebtoken', '0.4.0', 'CVE-2015-9235', 'critical', 9.8, 0.71, true),
  finding('f02', 'express-jwt', '0.1.3', 'CVE-2020-15084', 'critical', 9.1, 0.52),
  finding('f03', 'marsdb', '0.6.11', 'GHSA-5mrr-rgp6-x4gr', 'high', 8.1, 0.04),
  finding('f04', 'lodash', '4.17.20', 'CVE-2021-23337', 'high', 7.2, 0.18),
  finding('f05', 'moment', '2.0.0', 'CVE-2022-24785', 'high', 7.5, 0.12),
  finding('f06', 'jquery', '2.2.4', 'CVE-2020-11022', 'medium', 6.1, 0.22),
  finding('f07', 'sanitize-html', '1.4.2', 'CVE-2016-1000237', 'medium', 6.1, 0.03),
  finding('f08', 'express', '4.17.1', 'CVE-2024-29041', 'medium', 5.3, 0.06),
  finding('f09', 'debug', '2.6.8', 'CVE-2017-16137', 'low', 3.7, 0.01),
];

const tactics: [string, string, boolean, number][] = [
  ['TA0043', 'Reconnaissance', false, 0],
  ['TA0042', 'Resource Development', false, 0],
  ['TA0001', 'Initial Access', true, 6],
  ['TA0002', 'Execution', true, 4],
  ['TA0003', 'Persistence', false, 0],
  ['TA0004', 'Privilege Escalation', true, 3],
  ['TA0005', 'Defense Evasion', true, 0],
  ['TA0006', 'Credential Access', true, 2],
  ['TA0007', 'Discovery', false, 0],
  ['TA0008', 'Lateral Movement', false, 0],
  ['TA0009', 'Collection', true, 1],
  ['TA0011', 'Command and Control', false, 0],
  ['TA0010', 'Exfiltration', false, 0],
  ['TA0040', 'Impact', true, 2],
];

export const sampleScan: Scan = {
  id: 'sample-scan',
  target: 'juice-shop',
  scope: 'dependencies',
  started_at: '2026-12-01T09:42:00Z',
  structure: { nodes: [], edges: [] },
  paths: [
    {
      states: ['state:none', 'state:auth_bypass', 'state:admin'],
      steps: [
        {
          from: 'state:none',
          to: 'state:auth_bypass',
          kind: 'attack_step',
          attrs: { technique: 'T1190', finding: 'f01' },
        },
        {
          from: 'state:auth_bypass',
          to: 'state:admin',
          kind: 'attack_step',
          attrs: { technique: 'T1078', finding: 'f02' },
        },
      ],
      priority: 7,
    },
  ],
  coverage: {
    tactics: tactics.map(
      ([id, name, reviewed, findings]): TacticCoverage => ({ id, name, reviewed, findings }),
    ),
  },
  findings: { findings: sampleFindings },
};

/** Adapter the skeleton pages read from; swapped for the real API in 019. */
export function getSampleScan(): Scan {
  return sampleScan;
}
