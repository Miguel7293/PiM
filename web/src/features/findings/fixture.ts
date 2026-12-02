// A scan result for the findings tests: every severity bucket, status,
// framework and evidence kind, with and without a fixed version.
import type { Evidence, Finding, Scan } from '../../api/types';

const manifest = (pkg: string, version: string): Evidence => ({
  kind: 'manifest',
  source: 'package-lock.json',
  detail: `${pkg} ${version}`,
  location: 'package-lock.json',
});

const dep = (pkg: string, version: string) => `dependency:npm:${pkg}@${version}`;

function finding(partial: Partial<Finding> & Pick<Finding, 'id' | 'package' | 'version' | 'vuln_id' | 'severity'>): Finding {
  return {
    component_id: dep(partial.package ?? '', partial.version ?? ''),
    ecosystem: 'npm',
    score: {},
    evidence: [manifest(partial.package ?? '', partial.version ?? '')],
    status: 'candidate',
    agent: 'osint',
    ...partial,
  };
}

export const jwt = finding({
  id: 'f-jwt',
  package: 'jsonwebtoken',
  version: '0.4.0',
  vuln_id: 'GHSA-c7hr-j4mj-j2w6',
  aliases: ['CVE-2015-9235'],
  summary: 'Verification bypass with an altered token.',
  severity: 'critical',
  status: 'supported',
  score: { cvss: 9.8, cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', epss: 0.71, kev: true, priority: 9.1 },
  techniques: [
    { framework: 'OWASP', id: 'A07', name: 'Identification and Authentication Failures' },
    { framework: 'CWE', id: 'CWE-327', name: 'Use of a Broken or Risky Cryptographic Algorithm' },
    { framework: 'CAPEC', id: 'CAPEC-115', name: 'Authentication Bypass' },
    { framework: 'ATTACK', id: 'T1550', name: 'Use Alternate Authentication Material' },
    { framework: 'CWE', id: 'CWE-327', name: 'Use of a Broken or Risky Cryptographic Algorithm' },
  ],
  evidence: [
    manifest('jsonwebtoken', '0.4.0'),
    { kind: 'advisory', source: 'OSV', detail: 'GHSA-c7hr-j4mj-j2w6', location: 'mirror' },
    { kind: 'version_range', source: 'OSV', detail: 'SEMVER: introduced 0; fixed 5.0.0', location: 'mirror' },
    { kind: 'version_range', source: 'OSV', detail: 'SEMVER: introduced 0; fixed 4.2.2', location: 'mirror' },
    { kind: 'reachability', source: 'recon', detail: 'imported from routes/login.ts', location: 'routes/login.ts' },
    { kind: 'model', source: 'verifier', detail: 'jwt.verify is called without an algorithm list.', location: '' },
  ],
});

export const lodash = finding({
  id: 'f-lodash',
  package: 'lodash',
  version: '4.17.20',
  vuln_id: 'GHSA-35jh-r3h4-6jhm',
  aliases: ['CVE-2021-23337'],
  summary: 'Command injection through template.',
  severity: 'high',
  score: { cvss: 7.2, epss: 0.18, priority: 4 },
  techniques: [
    { framework: 'CWE', id: 'CWE-94', name: 'Code Injection' },
    { framework: 'ATTACK', id: 'T1059', name: 'Command and Scripting Interpreter' },
  ],
  evidence: [
    manifest('lodash', '4.17.20'),
    { kind: 'version_range', source: 'OSV', detail: 'SEMVER: introduced 0; fixed 4.17.21', location: 'mirror' },
  ],
});

export const debug = finding({
  id: 'f-debug',
  package: 'debug',
  version: '2.6.8',
  vuln_id: 'GHSA-gxpj-cx7g-858c',
  summary: 'Regular expression denial of service.',
  severity: 'low',
  score: { cvss: 3.7, epss: 0.01, priority: 0.5 },
  evidence: [
    manifest('debug', '2.6.8'),
    { kind: 'version_range', source: 'OSV', detail: 'SEMVER: introduced 0', location: 'mirror' },
  ],
});

export const minimist = finding({
  id: 'f-minimist',
  package: 'minimist',
  version: '1.2.0',
  vuln_id: 'GHSA-xvch-5gv4-984h',
  aliases: ['CVE-2021-44906'],
  severity: 'unknown',
  score: { epss: 0.9 },
});

export const marked = finding({
  id: 'f-marked',
  package: 'marked',
  version: '0.3.5',
  vuln_id: 'GHSA-xxxx-marked',
  summary: 'Cross-site scripting in links.',
  severity: 'medium',
  status: 'unsupported',
  score: { cvss: 6.1, priority: 2 },
  techniques: [{ framework: 'CWE', id: 'CWE-79', name: 'Cross-site Scripting' }],
});

export const expressJwt = finding({
  id: 'f-ejwt',
  package: 'express-jwt',
  version: '0.1.3',
  vuln_id: 'GHSA-6g6m-m6h5-w9gf',
  aliases: ['CVE-2020-15084'],
  summary: 'Authorization bypass without the algorithms option.',
  severity: 'critical',
  score: { cvss: 9.1, epss: 0.52, priority: 7.5 },
  techniques: [{ framework: 'OWASP', id: 'A01', name: 'Broken Access Control' }],
});

export const allFindings: Finding[] = [debug, marked, jwt, minimist, lodash, expressJwt];

export const fixtureScan: Scan = {
  id: 'scan-2',
  target: '/src/juice-shop',
  scope: 'static',
  started_at: '2026-12-01T09:42:00Z',
  structure: {
    nodes: [
      { id: 'component:juice-shop', kind: 'component', label: 'juice-shop' },
      { id: jwt.component_id, kind: 'dependency', label: 'jsonwebtoken', attrs: { scope: 'prod' } },
      { id: lodash.component_id, kind: 'dependency', label: 'lodash', attrs: { scope: 'prod' } },
      { id: debug.component_id, kind: 'dependency', label: 'debug', attrs: { scope: 'dev' } },
    ],
    edges: [
      { from: 'component:juice-shop', to: jwt.component_id, kind: 'depends_on' },
      { from: 'component:juice-shop', to: debug.component_id, kind: 'depends_on' },
      { from: jwt.component_id, to: lodash.component_id, kind: 'depends_on' },
    ],
  },
  paths: [
    {
      states: ['state:none', 'state:foothold'],
      steps: [{ from: 'state:none', to: 'state:foothold', kind: 'attack_step', attrs: { technique: 'T1550', finding: jwt.id } }],
      priority: 9,
    },
  ],
  findings: { findings: allFindings },
};
