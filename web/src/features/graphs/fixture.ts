// A scan result for the graphs tests: two attack paths (one starting with an
// exposed-dependency step) over six steps in five transitions, and a structure graph with entry points, direct,
// transitive and dev dependencies, most of them without findings.
import type { Finding, GraphEdge, GraphNode, Scan } from '../../api/types';

const dep = (pkg: string, version: string) => `dependency:npm:${pkg}@${version}`;

function finding(id: string, pkg: string, version: string, severity: Finding['severity'], priority: number): Finding {
  return {
    id,
    component_id: dep(pkg, version),
    ecosystem: 'npm',
    package: pkg,
    version,
    vuln_id: `GHSA-${id}`,
    severity,
    score: { priority },
    techniques: [{ framework: 'ATTACK', id: 'T1059', name: 'Command and Scripting Interpreter' }],
    evidence: [],
    status: 'supported',
    agent: 'osint',
  };
}

export const jwt = finding('jwt', 'jsonwebtoken', '0.4.0', 'critical', 9);
export const lodash = finding('lodash', 'lodash', '4.17.20', 'high', 6);
export const marked = finding('marked', 'marked', '0.3.5', 'medium', 3);
export const mocha = finding('mocha', 'mocha', '5.0.0', 'low', 1);

const step = (from: string, to: string, technique: string, tactic: string, f: Finding, extra: Record<string, string> = {}): GraphEdge => ({
  from,
  to,
  kind: 'attack_step',
  attrs: { technique, tactic, finding: f.id, capec: 'CAPEC-242', ...extra },
});

const exposed = step('state:none', 'state:foothold', 'T1190', 'TA0001', jwt, { basis: 'exposed dependency' });
delete exposed.attrs?.capec;
const viaMarked = step('state:none', 'state:foothold', 'T1189', 'TA0001', marked);
const exec = step('state:foothold', 'state:code-exec', 'T1059', 'TA0002', lodash);
const collect = step('state:code-exec', 'state:data', 'T1005', 'TA0009', lodash);
const escalate = step('state:foothold', 'state:privileged', 'T1078', 'TA0004', marked);
const privExec = step('state:privileged', 'state:code-exec', 'T1059', 'TA0002', lodash);

const states: GraphNode[] = [
  { id: 'state:none', kind: 'attack_state', label: 'Internet, no access' },
  { id: 'state:foothold', kind: 'attack_state', label: 'Initial access' },
  { id: 'state:privileged', kind: 'attack_state', label: 'Privileged' },
  { id: 'state:code-exec', kind: 'attack_state', label: 'Code execution' },
  { id: 'state:data', kind: 'attack_state', label: 'Access to data', attrs: { goal: 'true' } },
  { id: 'state:impact', kind: 'attack_state', label: 'Impact', attrs: { goal: 'true' } },
];

/** Dependencies with no findings, to make the unfiltered graph bigger. */
export const CLEAN_DEPS = 30;

const app = 'component:npm:juice-shop';
const clean = Array.from({ length: CLEAN_DEPS }, (_, i) => dep(`clean-${i}`, '1.0.0'));

export const graphsScan: Scan = {
  id: 'scan-g',
  target: '/src/juice-shop',
  scope: 'static',
  started_at: '2026-12-01T09:42:00Z',
  structure: {
    nodes: [
      { id: app, kind: 'component', label: 'juice-shop', attrs: { ecosystem: 'npm' } },
      { id: 'entrypoint:npm:server.ts', kind: 'entrypoint', label: 'server.ts' },
      { id: dep('express', '4.17.1'), kind: 'dependency', label: 'express', attrs: { scope: 'prod', version: '4.17.1' } },
      { id: jwt.component_id, kind: 'dependency', label: 'jsonwebtoken', attrs: { scope: 'prod', version: '0.4.0' } },
      { id: lodash.component_id, kind: 'dependency', label: 'lodash', attrs: { scope: 'prod', version: '4.17.20' } },
      { id: marked.component_id, kind: 'dependency', label: 'marked', attrs: { scope: 'prod', version: '0.3.5' } },
      { id: mocha.component_id, kind: 'dependency', label: 'mocha', attrs: { scope: 'dev', version: '5.0.0' } },
      ...clean.map((id, i): GraphNode => ({ id, kind: 'dependency', label: `clean-${i}`, attrs: { scope: 'prod', version: '1.0.0' } })),
    ],
    edges: [
      { from: app, to: 'entrypoint:npm:server.ts', kind: 'exposes' },
      { from: app, to: dep('express', '4.17.1'), kind: 'depends_on' },
      { from: app, to: jwt.component_id, kind: 'depends_on' },
      { from: app, to: mocha.component_id, kind: 'depends_on' },
      // lodash is transitive: juice-shop -> express -> lodash.
      { from: dep('express', '4.17.1'), to: lodash.component_id, kind: 'depends_on' },
      { from: dep('express', '4.17.1'), to: marked.component_id, kind: 'depends_on' },
      ...clean.map((id): GraphEdge => ({ from: app, to: id, kind: 'depends_on' })),
    ],
  },
  attack: { nodes: states, edges: [exposed, viaMarked, exec, collect, escalate, privExec] },
  // Deliberately out of order: the page ranks by priority.
  paths: [
    {
      states: ['state:none', 'state:foothold', 'state:privileged', 'state:code-exec', 'state:data'],
      steps: [viaMarked, escalate, privExec, collect],
      priority: 6,
    },
    { states: ['state:none', 'state:foothold', 'state:code-exec', 'state:data'], steps: [exposed, exec, collect], priority: 9 },
  ],
  findings: { findings: [jwt, lodash, marked, mocha] },
};

export const noPathsScan: Scan = { ...graphsScan, attack: { nodes: states, edges: [] }, paths: [] };
