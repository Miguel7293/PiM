// Pure transforms from a scan result to what the graphs page shows: ranked
// attack paths, attack graph elements and the (filtered) structure graph.
import type { AttackPath, Finding, GraphEdge, GraphNode, Scan, Severity } from '../../api/types';

/** Edge attr "basis" of initial-access steps added for exposed dependencies. */
export const EXPOSED_DEPENDENCY = 'exposed dependency';

export const ATTACK_START = 'state:none';

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  none: 1,
  unknown: 0,
};

/** The worse of two severities; unknown only wins over nothing. */
export function worse(a: Severity | undefined, b: Severity): Severity {
  return a === undefined || SEVERITY_RANK[b] > SEVERITY_RANK[a] ? b : a;
}

export function findingIndex(scan: Scan): Map<string, Finding> {
  return new Map((scan.findings?.findings ?? []).map((f) => [f.id, f]));
}

// ---------------------------------------------------------------- attack

export type StateRole = 'start' | 'goal' | 'state';

export interface AttackStateNode {
  id: string;
  role: StateRole;
}

export interface AttackStep {
  /** Stable id for the table. */
  id: string;
  /** The drawn edge (transition) this step belongs to. */
  moveId: string;
  from: string;
  to: string;
  technique: string;
  tactic: string;
  findingId: string;
  capec: string;
  /** The step comes from an exposed production dependency, not a CWE. */
  exposed: boolean;
}

/**
 * All steps between two states, drawn as one edge: real scans have hundreds
 * of parallel steps, which would be unreadable one by one.
 */
export interface AttackMove {
  id: string;
  from: string;
  to: string;
  stepIds: string[];
  /** Distinct techniques, in step order. */
  techniques: string[];
  /** Every step of the move is an exposed-dependency step. */
  exposed: boolean;
}

export interface RankedPath {
  id: string;
  /** 1-based rank shown to the user. */
  rank: number;
  priority: number;
  states: string[];
  stepIds: string[];
  moveIds: string[];
  techniques: string[];
  /** Worst severity of the findings the path relies on. */
  risk: Severity | undefined;
  findingIds: string[];
}

export interface AttackModel {
  states: AttackStateNode[];
  steps: AttackStep[];
  moves: AttackMove[];
  paths: RankedPath[];
}

const stepKey = (e: GraphEdge) =>
  [e.from, e.to, e.attrs?.technique ?? '', e.attrs?.finding ?? ''].join('|');

/**
 * The attack graph and its paths, highest priority first. Steps of a path
 * that are missing from scan.attack (older results) are added to the graph,
 * so every path can be drawn.
 */
export function attackModel(scan: Scan): AttackModel {
  const findings = findingIndex(scan);
  const steps: AttackStep[] = [];
  const moves: AttackMove[] = [];
  const byKey = new Map<string, AttackStep>();
  const moveByPair = new Map<string, AttackMove>();
  const addStep = (edge: GraphEdge) => {
    const key = stepKey(edge);
    const known = byKey.get(key);
    if (known) return known;
    const pair = `${edge.from}|${edge.to}`;
    let move = moveByPair.get(pair);
    if (!move) {
      move = { id: `move-${moves.length}`, from: edge.from, to: edge.to, stepIds: [], techniques: [], exposed: true };
      moves.push(move);
      moveByPair.set(pair, move);
    }
    const attrs = edge.attrs ?? {};
    const step: AttackStep = {
      id: `step-${steps.length}`,
      moveId: move.id,
      from: edge.from,
      to: edge.to,
      technique: attrs.technique ?? '',
      tactic: attrs.tactic ?? '',
      findingId: attrs.finding ?? '',
      capec: attrs.capec ?? '',
      exposed: attrs.basis === EXPOSED_DEPENDENCY,
    };
    steps.push(step);
    byKey.set(key, step);
    move.stepIds.push(step.id);
    if (step.technique && !move.techniques.includes(step.technique)) move.techniques.push(step.technique);
    move.exposed &&= step.exposed;
    return step;
  };

  const goals = new Set<string>();
  const stateIds: string[] = [];
  const seenState = new Set<string>();
  const addState = (id: string) => {
    if (!seenState.has(id)) {
      seenState.add(id);
      stateIds.push(id);
    }
  };
  for (const node of scan.attack?.nodes ?? []) {
    if (node.kind !== 'attack_state') continue;
    addState(node.id);
    if (node.attrs?.goal === 'true') goals.add(node.id);
  }
  for (const edge of scan.attack?.edges ?? []) {
    if (edge.kind === 'attack_step') addStep(edge);
  }

  // The API already sorts by priority; a stable sort keeps its tie order.
  const sorted = (scan.paths ?? [])
    .map((path, index) => ({ path, index }))
    .sort((a, b) => b.path.priority - a.path.priority || a.index - b.index);

  const paths = sorted.map(({ path }, i): RankedPath => {
    for (const state of path.states) addState(state);
    const last = path.states[path.states.length - 1];
    if (last && !scan.attack) goals.add(last);
    return rankedPath(path, i, path.steps.map(addStep), findings);
  });
  for (const step of steps) {
    addState(step.from);
    addState(step.to);
  }

  const states = stateIds.map((id) => ({
    id,
    role: id === ATTACK_START ? 'start' : goals.has(id) ? 'goal' : 'state',
  })) satisfies AttackStateNode[];
  return { states, steps, moves, paths };
}

function rankedPath(path: AttackPath, i: number, steps: AttackStep[], findings: Map<string, Finding>): RankedPath {
  let risk: Severity | undefined;
  const findingIds: string[] = [];
  for (const step of steps) {
    const finding = findings.get(step.findingId);
    if (finding) risk = worse(risk, finding.severity);
    if (step.findingId && !findingIds.includes(step.findingId)) findingIds.push(step.findingId);
  }
  return {
    id: `path-${i}`,
    rank: i + 1,
    priority: path.priority,
    states: path.states,
    stepIds: steps.map((s) => s.id),
    moveIds: steps.map((s) => s.moveId),
    techniques: steps.map((s) => s.technique || '?'),
    risk,
    findingIds,
  };
}

/**
 * The steps of a move to list: those of the selected path first, then by
 * the priority of their finding.
 */
export function moveSteps(model: AttackModel, moveId: string, findings: Map<string, Finding>, path?: RankedPath): AttackStep[] {
  const onPath = new Set(path?.stepIds ?? []);
  const prio = (s: AttackStep) => findings.get(s.findingId)?.score.priority ?? 0;
  return model.steps
    .filter((s) => s.moveId === moveId)
    .sort((a, b) => Number(onPath.has(b.id)) - Number(onPath.has(a.id)) || prio(b) - prio(a));
}

/** The first path that relies on findingId, or the top path. */
export function initialPath(paths: RankedPath[], findingId: string | null): RankedPath | undefined {
  return (findingId ? paths.find((p) => p.findingIds.includes(findingId)) : undefined) ?? paths[0];
}

// ------------------------------------------------------------- structure

export type StructureKind = 'component' | 'entrypoint' | 'direct' | 'transitive';

export interface StructureNode {
  id: string;
  label: string;
  kind: StructureKind;
  version: string;
  /** Used only in development: not reachable in production. */
  dev: boolean;
  severity: Severity | undefined;
  findings: number;
}

export interface StructureEdge {
  id: string;
  from: string;
  to: string;
  kind: GraphEdge['kind'];
}

export interface StructureModel {
  nodes: StructureNode[];
  edges: StructureEdge[];
  /** Nodes before filtering, to say how many are hidden. */
  total: number;
  /** How many nodes have at least one finding. */
  withFindings: number;
}

/** Same rule as the attack graph agent: dev scope without prod. */
function isDev(node: GraphNode): boolean {
  const scopes = (node.attrs?.scope ?? '').split(',').map((s) => s.trim());
  return scopes.includes('dev') && !scopes.includes('prod');
}

/**
 * The structure graph with each node's worst finding severity. With
 * onlyWithFindings, it keeps the nodes with findings and everything on the
 * way to them from a component, plus components and their entry points, so
 * the kept graph stays connected and readable on projects with thousands of
 * dependencies.
 */
export function structureModel(scan: Scan, onlyWithFindings: boolean): StructureModel {
  const graph = scan.structure ?? { nodes: [], edges: [] };
  const severity = new Map<string, Severity>();
  const count = new Map<string, number>();
  for (const f of scan.findings?.findings ?? []) {
    if (f.status === 'unsupported') continue;
    severity.set(f.component_id, worse(severity.get(f.component_id), f.severity));
    count.set(f.component_id, (count.get(f.component_id) ?? 0) + 1);
  }

  const componentIds = new Set(graph.nodes.filter((n) => n.kind === 'component').map((n) => n.id));
  const direct = new Set(
    graph.edges.filter((e) => e.kind === 'depends_on' && componentIds.has(e.from)).map((e) => e.to),
  );

  const all = graph.nodes.map(
    (n): StructureNode => ({
      id: n.id,
      label: n.label,
      kind: n.kind === 'dependency' ? (direct.has(n.id) ? 'direct' : 'transitive') : n.kind === 'entrypoint' ? 'entrypoint' : 'component',
      version: n.attrs?.version ?? '',
      dev: n.kind === 'dependency' && isDev(n),
      severity: severity.get(n.id),
      findings: count.get(n.id) ?? 0,
    }),
  );
  const ids = new Set(all.map((n) => n.id));
  const edges = graph.edges
    .filter((e) => ids.has(e.from) && ids.has(e.to))
    .map((e, i): StructureEdge => ({ id: `edge-${i}`, from: e.from, to: e.to, kind: e.kind }));
  const withFindings = all.filter((n) => n.findings > 0).length;

  if (!onlyWithFindings) return { nodes: all, edges, total: all.length, withFindings };

  const parents = new Map<string, string[]>();
  for (const e of edges) {
    if (e.kind !== 'depends_on') continue;
    const list = parents.get(e.to) ?? [];
    list.push(e.from);
    parents.set(e.to, list);
  }
  const keep = new Set<string>(componentIds);
  const queue = all.filter((n) => n.findings > 0).map((n) => n.id);
  while (queue.length > 0) {
    const id = queue.pop() as string;
    if (keep.has(id) && !componentIds.has(id)) continue;
    keep.add(id);
    for (const parent of parents.get(id) ?? []) if (!keep.has(parent)) queue.push(parent);
  }
  for (const e of edges) if (e.kind === 'exposes' && keep.has(e.from)) keep.add(e.to);

  return {
    nodes: all.filter((n) => keep.has(n.id)),
    edges: edges.filter((e) => keep.has(e.from) && keep.has(e.to)),
    total: all.length,
    withFindings,
  };
}
