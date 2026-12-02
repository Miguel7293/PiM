import { describe, expect, it } from 'vitest';
import type { Scan } from '../../api/types';
import { CLEAN_DEPS, graphsScan, jwt, lodash, marked } from './fixture';
import { techniqueSummary } from './elements';
import { attackModel, findingIndex, initialPath, moveSteps, structureModel, worse } from './model';

describe('attackModel', () => {
  const model = attackModel(graphsScan);

  it('ranks paths by priority and maps their steps to graph edges', () => {
    expect(model.paths.map((p) => [p.rank, p.priority])).toEqual([
      [1, 9],
      [2, 6],
    ]);
    expect(model.paths[0]!.stepIds).toEqual(['step-0', 'step-2', 'step-3']);
    expect(model.paths[0]!.moveIds).toEqual(['move-0', 'move-1', 'move-2']);
    expect(model.paths[1]!.moveIds).toEqual(['move-0', 'move-3', 'move-4', 'move-2']);
    expect(model.paths[0]!.techniques).toEqual(['T1190', 'T1059', 'T1005']);
    expect(model.paths[0]!.risk).toBe('critical');
    expect(model.paths[1]!.risk).toBe('high');
    expect(model.paths[1]!.findingIds).toEqual([marked.id, lodash.id]);
  });

  it('marks start, goals and exposed-dependency steps', () => {
    const role = Object.fromEntries(model.states.map((s) => [s.id, s.role]));
    expect(role['state:none']).toBe('start');
    expect(role['state:data']).toBe('goal');
    expect(role['state:impact']).toBe('goal');
    expect(role['state:foothold']).toBe('state');
    expect(model.steps.filter((s) => s.exposed).map((s) => s.technique)).toEqual(['T1190']);
    expect(model.steps[0]!.tactic).toBe('TA0001');
  });

  it('groups parallel steps into one move per pair of states', () => {
    expect(model.steps).toHaveLength(6);
    expect(model.moves).toHaveLength(5);
    const first = model.moves[0]!;
    expect([first.from, first.to]).toEqual(['state:none', 'state:foothold']);
    expect(first.stepIds).toEqual(['step-0', 'step-1']);
    expect(first.techniques).toEqual(['T1190', 'T1189']);
    // Mixed with a CWE step, the move is not drawn as exposed-only.
    expect(first.exposed).toBe(false);
  });

  it('lists the steps of a move, the selected path first', () => {
    const findings = findingIndex(graphsScan);
    expect(moveSteps(model, 'move-0', findings).map((s) => s.id)).toEqual(['step-0', 'step-1']);
    expect(moveSteps(model, 'move-0', findings, model.paths[1]).map((s) => s.id)).toEqual(['step-1', 'step-0']);
  });

  it('summarises techniques on the edge label', () => {
    expect(techniqueSummary(['T1059'])).toBe('T1059');
    expect(techniqueSummary(['T1059', 'T1203'])).toBe('T1059, T1203');
    expect(techniqueSummary(['T1059', 'T1203', 'T1190', 'T1005'])).toBe('T1059, T1203 +2');
  });

  it('draws path steps that the attack graph lacks', () => {
    const old: Scan = { ...graphsScan, attack: undefined };
    const m = attackModel(old);
    expect(m.steps).toHaveLength(6);
    expect(m.states.find((s) => s.id === 'state:data')?.role).toBe('goal');
  });

  it('picks the first path that uses a finding', () => {
    expect(initialPath(model.paths, marked.id)?.rank).toBe(2);
    expect(initialPath(model.paths, jwt.id)?.rank).toBe(1);
    expect(initialPath(model.paths, 'nope')?.rank).toBe(1);
    expect(initialPath([], null)).toBeUndefined();
  });
});

describe('structureModel', () => {
  it('classifies nodes and keeps the worst severity', () => {
    const all = structureModel(graphsScan, false);
    const byLabel = Object.fromEntries(all.nodes.map((n) => [n.label, n]));
    expect(all.total).toBe(7 + CLEAN_DEPS);
    expect(all.nodes).toHaveLength(all.total);
    expect(byLabel['juice-shop']!.kind).toBe('component');
    expect(byLabel['server.ts']!.kind).toBe('entrypoint');
    expect(byLabel.jsonwebtoken!.kind).toBe('direct');
    expect(byLabel.lodash!.kind).toBe('transitive');
    expect(byLabel.mocha!.dev).toBe(true);
    expect(byLabel.jsonwebtoken!.severity).toBe('critical');
    expect(byLabel.express!.severity).toBeUndefined();
    expect(all.withFindings).toBe(4);
  });

  it('keeps nodes with findings, their parents, components and entry points', () => {
    const kept = structureModel(graphsScan, true);
    expect(kept.nodes.map((n) => n.label).sort()).toEqual(
      ['express', 'jsonwebtoken', 'juice-shop', 'lodash', 'marked', 'mocha', 'server.ts'].sort(),
    );
    expect(kept.total).toBe(7 + CLEAN_DEPS);
    // Every kept edge joins two kept nodes.
    const ids = new Set(kept.nodes.map((n) => n.id));
    for (const e of kept.edges) expect(ids.has(e.from) && ids.has(e.to)).toBe(true);
  });

  it('ignores dismissed findings', () => {
    const scan: Scan = {
      ...graphsScan,
      findings: { findings: [{ ...jwt, status: 'unsupported' }] },
    };
    expect(structureModel(scan, false).withFindings).toBe(0);
  });
});

describe('worse', () => {
  it('orders severities', () => {
    expect(worse(undefined, 'low')).toBe('low');
    expect(worse('low', 'critical')).toBe('critical');
    expect(worse('high', 'unknown')).toBe('high');
  });
});
