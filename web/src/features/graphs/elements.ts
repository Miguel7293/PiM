// Cytoscape elements, stylesheets and layouts for both graphs. Colours come
// from the design tokens (see colors.ts); meaning never rests on colour
// alone: shapes, line styles and labels repeat it.
import type { ElementDefinition, LayoutOptions, NodeSingular, StylesheetJson } from 'cytoscape';
import type { I18nValue } from '../../i18n/I18nProvider';
import { stateName } from '../dashboard/labels';
import { severityTone, type GraphColors } from './colors';
import { ATTACK_START, type AttackModel, type StructureKind, type StructureModel } from './model';

type T = I18nValue['t'];

const SEVERITY_CLASSES = ['critical', 'high', 'medium', 'low', 'unknown'] as const;

// ----------------------------------------------------------------- attack

// Known states left to right, in the order an attacker gains them.
const STATE_POSITIONS: Record<string, { x: number; y: number }> = {
  'state:none': { x: 0, y: 150 },
  'state:foothold': { x: 230, y: 150 },
  'state:privileged': { x: 460, y: 20 },
  'state:code-exec': { x: 690, y: 150 },
  'state:data': { x: 920, y: 50 },
  'state:impact': { x: 920, y: 250 },
};

/** "T1059" / "T1059, T1203" / "T1059, T1203 +4". */
export function techniqueSummary(techniques: string[]): string {
  const shown = techniques.slice(0, 2).join(', ');
  return techniques.length > 2 ? `${shown} +${techniques.length - 2}` : shown;
}

export function attackElements(model: AttackModel, t: T): ElementDefinition[] {
  const preset = model.states.every((s) => s.id in STATE_POSITIONS);
  return [
    ...model.states.map((s): ElementDefinition => {
      const position = preset ? STATE_POSITIONS[s.id] : undefined;
      return {
        data: { id: s.id, label: stateName(t, s.id) },
        classes: s.role,
        ...(position ? { position: { ...position } } : {}),
      };
    }),
    ...model.moves.map(
      (m): ElementDefinition => ({
        data: { id: m.id, source: m.from, target: m.to, label: techniqueSummary(m.techniques) },
        classes: m.exposed ? 'exposed' : undefined,
      }),
    ),
  ];
}

/** Fixed positions for PiM's own states; a tree for anything else. */
export function attackLayout(model: AttackModel): LayoutOptions {
  if (model.states.every((s) => s.id in STATE_POSITIONS)) return { name: 'preset' };
  return { name: 'breadthfirst', directed: true, roots: [ATTACK_START], spacingFactor: 1.15 };
}

export function attackStyle(c: GraphColors): StylesheetJson {
  return [
    {
      selector: 'node',
      style: {
        shape: 'round-rectangle',
        width: 180,
        height: 60,
        'background-color': c.surface,
        'border-width': 2,
        'border-color': c.border,
        label: 'data(label)',
        color: c.text,
        'font-family': 'Inter, system-ui, sans-serif',
        'font-size': 14,
        'font-weight': 600,
        'text-wrap': 'wrap',
        'text-max-width': '160px',
        'text-valign': 'center',
        'text-halign': 'center',
      },
    },
    { selector: 'node.start', style: { shape: 'ellipse', 'border-color': c.accent } },
    {
      selector: 'node.goal',
      style: { shape: 'octagon', width: 190, height: 70, 'border-width': 4, 'border-color': c.critical },
    },
    {
      selector: 'edge',
      style: {
        'curve-style': 'bezier',
        width: 2,
        'line-color': c.border,
        'target-arrow-shape': 'triangle',
        'target-arrow-color': c.border,
        label: 'data(label)',
        color: c.textSecondary,
        'font-family': "'JetBrains Mono', ui-monospace, monospace",
        'font-size': 12,
        'text-background-color': c.bg,
        'text-background-opacity': 1,
        'text-background-padding': '2px',
      },
    },
    { selector: 'edge.exposed', style: { 'line-style': 'dashed' } },
    { selector: '.dim', style: { opacity: 0.2 } },
    { selector: 'node.on', style: { 'border-color': c.accent, 'border-width': 3 } },
    { selector: 'node.goal.on', style: { 'border-color': c.critical, 'border-width': 5 } },
    {
      selector: 'edge.on',
      style: { width: 3.5, 'line-color': c.accent, 'target-arrow-color': c.accent, color: c.text, 'z-index': 5 },
    },
    {
      selector: 'edge.picked',
      style: { width: 5, 'line-color': c.focus, 'target-arrow-color': c.focus, color: c.text, 'z-index': 10 },
    },
  ];
}

// -------------------------------------------------------------- structure

const LEVEL: Record<StructureKind, number> = { component: 4, entrypoint: 3, direct: 2, transitive: 1 };

/** Above this many nodes the graph is drawn compact, labels only on zoom. */
export const LARGE_GRAPH = 400;

export function structureElements(model: StructureModel, t: T): ElementDefinition[] {
  return [
    ...model.nodes.map((n): ElementDefinition => {
      const name = n.version ? `${n.label} ${n.version}` : n.label;
      const classes: string[] = [n.kind];
      if (n.dev) classes.push('dev');
      if (n.severity) classes.push('vuln', SEVERITY_CLASSES.find((s) => s === n.severity) ?? 'unknown');
      return {
        data: {
          id: n.id,
          label: n.severity ? `${name}\n${t(`severity.${n.severity}`)}` : name,
          level: LEVEL[n.kind],
        },
        classes: classes.join(' '),
      };
    }),
    ...model.edges.map(
      (e): ElementDefinition => ({ data: { id: e.id, source: e.from, target: e.to }, classes: e.kind }),
    ),
  ];
}

/**
 * Rings by node type: components in the middle, then entry points, direct
 * and transitive dependencies. A tree is far too wide for real projects,
 * and a concentric layout stays linear in the number of nodes.
 */
export function structureLayout(model: StructureModel): LayoutOptions {
  return {
    name: 'concentric',
    concentric: (node: NodeSingular) => Number(node.data('level')),
    levelWidth: () => 1,
    // Room for the labels on readable graphs; compact when there are many.
    minNodeSpacing: model.nodes.length > LARGE_GRAPH ? 6 : 34,
  };
}

export function structureStyle(c: GraphColors): StylesheetJson {
  return [
    {
      selector: 'node',
      style: {
        shape: 'ellipse',
        width: 18,
        height: 18,
        'background-color': c.muted,
        'border-width': 0,
        label: 'data(label)',
        color: c.textSecondary,
        'font-family': 'Inter, system-ui, sans-serif',
        'font-size': 10,
        'text-wrap': 'wrap',
        'text-valign': 'bottom',
        'text-margin-y': 4,
        'min-zoomed-font-size': 7,
      },
    },
    {
      selector: 'node.component',
      style: { shape: 'round-rectangle', width: 36, height: 36, 'background-color': c.accent, color: c.text, 'font-size': 12, 'font-weight': 700 },
    },
    { selector: 'node.entrypoint', style: { shape: 'diamond', width: 22, height: 22, 'background-color': c.ok } },
    { selector: 'node.transitive', style: { width: 12, height: 12 } },
    { selector: 'node.dev', style: { opacity: 0.4 } },
    { selector: 'node.vuln', style: { 'border-width': 4, color: c.text, 'font-weight': 600 } },
    ...(['critical', 'high', 'medium', 'low', 'unknown'] as const).map((s) => ({
      selector: `node.vuln.${s}`,
      style: { 'border-color': severityTone(c, s) },
    })),
    { selector: 'edge', style: { 'curve-style': 'haystack', width: 1, 'line-color': c.divider } },
    {
      selector: 'edge.exposes',
      style: { 'curve-style': 'straight', 'line-style': 'dashed', 'line-color': c.ok, 'target-arrow-shape': 'triangle', 'target-arrow-color': c.ok },
    },
  ];
}
