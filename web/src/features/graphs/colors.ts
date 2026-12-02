// Cytoscape draws on a canvas and cannot read CSS variables, so the graph
// stylesheets get the design tokens' current values from here.
import type { Severity } from '../../api/types';

const TOKENS = {
  bg: '--color-surface-sunken',
  surface: '--color-surface',
  surfaceHover: '--color-surface-hover',
  border: '--color-border-strong',
  divider: '--color-border',
  text: '--color-text',
  textSecondary: '--color-text-secondary',
  muted: '--color-text-muted',
  accent: '--color-accent-bright',
  focus: '--color-focus',
  ok: '--color-ok',
  critical: '--sev-critical',
  high: '--sev-high',
  medium: '--sev-medium',
  low: '--sev-low',
  unknown: '--sev-unknown',
} as const;

export type GraphColors = Record<keyof typeof TOKENS, string>;

// Only used if the stylesheet is missing (tests without CSS).
const FALLBACK = '#7c8ba5';

export function readColors(root: Element = document.documentElement): GraphColors {
  const style = getComputedStyle(root);
  const colors = {} as GraphColors;
  for (const [name, variable] of Object.entries(TOKENS) as [keyof typeof TOKENS, string][]) {
    colors[name] = style.getPropertyValue(variable).trim() || FALLBACK;
  }
  return colors;
}

export function severityTone(colors: GraphColors, severity: Severity): string {
  switch (severity) {
    case 'critical':
    case 'high':
    case 'medium':
    case 'low':
      return colors[severity];
    default:
      return colors.unknown;
  }
}
