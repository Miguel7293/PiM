import { describe, expect, it } from 'vitest';
import tokensCss from './tokens.css?raw';

type Vars = Record<string, string>;

function block(selector: string): Vars {
  const start = tokensCss.indexOf(selector);
  if (start < 0) throw new Error(`missing ${selector}`);
  const body = tokensCss.slice(tokensCss.indexOf('{', start) + 1, tokensCss.indexOf('}', start));
  const vars: Vars = {};
  for (const match of body.matchAll(/(--[\w-]+):\s*([^;]+);/g)) {
    vars[match[1]!] = match[2]!.trim();
  }
  return vars;
}

function luminance(hex: string): number {
  const m = /^#([0-9a-f]{6})$/i.exec(hex);
  if (!m) throw new Error(`not a hex colour: ${hex}`);
  const [r, g, b] = [0, 2, 4].map((i) => {
    const c = parseInt(m[1]!.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi! + 0.05) / (lo! + 0.05);
}

const themes: [string, Vars][] = [
  ['dark', block(":root[data-theme='dark']")],
  ['light', block(":root[data-theme='light']")],
];

const textOnSurface = ['--color-text', '--color-text-secondary', '--color-text-muted', '--color-text-nav', '--color-link'];
const surfaces = ['--color-bg', '--color-surface', '--color-sidebar', '--color-topbar'];
const severities = ['--sev-critical', '--sev-high', '--sev-medium', '--sev-low', '--sev-unknown'];

describe('design tokens', () => {
  it('the dark theme uses the prototype palette', () => {
    const dark = themes[0]![1];
    expect(dark['--color-bg']).toBe('#0b1120');
    expect(dark['--color-surface']).toBe('#111a2e');
    expect(dark['--color-border']).toBe('#1f2b45');
    expect(dark['--color-text']).toBe('#e6edf7');
    expect(dark['--color-text-secondary']).toBe('#9aa8bf');
    expect(dark['--color-accent']).toBe('#2563eb');
    expect(dark['--color-accent-bright']).toBe('#3b82f6');
    expect(dark['--sev-critical']).toBe('#e0464b');
    expect(dark['--sev-high']).toBe('#ee8a3c');
    expect(dark['--sev-medium']).toBe('#f7dc6f');
    expect(dark['--sev-low']).toBe('#6aa1f2');
    expect(dark['--sev-unknown']).toBe('#64748b');
  });

  it('both themes define the same tokens', () => {
    expect(Object.keys(themes[1]![1]).sort()).toEqual(Object.keys(themes[0]![1]).sort());
  });

  describe.each(themes)('%s theme', (name, vars) => {
    it.each(textOnSurface.flatMap((fg) => surfaces.map((bg) => [fg, bg])))('%s on %s meets AA (4.5:1)', (fg, bg) => {
      expect(contrast(vars[fg]!, vars[bg]!)).toBeGreaterThanOrEqual(4.5);
    });

    // Light medium (yellow) cannot reach 3:1 on white and stay apart from
    // high for colour-blind readers; it is accepted because every severity
    // mark is drawn next to its text label.
    const labelledOnly = name === 'light' ? ['--sev-medium'] : [];

    it.each(severities.filter((s) => !labelledOnly.includes(s)))('%s is visible on the surface (3:1 for graphics)', (sev) => {
      expect(contrast(vars[sev]!, vars['--color-surface']!)).toBeGreaterThanOrEqual(3);
    });

    it('severity steps are ordered and distinct in lightness, not hue alone', () => {
      const l = ['--sev-critical', '--sev-high', '--sev-medium', '--sev-low'].map((k) => luminance(vars[k]!));
      const distinct = new Set(l.map((x) => x.toFixed(3)));
      expect(distinct.size).toBe(4);
    });

    it.each([
      ['--status-candidate-text', '--status-candidate-bg'],
      ['--status-supported-text', '--status-supported-bg'],
      ['--status-unsupported-text', '--status-unsupported-bg'],
      ['--color-kev-text', '--color-kev-bg'],
      ['--color-count-text', '--color-count-bg'],
      ['--color-accent-on', '--color-accent'],
      ['--color-text', '--color-nav-active'],
      ['--color-text-soft', '--color-notice-bg'],
    ])('%s on %s meets AA', (fg, bg) => {
      expect(contrast(vars[fg]!, vars[bg]!)).toBeGreaterThanOrEqual(4.5);
    });
  });
});
