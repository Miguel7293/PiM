import { act, cleanup, fireEvent, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { DashboardData, RiskPoint } from '../../api/dashboard';
import { sampleDashboard } from '../../api/dashboardSample';
import { json } from '../../test/fakeApi';
import { getFakeApi, renderApp, resetPrefs } from '../../test/render';
import { RISK_BANDS, riskLevel } from './labels';

// The first real scan of PiM: 61 stdlib advisories without a rating or CVSS.
function unratedDashboard(id: string): DashboardData {
  const d = sampleDashboard(id);
  const unrated: RiskPoint[] = Array.from({ length: 61 }, (_, i) => ({
    finding_id: `u${i}`,
    package: 'stdlib',
    version: '1.22.0',
    vuln_id: `GO-2024-${1000 + i}`,
    severity: 'unknown',
    cvss: 0,
    epss: 0,
    kev: false,
    priority: 0,
  }));
  const counts = { critical: 0, high: 0, medium: 0, low: 0, unknown: 61 };
  const latest = { ...d.history.at(-1)!, counts };
  return {
    ...d,
    findings_total: 61,
    history: [...d.history.slice(0, -1), latest],
    risk_points: unrated,
  };
}

function serve(dashboard: (id: string) => DashboardData) {
  getFakeApi().on('GET', /^\/api\/projects\/([^/]+)\/dashboard$/, (_, m) => json(dashboard(decodeURIComponent(m[1] ?? ''))));
}

const region = (name: string) => screen.getAllByRole('region', { name })[0]!;

async function openDashboard() {
  renderApp('/');
  await screen.findByRole('region', { name: 'Hallazgos por evaluación' });
}

describe('dashboard with real data', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('the sidebar counts the findings_total of the dashboard', async () => {
    serve(unratedDashboard);
    await openDashboard();
    const nav = screen.getByRole('navigation', { name: 'Navegación principal' });
    const link = within(nav).getByRole('link', { name: /^Hallazgos/ });
    await within(link).findByText('61');
    expect(link.textContent).toContain('61 hallazgos');
  });

  it('the sidebar shows no count when the project has no scan yet', async () => {
    getFakeApi().on('GET', /^\/api\/projects\/[^/]+\/dashboard$/, () => json({ error: 'not found' }, 404));
    renderApp('/');
    await screen.findByText('Este proyecto aún no tiene evaluaciones terminadas');
    const nav = screen.getByRole('navigation', { name: 'Navegación principal' });
    expect(nav.querySelector('.pim-nav__count')).toBeNull();
  });

  it('stacks unknown severity on top, with legend, tooltip and table', async () => {
    serve(unratedDashboard);
    await openDashboard();
    const card = region('Hallazgos por evaluación');
    expect(within(card).getByRole('list', { name: 'Leyenda' }).textContent).toContain('Desconocida');

    const latest = within(card).getAllByRole('img').at(-1)!;
    expect(latest.getAttribute('aria-label')).toMatch(/61 hallazgos.*Desconocida 61/);
    const segments = [...latest.querySelectorAll('.pim-dash-history__seg')];
    expect(segments.map((seg) => seg.getAttribute('data-severity'))).toEqual(['unknown']);
    const earlier = [...within(card).getAllByRole('img')[0]!.querySelectorAll('.pim-dash-history__seg')];
    expect(earlier.map((seg) => seg.getAttribute('data-severity'))).toEqual(['critical', 'high', 'medium', 'low']);

    act(() => latest.focus());
    const tip = within(card).getByRole('tooltip');
    expect(tip.textContent).toContain('61 hallazgos');
    expect(tip.textContent).toContain('Desconocida');

    fireEvent.click(within(card).getByRole('button', { name: 'Ver como tabla' }));
    const table = within(card).getByRole('table');
    expect(within(table).getByRole('columnheader', { name: 'Desconocida' })).toBeTruthy();
    const last = within(table).getAllByRole('row').at(-1)!;
    expect(within(last).getAllByRole('cell').map((c) => c.textContent)).toEqual(
      expect.arrayContaining(['61']),
    );
  });

  it('does not plot findings without CVSS and says how many there are', async () => {
    serve((id) => {
      const d = unratedDashboard(id);
      return { ...d, risk_points: [...sampleDashboard(id).risk_points, ...d.risk_points] };
    });
    await openDashboard();
    const card = region('Severidad vs. probabilidad');
    expect(within(card).getAllByRole('img')).toHaveLength(20);
    expect(within(card).getByTestId('scatter-unplaced').textContent).toBe(
      '61 hallazgos sin CVSS (no se pueden ubicar)',
    );
    fireEvent.click(within(card).getByRole('button', { name: 'Ver como tabla' }));
    expect(within(card).getAllByText('Sin CVSS')).toHaveLength(61);
  });

  it('has no unplaced note when every finding has a CVSS', async () => {
    await openDashboard();
    expect(within(region('Severidad vs. probabilidad')).queryByTestId('scatter-unplaced')).toBeNull();
  });

  it('prints the documented risk bands in Spanish and English', async () => {
    await openDashboard();
    // The scale is the risk index's tooltip and part of its accessible name.
    const scale = (text: string | null) => text?.match(/(Escala|Scale): .*$/)?.[0];
    expect(scale(screen.getByTestId('risk').getAttribute('title'))).toBe(
      'Escala: 0–39 Bajo · 40–69 Medio · 70–89 Alto · 90–100 Crítico',
    );
    fireEvent.click(screen.getByRole('button', { name: 'EN' }));
    expect(scale(screen.getByTestId('risk').getAttribute('aria-label'))).toBe(
      'Scale: 0–39 Low · 40–69 Medium · 70–89 High · 90–100 Critical',
    );
  });
});

describe('risk bands', () => {
  it('every band edge maps to its level', () => {
    const edges = RISK_BANDS.flatMap((b) => [
      [b.min, b.level],
      [b.max, b.level],
    ]);
    expect(edges.map(([score]) => riskLevel(score as number))).toEqual(edges.map(([, level]) => level));
    expect([0, 39, 40, 69, 70, 89, 90, 100].map(riskLevel)).toEqual([
      'low', 'low', 'medium', 'medium', 'high', 'high', 'critical', 'critical',
    ]);
  });

  it('cover 0-100 without gaps', () => {
    expect(RISK_BANDS[0]!.min).toBe(0);
    expect(RISK_BANDS.at(-1)!.max).toBe(100);
    for (let i = 1; i < RISK_BANDS.length; i++) expect(RISK_BANDS[i]!.min).toBe(RISK_BANDS[i - 1]!.max + 1);
  });
});

// Outside tests, the dashboard comes from the API only.
const appSources = import.meta.glob<string>(['../../**/*.{ts,tsx}', '!../../**/*.test.{ts,tsx}', '!../../test/**'], {
  query: '?raw',
  import: 'default',
  eager: true,
});

describe('sample data', () => {
  it('no app module imports dashboardSample', () => {
    expect(Object.keys(appSources).length).toBeGreaterThan(20);
    const offenders = Object.entries(appSources)
      .filter(([file, text]) => !file.endsWith('/dashboardSample.ts') && /dashboardSample['"]/.test(text))
      .map(([file]) => file);
    expect(offenders).toEqual([]);
  });
});
