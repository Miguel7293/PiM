import { act, cleanup, fireEvent, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as api from '../../api/dashboard';
import { renderApp, resetPrefs } from '../../test/render';
import { formatters } from './format';
import { riskLevel, stateName, tacticName } from './labels';
import { cveAlias } from './PriorityCard';

async function openDashboard() {
  renderApp('/');
  await screen.findByRole('region', { name: 'Hallazgos por evaluación' });
}

// The card comes before any table region it holds with the same name.
const region = (name: string | RegExp) => screen.getAllByRole('region', { name })[0]!;

describe('main dashboard', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('shows the heading with target, last run and the potential-findings notice', async () => {
    await openDashboard();
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Dashboard de evaluación');
    const meta = document.querySelector('.pim-dash-head__meta')!;
    expect(meta.textContent).toMatch(/^Objetivo \/src\/juice-shop · Última ejecución: .* \(1 min 12 s\)$/);
    expect(screen.getByRole('note').textContent).toMatch(/potenciales/);
    expect(screen.getByRole('link', { name: 'Ver informe completo' }).getAttribute('href')).toBe('/reports');
  });

  it('shows the risk index with its level and the five KPI tiles', async () => {
    await openDashboard();
    const kpis = region('Indicadores');
    // One image only: the risk index (the end-to-end test relies on it).
    const risk = within(kpis).getByRole('img');
    expect(risk.getAttribute('aria-label')).toMatch(/^Puntuación de riesgo 78 de 100, Alto\./);
    expect(risk.textContent).toBe('Índice de riesgo78Alto');
    const tiles: [string, string, string][] = [
      ['critical', '2', 'Crítica'],
      ['high', '5', 'Alta'],
      ['kev', '1', 'CISA KEV'],
      ['fixable', '17', '85 % de los hallazgos'],
      ['unassessed', '3', 'versiones sin resolver'],
    ];
    for (const [key, value, note] of tiles) {
      const tile = screen.getByTestId(`kpi-${key}`);
      expect(tile.querySelector('.pim-kpi__value')?.textContent).toBe(value);
      expect(tile.querySelector('.pim-dash-kpi__note')?.textContent).toBe(note);
    }
    expect(screen.getByTestId('kpi-critical').querySelector('[title]')?.getAttribute('title')).toMatch(/Atiéndela primero/);
  });

  it('renders every section with the sample data', async () => {
    await openDashboard();
    const history = region('Hallazgos por evaluación');
    const bars = within(history).getAllByRole('img');
    expect(bars).toHaveLength(8);
    expect(history.querySelectorAll('.pim-dash-history__total')[7]?.textContent).toBe('20');
    expect(history.querySelector('.pim-dash-history__row--latest')).toBe(bars[7]!.parentElement);

    const scatter = region('Severidad vs. probabilidad');
    expect(within(scatter).getAllByRole('img')).toHaveLength(20);
    expect(within(scatter).getByText('ATENDER YA')).toBeTruthy();
    expect(scatter.textContent).toContain('EPSS (X) · CVSS (Y)');

    const priority = region('Hallazgos prioritarios');
    expect(within(priority).getAllByRole('row')).toHaveLength(8);
    expect(priority.textContent).toContain('CVE-2015-9235');
    expect(priority.textContent).toContain('≥ 4.2.2');
    expect(priority.textContent).toContain('sin corrección');
    expect(priority.textContent).toContain('Con evidencia');
    expect(within(priority).getByRole('link', { name: 'Ver los 20 hallazgos' }).getAttribute('href')).toBe('/findings');

    const path = region('Ruta de ataque principal');
    expect(within(path).getAllByRole('listitem')).toHaveLength(5);
    expect(path.textContent).toContain('T1190');
    expect(path.textContent).toContain('jsonwebtoken@0.4.0');
    expect(path.textContent).not.toContain('state:');
    expect(within(path).getByRole('link', { name: 'Abrir grafo completo (2 rutas)' }).getAttribute('href')).toBe('/paths');

    // Only the six tactics with findings, in matrix order.
    const coverage = region('Cobertura MITRE ATT&CK');
    const tactics = within(coverage).getAllByRole('listitem');
    expect(tactics.map((li) => li.querySelector('.pim-dash-tactic__id')?.textContent)).toEqual([
      'TA0001', 'TA0002', 'TA0004', 'TA0006', 'TA0009', 'TA0040',
    ]);
    expect(tactics[0]!.getAttribute('aria-label')).toBe('Acceso inicial: 6 hallazgos');
    expect(coverage.textContent).toContain('8 de 15 tácticas revisadas');

    // OWASP: categories with findings, most first.
    const owasp = within(region('OWASP Top 10 (2021)')).getAllByRole('listitem');
    expect(owasp.map((li) => li.querySelector('.pim-dash-owasp__code')?.textContent)).toEqual([
      'A06', 'A03', 'A01', 'A07', 'A02', 'A08', 'A05',
    ]);

    const mirrors = region('Bases locales');
    expect(within(mirrors).getAllByRole('listitem')).toHaveLength(5);
    expect(mirrors.textContent).toContain('hace 2 horas');
    expect(mirrors.textContent).toContain('desactualizada');

    expect(within(region('Componentes más afectados')).getAllByRole('img').length).toBeGreaterThan(0);
    expect(region('Agentes · última ejecución').textContent).toContain('1124 dependencias · 4 entradas');
    expect(within(region('Agentes · última ejecución')).getAllByRole('img', { name: 'Terminado' })).toHaveLength(6);
    const recent = region('Evaluaciones recientes');
    expect(within(recent).getAllByRole('row')).toHaveLength(5);
    expect(recent.textContent).toContain('Local (Ollama)');
    expect(recent.textContent).toContain('Fallida');
  });

  it('shows no fabricated data from the design mock-up', async () => {
    await openDashboard();
    const main = screen.getByRole('main').textContent ?? '';
    for (const made of ['Abierto', 'En revisión', '/tcp', '/rest/', 'v1.4']) expect(main).not.toContain(made);
  });

  it('the history chart has a tooltip on hover and on keyboard focus', async () => {
    await openDashboard();
    const chart = region('Hallazgos por evaluación');
    const bars = within(chart).getAllByRole('img');
    fireEvent.mouseEnter(bars[0]!);
    expect(within(chart).getByRole('tooltip').textContent).toMatch(/26 hallazgos/);
    fireEvent.mouseLeave(bars[0]!);
    expect(within(chart).queryByRole('tooltip')).toBeNull();

    const last = bars.at(-1)!;
    act(() => last.focus());
    expect(document.activeElement).toBe(last);
    const tip = within(chart).getByRole('tooltip');
    expect(tip.textContent).toMatch(/20 hallazgos/);
    expect(tip.textContent).toContain('Crítica');
    expect(last.getAttribute('aria-describedby')).toBe(tip.id);
    fireEvent.keyDown(last, { key: 'Escape' });
    expect(within(chart).queryByRole('tooltip')).toBeNull();
  });

  it('the scatter chart has a tooltip on keyboard focus', async () => {
    await openDashboard();
    const chart = region('Severidad vs. probabilidad');
    const point = within(chart).getAllByRole('img')[0]!;
    act(() => point.focus());
    expect(within(chart).getByRole('tooltip').textContent).toContain('CVSS');
  });

  it.each([
    'Hallazgos por evaluación',
    'Severidad vs. probabilidad',
    'Cobertura MITRE ATT&CK',
    'OWASP Top 10 (2021)',
    'Componentes más afectados',
  ])('"%s" can be viewed as a table and back', async (name) => {
    await openDashboard();
    const card = region(name);
    expect(within(card).queryByRole('table')).toBeNull();
    fireEvent.click(within(card).getByRole('button', { name: 'Ver como tabla' }));
    const table = within(card).getByRole('table');
    expect(within(table).getAllByRole('row').length).toBeGreaterThan(1);
    fireEvent.click(within(card).getByRole('button', { name: 'Ver como gráfico' }));
    expect(within(card).queryByRole('table')).toBeNull();
  });

  it('the coverage table keeps every tactic, reviewed or not', async () => {
    await openDashboard();
    const card = region('Cobertura MITRE ATT&CK');
    fireEvent.click(within(card).getByRole('button', { name: 'Ver como tabla' }));
    expect(within(within(card).getByRole('table')).getAllByRole('row')).toHaveLength(16);
    expect(card.textContent).toContain('Sigilo');
  });

  it('switching to English translates the heading, tactics, OWASP and path states', async () => {
    await openDashboard();
    expect(screen.getByText('Acceso inicial')).toBeTruthy();
    expect(screen.getByText('Inyección')).toBeTruthy();
    expect(screen.getByText('Ejecución de código en el servidor')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'EN' }));
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Assessment dashboard');
    expect(screen.getByRole('region', { name: 'MITRE ATT&CK coverage' })).toBeTruthy();
    expect(screen.getByText('Initial Access')).toBeTruthy();
    expect(screen.getByText('Injection')).toBeTruthy();
    expect(screen.getByText('Code execution on the server')).toBeTruthy();
    expect(screen.getByRole('link', { name: 'View all 20 findings' })).toBeTruthy();
    expect(screen.queryByText('Acceso inicial')).toBeNull();
    expect(screen.getAllByRole('button', { name: 'View as table' })).toHaveLength(5);
  });

  it('shows an error state when the data cannot be loaded', async () => {
    vi.spyOn(api, 'getDashboard').mockRejectedValue(new Error('down'));
    renderApp('/');
    expect(await screen.findByText('No se pudo cargar el dashboard.')).toBeTruthy();
  });
});

describe('cveAlias', () => {
  it('takes the CVE from the aliases only when vuln_id is not one', () => {
    expect(cveAlias({ vuln_id: 'GHSA-5mrr-rgp6-x4gr', aliases: ['GHSA-x', 'CVE-2020-28496'] })).toBe('CVE-2020-28496');
    expect(cveAlias({ vuln_id: 'CVE-2015-9235', aliases: ['CVE-2015-9235'] })).toBeUndefined();
    expect(cveAlias({ vuln_id: 'GO-2024-1000' })).toBeUndefined();
  });
});

describe('dashboard labels and formats', () => {
  const t = (key: string) => key;

  it('falls back to the API value for unknown IDs', () => {
    expect(tacticName(t as never, 'TA9999', 'Future Tactic')).toBe('Future Tactic');
    expect(stateName(t as never, 'state:unknown-goal')).toBe('unknown-goal');
  });

  it('maps risk scores to levels', () => {
    expect([95, 78, 50, 10].map(riskLevel)).toEqual(['critical', 'high', 'medium', 'low']);
  });

  it('formats durations, percentages and ages per language', () => {
    const tr = (key: string, vars?: Record<string, string | number>) =>
      key === 'duration.seconds' ? `${vars?.value} s` : `${vars?.min} min ${vars?.sec} s`;
    const es = formatters('es', tr as never);
    const en = formatters('en', tr as never);
    expect(es.duration(2100)).toBe('2,1 s');
    expect(en.duration(2100)).toBe('2.1 s');
    expect(es.duration(72_000)).toBe('1 min 12 s');
    expect(en.percent(0.71)).toBe('71%');
    expect(en.age('2026-12-01T07:40:00Z', '2026-12-01T09:43:12Z')).toBe('2 hours ago');
    expect(es.age('2026-11-28T09:00:00Z', '2026-12-01T09:43:12Z')).toBe('hace 3 días');
  });
});
