import { act, cleanup, fireEvent, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as api from '../../api/dashboard';
import { renderApp, resetPrefs } from '../../test/render';
import { formatters } from './format';
import { riskLevel, stateName, tacticName } from './labels';

async function openDashboard() {
  renderApp('/');
  await screen.findByRole('region', { name: 'Hallazgos por evaluación' });
}

// The card comes before any table region it holds with the same name.
const region = (name: string | RegExp) => screen.getAllByRole('region', { name })[0]!;

describe('main dashboard', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('shows the potential-findings notice and the latest scan', async () => {
    await openDashboard();
    expect(screen.getByRole('note').textContent).toMatch(/potenciales/);
    expect(screen.getByRole('link', { name: 'Ver informe completo' }).getAttribute('href')).toBe('/reports');
    expect(screen.getByText(/^Última evaluación: .* · 1 min 12 s$/)).toBeTruthy();
  });

  it('renders the risk ring and the five KPI tiles with sparklines', async () => {
    await openDashboard();
    const kpis = region('Indicadores');
    expect(within(kpis).getByRole('img', { name: 'Puntuación de riesgo 78 de 100' })).toBeTruthy();
    expect(kpis.textContent).toContain('Alto');
    expect(kpis.textContent).toContain('▼ 9 desde el');
    for (const [key, value] of [['critical', '2'], ['high', '5'], ['kev', '1'], ['fixable', '17'], ['unassessed', '3']]) {
      const tile = screen.getByTestId(`kpi-${key}`);
      expect(tile.querySelector('.pim-kpi__value')?.textContent).toBe(value);
      expect(tile.querySelector('.pim-sparkline')).toBeTruthy();
    }
    expect(screen.getByTestId('kpi-fixable').textContent).toContain('85 % de los hallazgos');
  });

  it('renders every section with the sample data', async () => {
    await openDashboard();
    expect(within(region('Hallazgos por evaluación')).getAllByRole('img')).toHaveLength(8);
    expect(within(region('Severidad vs. probabilidad')).getAllByRole('img')).toHaveLength(20);
    expect(within(region('Severidad vs. probabilidad')).getByText('ATENDER YA')).toBeTruthy();

    const priority = region('Hallazgos prioritarios');
    expect(within(priority).getAllByRole('row')).toHaveLength(8);
    expect(priority.textContent).toContain('CVE-2015-9235');
    expect(priority.textContent).toContain('≥ 4.2.2');
    expect(priority.textContent).toContain('sin corrección');
    expect(within(priority).getByRole('link', { name: 'Ver los 20' }).getAttribute('href')).toBe('/findings');

    const path = region('Ruta de ataque principal');
    expect(within(path).getAllByRole('listitem')).toHaveLength(5);
    expect(path.textContent).toContain('T1190');
    expect(path.textContent).toContain('jsonwebtoken 0.4.0 · CVE-2015-9235');
    expect(path.textContent).not.toContain('state:');

    const coverage = region('Cobertura MITRE ATT&CK');
    expect(within(coverage).getAllByRole('listitem')).toHaveLength(15);
    expect(coverage.textContent).toContain('8 de 15 tácticas revisadas');
    expect(coverage.querySelectorAll('.pim-dash-tactic--off')).toHaveLength(7);
    expect(coverage.querySelector('.pim-seq-4')?.textContent).toContain('TA0001');

    expect(within(region('OWASP Top 10 (2021)')).getAllByRole('listitem')).toHaveLength(10);
    expect(within(region('Componentes más afectados')).getAllByRole('img').length).toBeGreaterThan(0);
    expect(region('Agentes · última ejecución').textContent).toContain('1124 dependencias · 4 entradas');
    expect(within(region('Agentes · última ejecución')).getAllByRole('img', { name: 'Terminado' })).toHaveLength(6);
    expect(region('Bases locales').textContent).toContain('desactualizada');
    const recent = region('Evaluaciones recientes');
    expect(within(recent).getAllByRole('row')).toHaveLength(5);
    expect(recent.textContent).toContain('Local (Ollama)');
    expect(recent.textContent).toContain('Fallida');
  });

  it('the history chart has a tooltip on hover and on keyboard focus', async () => {
    await openDashboard();
    const chart = region('Hallazgos por evaluación');
    const columns = within(chart).getAllByRole('img');
    fireEvent.mouseEnter(columns[0]!);
    expect(within(chart).getByRole('tooltip').textContent).toMatch(/26 hallazgos/);
    fireEvent.mouseLeave(columns[0]!);
    expect(within(chart).queryByRole('tooltip')).toBeNull();

    const last = columns.at(-1)!;
    act(() => last.focus());
    expect(document.activeElement).toBe(last);
    const tip = within(chart).getByRole('tooltip');
    expect(tip.textContent).toMatch(/20 hallazgos/);
    expect(tip.textContent).toContain('Crítica');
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

  it('switching to English translates tactics, OWASP and path states', async () => {
    await openDashboard();
    expect(screen.getByText('Sigilo')).toBeTruthy();
    expect(screen.getByText('Deterioro de defensas')).toBeTruthy();
    expect(screen.getByText('Inyección')).toBeTruthy();
    expect(screen.getByText('Ejecución de código en el servidor')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'EN' }));
    expect(screen.getByRole('region', { name: 'MITRE ATT&CK coverage' })).toBeTruthy();
    expect(screen.getByText('Stealth')).toBeTruthy();
    expect(screen.getByText('Defense Impairment')).toBeTruthy();
    expect(screen.getByText('Injection')).toBeTruthy();
    expect(screen.getByText('Code execution on the server')).toBeTruthy();
    expect(screen.queryByText('Sigilo')).toBeNull();
    expect(screen.getAllByRole('button', { name: 'View as table' })).toHaveLength(5);
  });

  it('shows an error state when the data cannot be loaded', async () => {
    vi.spyOn(api, 'getDashboard').mockRejectedValue(new Error('down'));
    renderApp('/');
    expect(await screen.findByText('No se pudo cargar el dashboard.')).toBeTruthy();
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
