import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Scan } from '../../api/types';
import { json } from '../../test/fakeApi';
import { getFakeApi, renderApp, resetPrefs, TEST_TOKEN } from '../../test/render';
import { reportScan, scanView, tactics } from './fixture';

const older: Scan = {
  ...reportScan,
  id: 'scan-1',
  coverage: { tactics: tactics.slice(0, 3) },
  findings: { findings: [] },
  paths: [],
};

/** Two completed scans (newest first) and one still running. */
function serveScans() {
  const api = getFakeApi();
  api.on('GET', /^\/api\/scans$/, () =>
    json({
      scans: [
        scanView('scan-3', '2026-12-02T08:00:00Z', 0, 'running'),
        scanView('scan-2', '2026-12-01T09:42:00Z', 5),
        scanView('scan-1', '2026-11-28T15:10:00Z', 0),
      ],
    }),
  );
  api.on('GET', /^\/api\/scans\/scan-2\/result$/, () => json(reportScan));
  api.on('GET', /^\/api\/scans\/scan-1\/result$/, () => json(older));
  return api;
}

const tacticItems = () => within(screen.getByRole('list', { name: 'Cobertura MITRE ATT&CK' })).getAllByRole('listitem');

beforeEach(resetPrefs);
afterEach(cleanup);

describe('reports page', () => {
  it('opens the latest completed scan and lets another be picked', async () => {
    const api = serveScans();
    renderApp('/reports');
    await screen.findByRole('heading', { name: 'Informe · /src/juice-shop' });

    const select = screen.getByLabelText('Evaluación') as HTMLSelectElement;
    expect(Array.from(select.options).map((o) => o.value)).toEqual(['scan-2', 'scan-1']);
    expect(select.value).toBe('scan-2');
    expect(api.requests.some((r) => r.path.startsWith('/api/scans?') && r.path.includes('project='))).toBe(true);
    expect(tacticItems()).toHaveLength(15);

    fireEvent.change(select, { target: { value: 'scan-1' } });
    await waitFor(() => expect(tacticItems()).toHaveLength(3));
    expect(api.requests.some((r) => r.path === '/api/scans/scan-1/result')).toBe(true);
    expect(screen.queryByRole('link', { name: /en Hallazgos/ })).toBeNull();
  });

  it('shows target, scope, date and a plain-language summary', async () => {
    serveScans();
    renderApp('/reports');
    await screen.findByRole('heading', { name: 'Informe · /src/juice-shop' });
    expect(screen.getByText('internal lab repository, static analysis only')).toBeTruthy();
    const summary = screen.getByRole('region', { name: 'Resumen ejecutivo' });
    expect(summary.textContent).toContain('Se encontraron 5 hallazgos potenciales: 2 críticos y 1 altos.');
    expect(summary.textContent).toContain('1 aparecen en el catálogo KEV');
    expect(summary.textContent).toContain('Se identificaron 1 rutas de ataque');
    expect(summary.textContent).toContain('Acción recomendada: actualiza jsonwebtoken a la versión 4.2.2 o superior');
    expect(summary.textContent).toContain('hallazgos potenciales, no confirmados');
    expect(screen.getByRole('note', { name: 'Aviso' })).toBeTruthy();
  });

  it('downloads each format with the token in the header and saves a file', async () => {
    const api = serveScans();
    api.on('GET', /^\/api\/scans\/scan-2\/report$/, () => new Response('report body', { status: 200 }));
    const createObjectURL = vi.fn(() => 'blob:report');
    const original = { createObjectURL: URL.createObjectURL, revokeObjectURL: URL.revokeObjectURL };
    Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() });
    const saved: string[] = [];
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      saved.push(`${this.download} ${this.href}`);
    });

    renderApp('/reports');
    await screen.findByRole('heading', { name: 'Informe · /src/juice-shop' });
    fireEvent.click(screen.getByRole('button', { name: 'Descargar HTML' }));
    await waitFor(() => expect(saved).toHaveLength(1));

    fireEvent.change(screen.getByLabelText('Idioma del informe'), { target: { value: 'en' } });
    fireEvent.click(screen.getByRole('button', { name: 'JSON' }));
    await waitFor(() => expect(saved).toHaveLength(2));
    fireEvent.click(screen.getByRole('button', { name: 'Markdown' }));
    await waitFor(() => expect(saved).toHaveLength(3));

    const reports = api.requests.filter((r) => r.path.includes('/report'));
    expect(reports.map((r) => r.path)).toEqual([
      '/api/scans/scan-2/report?format=html&lang=es',
      '/api/scans/scan-2/report?format=json&lang=en',
      '/api/scans/scan-2/report?format=md&lang=en',
    ]);
    for (const r of reports) {
      expect(r.headers.get('Authorization')).toBe(`Bearer ${TEST_TOKEN}`);
      expect(r.path).not.toContain(TEST_TOKEN);
    }
    expect(saved).toEqual([
      'pim-report-scan-2-es.html blob:report',
      'pim-report-scan-2-en.json blob:report',
      'pim-report-scan-2-en.md blob:report',
    ]);
    expect(createObjectURL).toHaveBeenCalledTimes(3);
    click.mockRestore();
    Object.assign(URL, original);
  });

  it('says so when a download fails', async () => {
    const api = serveScans();
    api.on('GET', /^\/api\/scans\/scan-2\/report$/, () => json({ error: 'boom' }, 500));
    renderApp('/reports');
    await screen.findByRole('heading', { name: 'Informe · /src/juice-shop' });
    fireEvent.click(screen.getByRole('button', { name: 'Descargar HTML' }));
    expect((await screen.findByRole('alert')).textContent).toBe('No se pudo descargar el informe. Inténtalo de nuevo.');
  });

  it('shows every tactic with its state, a legend and a table view', async () => {
    serveScans();
    renderApp('/reports');
    await screen.findByRole('heading', { name: 'Informe · /src/juice-shop' });
    const items = tacticItems();
    expect(items[2]!.textContent).toBe('Acceso inicialTA0001Con hallazgos (2)');
    expect(items[6]!.textContent).toBe('SigiloTA0005Sin hallazgos');
    expect(items[0]!.textContent).toBe('ReconocimientoTA0043No revisada');
    expect(screen.getByText('3 de 15 tácticas revisadas')).toBeTruthy();
    expect(within(screen.getByRole('list', { name: 'Leyenda' })).getAllByRole('listitem')).toHaveLength(3);

    fireEvent.click(screen.getByRole('button', { name: 'Ver como tabla' }));
    const table = screen.getByRole('table', { name: 'Cobertura MITRE ATT&CK' });
    expect(within(table).getAllByRole('row')).toHaveLength(16);
  });

  it('translates each gap reason and how to fix it', async () => {
    serveScans();
    renderApp('/reports');
    await screen.findByRole('heading', { name: 'Informe · /src/juice-shop' });
    const rows = within(screen.getByRole('table', { name: 'No evaluado' })).getAllByRole('row').slice(1);
    expect(rows.map((r) => r.textContent)).toEqual([
      'file-type@^16La versión es un rango, no una versión exactaGenera el lockfile (npm install o go mod tidy) y vuelve a evaluar',
      'requests@2.0.0No hay base local de vulnerabilidades para este ecosistemaDescarga la base local en Ajustes › Bases locales y vuelve a evaluar',
      'log4j@2.14Ecosistema no compatible en esta versiónRevísalo manualmente; PiM analiza npm y Go',
      'lodash@4.17.20El aviso no indica un CWE, así que no se ubica en ATT&CKInformativo: el hallazgo sigue en la lista; no requiere acción',
      'component:frontendsubproject skippedRevisa el registro de la evaluación en Actividad',
    ]);
  });

  it('counts dismissed findings and links to them in Findings', async () => {
    serveScans();
    renderApp('/reports');
    await screen.findByRole('heading', { name: 'Informe · /src/juice-shop' });
    const card = screen.getByRole('region', { name: 'Descartados por el verificador' });
    expect(card.textContent).toContain('1 hallazgos se descartaron');
    expect(within(card).getByRole('link', { name: 'Ver los 1 en Hallazgos' }).getAttribute('href')).toBe(
      '/findings?status=unsupported',
    );
  });

  it('is complete in English', async () => {
    window.localStorage.setItem('pim.lang', 'en');
    serveScans();
    renderApp('/reports');
    await screen.findByRole('heading', { name: 'Report · /src/juice-shop' });
    expect((screen.getByLabelText('Report language') as HTMLSelectElement).value).toBe('en');
    const rows = within(screen.getByRole('table', { name: 'Not assessed' })).getAllByRole('row');
    expect(rows[1]!.textContent).toContain('Generate the lockfile');
  });

  it('invites a first scan when the project has none completed', async () => {
    getFakeApi().on('GET', /^\/api\/scans$/, () => json({ scans: [scanView('scan-9', '2026-12-02T08:00:00Z', 0, 'failed')] }));
    renderApp('/reports');
    const title = await screen.findByText('Este proyecto aún no tiene evaluaciones completadas');
    const empty = title.closest('.pim-empty') as HTMLElement;
    expect(within(empty).getByRole('link', { name: 'Nueva evaluación' }).getAttribute('href')).toBe('/scans/new');
  });
});
