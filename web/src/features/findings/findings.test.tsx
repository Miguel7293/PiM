import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { MemoryRouter, Route, Routes, useLocation, useNavigationType } from 'react-router-dom';
import type { ScanView } from '../../api/scans';
import { I18nProvider } from '../../i18n/I18nProvider';
import { json } from '../../test/fakeApi';
import { getFakeApi, renderApp, resetPrefs } from '../../test/render';
import { FindingsView } from './FindingsView';
import { debug, fixtureScan, jwt, lodash } from './fixture';

function LocationProbe() {
  const location = useLocation();
  const navigation = useNavigationType();
  return (
    <output data-testid="location" data-navigation={navigation}>
      {location.pathname + location.search}
    </output>
  );
}

/** The view alone, at path, with the current URL readable from the probe. */
function renderView(path = '/findings') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <I18nProvider>
        <Routes>
          <Route
            path="/findings"
            element={
              <>
                <FindingsView scan={fixtureScan} />
                <LocationProbe />
              </>
            }
          />
        </Routes>
      </I18nProvider>
    </MemoryRouter>,
  );
}

const location = () => screen.getByTestId('location').textContent;
const list = () => screen.getByRole('list', { name: 'Lista de hallazgos' });
const rows = () => within(list()).getAllByRole('button');
const rowPackages = () => rows().map((r) => r.querySelector('.pim-finding-row__pkg')?.textContent);
const group = (name: string) => screen.getByRole('group', { name });
const chip = (groupName: string, label: RegExp) => within(group(groupName)).getByRole('button', { name: label });
const detail = () => screen.getByRole('complementary', { name: 'Detalle del hallazgo' });
const select = (label: string) => screen.getByLabelText(label) as HTMLSelectElement;
const optionLabels = (label: string) => Array.from(select(label).options).map((o) => o.textContent);
const selected = (label: string) => select(label).selectedOptions[0]?.textContent;
const kevToggle = () => screen.getByRole('button', { name: /^Solo KEV/ });
const pick = (label: string, value: string) => fireEvent.change(select(label), { target: { value } });
const JWT_TITLE = 'Verification bypass with an altered token. en jsonwebtoken@0.4.0';

function scanView(id: string, status: ScanView['status']): ScanView {
  return {
    id,
    project_id: 'juice-shop',
    target: '/src/juice-shop',
    scope: 'static',
    ai_mode: 'none',
    status,
    created_at: '2026-12-01T09:40:00Z',
    started_at: '2026-12-01T09:42:00Z',
  };
}

describe('findings list', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('lists by priority and hides dismissed findings until asked', () => {
    renderView();
    expect(rowPackages()).toEqual([
      'jsonwebtoken@0.4.0',
      'express-jwt@0.1.3',
      'lodash@4.17.20',
      'debug@2.6.8',
      'minimist@1.2.0',
    ]);
    expect(screen.getByText('Mostrando 5 de 6')).toBeTruthy();
    expect(optionLabels('Estado')).not.toContain('Descartado (1)');

    fireEvent.click(screen.getByRole('checkbox', { name: 'Mostrar descartados (1)' }));
    expect(rowPackages()).toContain('marked@0.3.5');
    expect(optionLabels('Estado')).toContain('Descartado (1)');
  });

  it('each row shows scores, ID, fix and the real status', () => {
    renderView();
    const jwtRow = rows().find((r) => r.dataset.finding === jwt.id)!;
    expect(jwtRow.textContent).toContain('CVSS 9.8 · EPSS 0.71');
    expect(jwtRow.textContent).toContain('GHSA-c7hr-j4mj-j2w6');
    expect(jwtRow.textContent).toContain('Corrección: >= 4.2.2');
    expect(within(jwtRow).getByText('Con evidencia')).toBeTruthy();
    expect(within(jwtRow).getByText('KEV')).toBeTruthy();

    const minimistRow = rows().find((r) => r.dataset.finding === 'f-minimist')!;
    expect(minimistRow.textContent).toContain('CVSS Sin dato · EPSS 0.90');
    expect(minimistRow.textContent).toContain('Sin corrección disponible');
    expect(within(minimistRow).getByText('Potencial')).toBeTruthy();
  });

  it('filters show counters and aria-pressed, combined with the search', () => {
    renderView();
    const critical = chip('Filtrar por severidad', /^Crítica/);
    expect(critical.textContent).toBe('Crítica2');
    expect(chip('Filtrar por severidad', /^Desconocida/).textContent).toBe('Desconocida1');
    expect(chip('Filtrar por severidad', /^Media/).textContent).toBe('Media0');
    expect(chip('Filtrar por severidad', /^Todas/).getAttribute('aria-pressed')).toBe('true');
    expect(critical.getAttribute('aria-pressed')).toBe('false');

    fireEvent.click(critical);
    expect(critical.getAttribute('aria-pressed')).toBe('true');
    expect(rowPackages()).toEqual(['jsonwebtoken@0.4.0', 'express-jwt@0.1.3']);
    expect(kevToggle().textContent).toBe('Solo KEV(1)');

    fireEvent.change(screen.getByRole('searchbox', { name: 'Buscar hallazgos' }), { target: { value: 'CVE-2015' } });
    expect(rowPackages()).toEqual(['jsonwebtoken@0.4.0']);
    expect(chip('Filtrar por severidad', /^Todas/).textContent).toBe('Todas1');
    expect(optionLabels('Estado')).toEqual(['Todos (1)', 'Potencial (0)', 'Con evidencia (1)']);

    pick('Estado', 'candidate');
    expect(screen.queryByRole('list', { name: 'Lista de hallazgos' })).toBeNull();
    expect(screen.getByText('No hay hallazgos con este filtro.')).toBeTruthy();
  });

  it('filters by methodology framework', () => {
    renderView();
    expect(optionLabels('Marco')).toContain('MITRE ATT&CK (2)');
    pick('Marco', 'ATTACK');
    expect(rowPackages()).toEqual(['jsonwebtoken@0.4.0', 'lodash@4.17.20']);
  });

  it('sorts by CVSS, EPSS and package', () => {
    renderView();
    const sort = screen.getByLabelText('Ordenar por');
    fireEvent.change(sort, { target: { value: 'epss' } });
    expect(rowPackages()[0]).toBe('minimist@1.2.0');
    fireEvent.change(sort, { target: { value: 'package' } });
    expect(rowPackages()).toEqual(['debug@2.6.8', 'express-jwt@0.1.3', 'jsonwebtoken@0.4.0', 'lodash@4.17.20', 'minimist@1.2.0']);
    fireEvent.change(sort, { target: { value: 'cvss' } });
    expect(rowPackages().at(-1)).toBe('minimist@1.2.0');
  });

  it('arrow keys move through the list', () => {
    renderView();
    const [first, second] = rows();
    first!.focus();
    fireEvent.keyDown(first!, { key: 'ArrowDown' });
    expect(document.activeElement).toBe(second);
    fireEvent.keyDown(second!, { key: 'End' });
    expect(document.activeElement).toBe(rows().at(-1));
    fireEvent.keyDown(document.activeElement!, { key: 'Home' });
    expect(document.activeElement).toBe(first);
  });
});

describe('filters in the URL', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  const pressed = (groupName: string) =>
    within(group(groupName))
      .getAllByRole('button')
      .filter((b) => b.getAttribute('aria-pressed') === 'true')
      .map((b) => b.textContent);

  it('?status=unsupported shows the dismissed findings and selects that filter', () => {
    renderView('/findings?status=unsupported');
    expect((screen.getByRole('checkbox', { name: /^Mostrar descartados/ }) as HTMLInputElement).checked).toBe(true);
    expect(selected('Estado')).toBe('Descartado (1)');
    expect(rowPackages()).toEqual(['marked@0.3.5']);
  });

  it('?status= picks any status', () => {
    renderView('/findings?status=supported');
    expect(selected('Estado')).toBe('Con evidencia (1)');
    expect(rowPackages()).toEqual(['jsonwebtoken@0.4.0']);
  });

  it('?severity= filters by severity', () => {
    renderView('/findings?severity=critical');
    expect(pressed('Filtrar por severidad')).toEqual(['Crítica2']);
    expect(rowPackages()).toEqual(['jsonwebtoken@0.4.0', 'express-jwt@0.1.3']);
  });

  it('?kev= keeps only exploited findings', () => {
    renderView('/findings?kev=1');
    expect(kevToggle().getAttribute('aria-pressed')).toBe('true');
    expect(rowPackages()).toEqual(['jsonwebtoken@0.4.0']);
  });

  it('?framework= filters by methodology framework', () => {
    renderView('/findings?framework=OWASP');
    expect(selected('Marco')).toMatch(/^OWASP Top 10 \(/);
    expect(rowPackages()).toEqual(['jsonwebtoken@0.4.0', 'express-jwt@0.1.3']);
  });

  it('?q= fills the search', () => {
    renderView('/findings?q=lodash');
    expect((screen.getByRole('searchbox', { name: 'Buscar hallazgos' }) as HTMLInputElement).value).toBe('lodash');
    expect(rowPackages()).toEqual(['lodash@4.17.20']);
  });

  it('ignores unknown values and keeps ?f= working with the filters', () => {
    renderView(`/findings?severity=bogus&kev=no&f=${jwt.id}`);
    expect(pressed('Filtrar por severidad')).toEqual(['Todas5']);
    expect(rows()).toHaveLength(5);
    expect(within(detail()).getByRole('heading', { level: 2 }).textContent).toBe(JWT_TITLE);
  });

  it('writes the filters the user changes into the URL without new history entries', () => {
    renderView(`/findings?f=${lodash.id}`);
    fireEvent.click(chip('Filtrar por severidad', /^Alta/));
    expect(location()).toBe(`/findings?f=${lodash.id}&severity=high`);
    expect(screen.getByTestId('location').dataset.navigation).toBe('REPLACE');

    pick('Marco', 'ATTACK');
    fireEvent.change(screen.getByRole('searchbox', { name: 'Buscar hallazgos' }), { target: { value: 'lo' } });
    expect(location()).toBe(`/findings?f=${lodash.id}&severity=high&framework=ATTACK&q=lo`);

    fireEvent.click(chip('Filtrar por severidad', /^Todas/));
    fireEvent.click(kevToggle());
    expect(location()).toBe(`/findings?f=${lodash.id}&framework=ATTACK&q=lo&kev=1`);
  });

  it('keeps the dismissed toggle in the URL and drops it with the status', () => {
    renderView();
    const toggle = screen.getByRole('checkbox', { name: /^Mostrar descartados/ });
    fireEvent.click(toggle);
    expect(location()).toBe('/findings?dismissed=1');
    pick('Estado', 'unsupported');
    expect(location()).toBe('/findings?status=unsupported');
    fireEvent.click(toggle);
    expect(location()).toBe('/findings');
    expect(rowPackages()).not.toContain('marked@0.3.5');
  });
});

describe('finding detail', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('opens from the list, puts the ID in the URL and manages focus', () => {
    renderView();
    expect(within(detail()).getByText('Selecciona un hallazgo para ver su detalle.')).toBeTruthy();

    const row = rows().find((r) => r.dataset.finding === lodash.id)!;
    fireEvent.click(row);
    expect(location()).toBe(`/findings?f=${lodash.id}`);
    const heading = within(detail()).getByRole('heading', { level: 2 });
    expect(heading.textContent).toBe('Command injection through template. en lodash@4.17.20');
    expect(document.activeElement).toBe(heading);
    expect(row.getAttribute('aria-current')).toBe('true');

    fireEvent.click(within(detail()).getByRole('button', { name: 'Volver a la lista' }));
    expect(location()).toBe('/findings');
    expect(document.activeElement).toBe(rows().find((r) => r.dataset.finding === lodash.id));
  });

  it('Escape closes the detail', () => {
    renderView(`/findings?f=${lodash.id}`);
    fireEvent.keyDown(within(detail()).getByRole('heading', { level: 2 }), { key: 'Escape' });
    expect(location()).toBe('/findings');
  });

  it('a link with ?f= opens that finding with every section', () => {
    renderView(`/findings?f=${jwt.id}`);
    const d = detail();
    expect(within(d).getByRole('heading', { level: 2 }).textContent).toBe(JWT_TITLE);
    // Severity, status and KEV, always with text.
    expect(within(d).getByText('Crítica')).toBeTruthy();
    expect(within(d).getByText('Con evidencia')).toBeTruthy();
    expect(within(d).getByText('Explotada activamente (CISA KEV)')).toBeTruthy();
    expect(within(d).getByText('Dependencia directa')).toBeTruthy();
    expect(d.textContent).toContain('GHSA-c7hr-j4mj-j2w6');
    expect(d.textContent).toContain('CVE-2015-9235');
    expect(d.textContent).toContain('no un ataque confirmado');

    const scores = within(d).getByRole('list', { name: 'Puntuaciones' });
    expect(scores.textContent).toContain('9.8');
    expect(scores.textContent).toContain('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
    expect(scores.textContent).toMatch(/71\s?%/);
    expect(scores.textContent).toContain('9.1');

    const fix = within(d).getByRole('region', { name: 'Qué hacer' });
    expect(fix.textContent).toContain('Actualiza jsonwebtoken a la versión 4.2.2 o superior');

    const evidence = within(d).getByRole('region', { name: 'Evidencia en el proyecto' });
    const cells = Array.from(evidence.querySelectorAll('.pim-evidence__cell'));
    const cell = (kind: string) => cells.find((c) => c.querySelector('dt')?.textContent === kind)!;
    expect(cells.map((c) => c.querySelector('dt')?.textContent)).toEqual([
      'Manifiesto',
      'Aviso',
      'Rango afectado',
      'Presente en producción',
      'Modelo',
      'Versión con corrección',
    ]);
    expect(cell('Manifiesto').textContent).toContain('Fuente: package-lock.json');
    expect(cell('Rango afectado').querySelectorAll('dd')).toHaveLength(2);
    expect(cell('Versión con corrección').textContent).toBe('Versión con corrección>= 4.2.2');
    // The model's opinion is labelled as such and only in its own cell.
    expect(within(cell('Modelo') as HTMLElement).getByText('Opinión del modelo')).toBeTruthy();
    expect(within(evidence).getAllByText('Opinión del modelo')).toHaveLength(1);

    const mapping = within(d).getByRole('region', { name: 'Mapeo ATT&CK y CWE' });
    const frameworks = Array.from(mapping.querySelectorAll('dt')).map((dt) => dt.textContent);
    expect(frameworks).toEqual(['MITRE ATT&CK', 'CWE', 'OWASP Top 10', 'CAPEC']);
    expect(mapping.textContent).toContain('T1550');
    expect(mapping.textContent).toContain('Use Alternate Authentication Material');
    expect(mapping.querySelectorAll('dd')).toHaveLength(4);

    expect(within(d).getByRole('link', { name: 'Ver en rutas de ataque' }).getAttribute('href')).toBe(`/paths?f=${jwt.id}`);
    // Opening from a link does not steal focus.
    expect(document.activeElement).toBe(document.body);
  });

  it('says when there is no fix, and omits the paths link outside any path', () => {
    renderView(`/findings?f=${debug.id}`);
    const d = detail();
    expect(within(d).getByRole('region', { name: 'Qué hacer' }).textContent).toContain(
      'No hay versión corregida',
    );
    expect(d.textContent).toContain('Dependencia directa · solo desarrollo');
    // Without mapped techniques the three columns stay, each saying so.
    const mapping = within(d).getByRole('region', { name: 'Mapeo ATT&CK y CWE' });
    expect(Array.from(mapping.querySelectorAll('dd')).map((dd) => dd.textContent)).toEqual(['Sin dato', 'Sin dato', 'Sin dato']);
    expect(d.textContent).toContain('Sin corrección disponible');
    expect(within(d).queryByRole('link', { name: 'Ver en rutas de ataque' })).toBeNull();
  });

  it('an unknown ID in the URL shows a note instead of a detail', () => {
    renderView('/findings?f=nope');
    expect(within(detail()).getByText('Ese hallazgo no está en la última evaluación de este proyecto.')).toBeTruthy();
  });

  it('is complete in English', () => {
    window.localStorage.setItem('pim.lang', 'en');
    renderView(`/findings?f=${lodash.id}`);
    const d = screen.getByRole('complementary', { name: 'Finding detail' });
    expect(within(d).getByText('Transitive dependency')).toBeTruthy();
    expect(within(d).getByRole('region', { name: 'What to do' }).textContent).toContain('Upgrade lodash to version 4.17.21');
    expect(chip('Filter by severity', /^Unknown/).textContent).toBe('Unknown1');
  });
});

describe('findings page', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('loads the latest completed scan of the selected project', async () => {
    const api = getFakeApi();
    api.on('GET', /^\/api\/scans$/, () => json({ scans: [scanView('scan-3', 'running'), scanView('scan-2', 'completed')] }));
    api.on('GET', /^\/api\/scans\/scan-2\/result$/, () => json(fixtureScan));
    renderApp('/findings');
    await screen.findByRole('list', { name: 'Lista de hallazgos' });
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Hallazgos');
    expect(screen.getByText(/6 hallazgos potenciales en juice-shop/)).toBeTruthy();
    expect(api.requests.some((r) => r.path.startsWith('/api/scans?') && r.path.includes('project=juice-shop'))).toBe(true);
    expect(api.requests.some((r) => r.path === '/api/scans/scan-3/result')).toBe(false);
  });

  it('without scans shows an empty state that links to a new scan', async () => {
    getFakeApi().on('GET', /^\/api\/scans$/, () => json({ scans: [scanView('scan-3', 'failed')] }));
    renderApp('/findings');
    const title = await screen.findByText('Este proyecto aún no tiene evaluaciones terminadas');
    const empty = title.closest('.pim-empty') as HTMLElement;
    expect(within(empty).getByRole('link', { name: 'Nueva evaluación' }).getAttribute('href')).toBe('/scans/new');
  });

  it('without projects shows the same invitation', async () => {
    getFakeApi().on('GET', /^\/api\/projects$/, () => json({ projects: [] }));
    renderApp('/findings');
    const title = await screen.findByText('Aún no hay proyectos evaluados');
    expect(within(title.closest('.pim-empty') as HTMLElement).getByRole('link', { name: 'Nueva evaluación' })).toBeTruthy();
  });

  it('reports a load error', async () => {
    getFakeApi().on('GET', /^\/api\/scans$/, () => json({ error: 'boom' }, 500));
    renderApp('/findings');
    expect(await screen.findByText('No se pudieron cargar los hallazgos.')).toBeTruthy();
  });
});
