import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import type { ScanView } from '../../api/scans';
import type { Scan } from '../../api/types';
import { catalogs } from '../../i18n/catalogs';
import { I18nProvider } from '../../i18n/I18nProvider';
import { json } from '../../test/fakeApi';
import { getFakeApi, renderApp, resetPrefs } from '../../test/render';
import { ThemeProvider } from '../../theme/ThemeProvider';
import { AttackView } from './AttackView';
import { instances, liveGraph } from './fakeCytoscape';
import { CLEAN_DEPS, graphsScan, jwt, lodash, marked, noPathsScan } from './fixture';
import { StructureView } from './StructureView';

vi.mock('cytoscape', () => import('./fakeCytoscape'));

function LocationProbe() {
  const location = useLocation();
  return <output data-testid="location">{location.pathname + location.search}</output>;
}

function renderView(ui: React.ReactElement, path = '/paths') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <ThemeProvider>
        <I18nProvider>
          <Routes>
            <Route
              path="*"
              element={
                <>
                  {ui}
                  <LocationProbe />
                </>
              }
            />
          </Routes>
        </I18nProvider>
      </ThemeProvider>
    </MemoryRouter>,
  );
}

/** Waits for Cytoscape to load and lay out the graph. */
async function graph() {
  await waitFor(() => expect(instances.some((c) => !c.destroyed)).toBe(true));
  await waitFor(() => expect(screen.queryByText('Organizando el grafo…')).toBeNull());
  return liveGraph();
}

/** Switches the attack view from the chains to the graph. */
function showGraph() {
  fireEvent.click(screen.getByRole('button', { name: 'Ver grafo' }));
}

/** The chains of the default view, as sections in priority order. */
const chains = () =>
  within(screen.getByRole('list', { name: 'Rutas por prioridad' }))
    .getAllByRole('region')
    .filter((r) => /^Ruta #/.test(r.getAttribute('aria-label') ?? r.textContent ?? ''));

const pathButtons = () => within(screen.getByRole('list', { name: 'Rutas por prioridad' })).getAllByRole('button');

beforeEach(() => {
  resetPrefs();
  instances.length = 0;
});
afterEach(cleanup);

describe('attack paths', () => {
  it('lists paths by priority with readable states and the technique chain', async () => {
    renderView(<AttackView scan={graphsScan} />);
    showGraph();
    const [first, second] = pathButtons();
    expect(first!.textContent).toContain('Ruta 1');
    expect(first!.textContent).toContain('Crítica');
    expect(first!.textContent).toContain('Internet, sin acceso → Acceso inicial a la aplicación → Ejecución de código en el servidor → Acceso a datos');
    expect(first!.textContent).toContain('T1190 → T1059 → T1005');
    expect(first!.textContent).toContain('Prioridad 9.0');
    expect(second!.textContent).toContain('Ruta 2');
    expect(second!.textContent).toContain('Alta');
    expect(first!.getAttribute('aria-pressed')).toBe('true');
    expect(second!.getAttribute('aria-pressed')).toBe('false');
    await graph();
  });

  it('highlights the selected path and dims the rest', async () => {
    renderView(<AttackView scan={graphsScan} />);
    showGraph();
    const cy = await graph();
    expect(cy.withClass('on').sort()).toEqual(
      ['state:none', 'state:foothold', 'state:code-exec', 'state:data', 'move-0', 'move-1', 'move-2'].sort(),
    );
    expect(cy.withClass('dim').sort()).toEqual(['move-3', 'move-4', 'state:impact', 'state:privileged'].sort());

    fireEvent.click(pathButtons()[1]!);
    expect(pathButtons()[1]!.getAttribute('aria-pressed')).toBe('true');
    expect(pathButtons()[0]!.getAttribute('aria-pressed')).toBe('false');
    expect(cy.withClass('on')).toEqual(expect.arrayContaining(['state:privileged', 'move-3', 'move-4']));
    expect(cy.withClass('dim')).toEqual(expect.arrayContaining(['move-1']));
  });

  it('draws states with distinct shapes and one labelled edge per transition', async () => {
    renderView(<AttackView scan={graphsScan} />);
    showGraph();
    const cy = await graph();
    expect(cy.element('state:none')!.hasClass('start')).toBe(true);
    expect(cy.element('state:data')!.hasClass('goal')).toBe(true);
    expect(cy.element('state:foothold')!.hasClass('state')).toBe(true);
    expect(cy.elements_.filter((e) => e.isEdge())).toHaveLength(5);
    expect(cy.element('move-0')!.def.data.label).toBe('T1190, T1189');
    expect(cy.element('move-1')!.def.data.label).toBe('T1059');
    expect(cy.element('state:none')!.def.position).toBeDefined();
    expect(cy.layouts[0]).toMatchObject({ name: 'preset' });
    expect(screen.getByText('Objetivo del atacante (octágono)')).toBeTruthy();
  });

  it('opens the path that uses the finding in ?f=', async () => {
    renderView(<AttackView scan={graphsScan} />, `/paths?f=${marked.id}`);
    showGraph();
    expect(pathButtons()[1]!.getAttribute('aria-pressed')).toBe('true');
    await graph();
  });

  it('shows the finding behind a tapped edge, with a link to it', async () => {
    renderView(<AttackView scan={graphsScan} />);
    showGraph();
    const cy = await graph();
    act(() => cy.tap('move-1'));
    const panel = screen.getByRole('complementary', { name: 'Detalle del paso' });
    expect(panel.textContent).toContain('Acceso inicial a la aplicación → Ejecución de código en el servidor');
    expect(panel.textContent).toContain('T1059 · Command and Scripting Interpreter');
    expect(panel.textContent).toContain('Ejecución (TA0002)');
    expect(panel.textContent).toContain('lodash@4.17.20');
    expect(panel.textContent).toContain('CAPEC-242');
    expect(panel.textContent).toContain('En la ruta seleccionada');
    expect(cy.withClass('picked')).toEqual(['move-1']);

    fireEvent.click(within(panel).getByRole('link', { name: 'Ver hallazgo' }));
    expect(screen.getByTestId('location').textContent).toBe(`/findings?f=${lodash.id}`);
  });

  it('lists every finding of a transition and explains exposed dependencies', async () => {
    renderView(<AttackView scan={graphsScan} />);
    showGraph();
    const cy = await graph();
    act(() => cy.tap('move-0'));
    const panel = screen.getByRole('complementary', { name: 'Detalle del paso' });
    expect(panel.textContent).toContain('2 combinaciones de técnica y hallazgo');
    expect(panel.textContent).toContain('la dependencia vulnerable se usa en producción');
    expect(panel.textContent).toContain('T1190');
    const items = within(panel).getAllByRole('listitem');
    expect(items).toHaveLength(2);
    // The step of the selected path comes first.
    expect(items[0]!.textContent).toContain('En la ruta seleccionada');
    expect(items[0]!.textContent).toContain('jsonwebtoken@0.4.0');
    expect(items[0]!.textContent).toContain('Dependencia expuesta');
    expect(items[0]!.textContent).toContain('Acceso inicial (TA0001)');
    expect(items[1]!.textContent).toContain('marked@0.3.5');
    expect(within(panel).getAllByRole('link', { name: 'Ver hallazgo' }).map((a) => a.getAttribute('href'))).toEqual([
      `/findings?f=${jwt.id}`,
      `/findings?f=${marked.id}`,
    ]);

    fireEvent.click(within(panel).getByRole('button', { name: 'Cerrar el detalle del paso' }));
    expect(screen.queryByRole('complementary', { name: 'Detalle del paso' })).toBeNull();
    act(() => cy.tap('move-2'));
    expect(screen.getByRole('complementary', { name: 'Detalle del paso' })).toBeTruthy();
    act(() => cy.tap(null));
    expect(screen.queryByRole('complementary', { name: 'Detalle del paso' })).toBeNull();
  });

  it('shortens long transitions until asked for all', async () => {
    const many = Array.from({ length: 12 }, (_, i) => ({
      from: 'state:none',
      to: 'state:foothold',
      kind: 'attack_step' as const,
      attrs: { technique: `T${1000 + i}`, tactic: 'TA0001', finding: jwt.id },
    }));
    renderView(<AttackView scan={{ ...graphsScan, attack: { nodes: graphsScan.attack!.nodes, edges: many }, paths: [] }} />);
    showGraph();
    const cy = await graph();
    act(() => cy.tap('move-0'));
    const panel = screen.getByRole('complementary', { name: 'Detalle del paso' });
    expect(within(panel).getAllByRole('listitem')).toHaveLength(8);
    fireEvent.click(within(panel).getByRole('button', { name: 'Mostrar las 12' }));
    expect(within(panel).getAllByRole('listitem')).toHaveLength(12);
  });

  it('explains why there may be no paths', () => {
    renderView(<AttackView scan={noPathsScan} />);
    expect(screen.getByText('No se encontraron rutas de ataque')).toBeTruthy();
    expect(screen.queryByRole('list', { name: 'Rutas por prioridad' })).toBeNull();
    showGraph();
    expect(screen.getByText('No se encontraron rutas de ataque')).toBeTruthy();
    expect(screen.getByText(/ningún hallazgo tiene evidencia suficiente/)).toBeTruthy();
    expect(screen.getByText(/no se detectaron puntos de entrada/)).toBeTruthy();
    expect(screen.getByText(/solo se usan en desarrollo/)).toBeTruthy();
    expect(screen.getByText(/Ningún hallazgo da lugar a un paso de ataque/)).toBeTruthy();
    expect(screen.queryByTestId('graph-canvas')).toBeNull();
  });

  it('offers every step as a table, with the same detail panel', async () => {
    renderView(<AttackView scan={graphsScan} />);
    showGraph();
    await graph();
    fireEvent.click(screen.getByRole('button', { name: 'Ver como tabla' }));
    expect(screen.queryByTestId('graph-canvas')).toBeNull();
    const table = screen.getByRole('table', { name: 'Pasos del grafo de ataque' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(6);
    expect(rows[0]!.textContent).toContain('Dependencia expuesta');
    expect(rows[1]!.textContent).toContain('Debilidad (CWE)');

    fireEvent.click(
      within(table).getByRole('button', {
        name: 'Ver detalle del paso T1189: Internet, sin acceso → Acceso inicial a la aplicación',
      }),
    );
    const items = within(screen.getByRole('complementary', { name: 'Detalle del paso' })).getAllByRole('listitem');
    // The step picked in the table comes first.
    expect(items[0]!.textContent).toContain('marked@0.3.5');

    showGraph();
    await graph();
  });

  it('has keyboard-reachable zoom and fit controls', async () => {
    renderView(<AttackView scan={graphsScan} />);
    showGraph();
    const cy = await graph();
    const tools = screen.getByRole('toolbar', { name: 'Controles del grafo' });
    fireEvent.click(within(tools).getByRole('button', { name: 'Acercar' }));
    expect(cy.zoomLevel).toBeCloseTo(1.25);
    fireEvent.click(within(tools).getByRole('button', { name: 'Ajustar a la pantalla' }));
    expect(cy.fits).toBe(1);
  });
});

describe('attack path chains', () => {
  it('shows each path as a chain of steps from the real origin, by priority', () => {
    renderView(<AttackView scan={graphsScan} />);
    expect(screen.queryByTestId('graph-canvas')).toBeNull();
    const [first, second] = chains();
    expect(within(first!).getByRole('heading', { level: 3 }).textContent).toBe('Ruta #1 · Prioridad 9.0');
    expect(first!.textContent).toContain('3 saltos');
    const steps = within(within(first!).getByRole('list', { name: 'Pasos de la ruta #1' })).getAllByRole('listitem');
    expect(steps).toHaveLength(4);
    expect(steps[0]!.textContent).toBe('OrigenInternet, sin acceso');
    expect(steps[1]!.textContent).toContain('Crítica');
    expect(steps[1]!.textContent).toContain('T1190');
    expect(steps[1]!.textContent).toContain('Acceso inicial');
    expect(steps[1]!.textContent).toContain('jsonwebtoken@0.4.0');
    expect(steps[2]!.textContent).toContain('Ejecución');
    expect(steps[2]!.textContent).toContain('lodash@4.17.20');
    expect(steps[3]!.textContent).toContain('Recolección');
    expect(steps[3]!.textContent).toContain('T1005');
    expect(within(second!).getByRole('heading', { level: 3 }).textContent).toBe('Ruta #2 · Prioridad 6.0');
    expect(second!.textContent).toContain('4 saltos');
    expect(second!.textContent).toContain('Escalada de privilegios');
    expect(second!.textContent).toContain('marked@0.3.5');
  });

  it('shows the finding behind a picked step', () => {
    renderView(<AttackView scan={graphsScan} />);
    const step = within(chains()[1]!).getByRole('button', { name: /T1078/ });
    expect(step.getAttribute('aria-pressed')).toBe('false');
    fireEvent.click(step);
    expect(step.getAttribute('aria-pressed')).toBe('true');
    const panel = screen.getByRole('complementary', { name: 'Detalle del paso' });
    expect(panel.textContent).toContain('Acceso inicial a la aplicación → Credenciales o privilegios elevados');
    const items = within(panel).getAllByRole('listitem');
    expect(items[0]!.textContent).toContain('En la ruta seleccionada');
    expect(items[0]!.textContent).toContain('marked@0.3.5');
    fireEvent.click(within(panel).getByRole('link', { name: 'Ver hallazgo' }));
    expect(screen.getByTestId('location').textContent).toBe(`/findings?f=${marked.id}`);
  });

  it('pages many paths, keeping the one from ?f= visible', () => {
    const base = graphsScan.paths![1]!;
    const many = Array.from({ length: 23 }, (_, i) => ({ ...base, priority: 30 - i }));
    many[21] = { ...graphsScan.paths![0]!, priority: 1 };
    const scan = { ...graphsScan, paths: many };
    renderView(<AttackView scan={scan} />);
    expect(chains()).toHaveLength(10);
    fireEvent.click(screen.getByRole('button', { name: 'Mostrar 10 rutas más (de 23)' }));
    expect(chains()).toHaveLength(20);
    fireEvent.click(screen.getByRole('button', { name: 'Mostrar 3 rutas más (de 23)' }));
    expect(chains()).toHaveLength(23);
    expect(screen.queryByRole('button', { name: /rutas más/ })).toBeNull();
    cleanup();

    renderView(<AttackView scan={scan} />, `/paths?f=${marked.id}`);
    expect(chains()).toHaveLength(23);
  });

  it('switches between chains, graph and table', async () => {
    renderView(<AttackView scan={graphsScan} />);
    const views = screen.getByRole('group', { name: 'Vista de las rutas' });
    const button = (name: string) => within(views).getByRole('button', { name });
    expect(button('Ver rutas').getAttribute('aria-pressed')).toBe('true');
    fireEvent.click(button('Ver como tabla'));
    expect(screen.getByRole('table', { name: 'Pasos del grafo de ataque' })).toBeTruthy();
    expect(button('Ver como tabla').getAttribute('aria-pressed')).toBe('true');
    fireEvent.click(button('Ver grafo'));
    await graph();
    fireEvent.click(button('Ver rutas'));
    expect(chains()).toHaveLength(2);
  });
});

describe('structure graph', () => {
  it('shows only nodes with findings by default, and everything on demand', async () => {
    renderView(<StructureView scan={graphsScan} />);
    const filter = screen.getByRole('checkbox', { name: 'Solo con hallazgos (4)' }) as HTMLInputElement;
    expect(filter.checked).toBe(true);
    expect(screen.getByText(`Mostrando 7 de ${7 + CLEAN_DEPS} nodos`)).toBeTruthy();
    let cy = await graph();
    expect(cy.elements_.filter((e) => !e.isEdge())).toHaveLength(7);

    fireEvent.click(filter);
    expect(screen.getByText(`Mostrando ${7 + CLEAN_DEPS} de ${7 + CLEAN_DEPS} nodos`)).toBeTruthy();
    cy = await graph();
    expect(cy.elements_.filter((e) => !e.isEdge())).toHaveLength(7 + CLEAN_DEPS);
  });

  it('marks nodes by kind, dev scope and worst severity with text', async () => {
    renderView(<StructureView scan={graphsScan} />);
    const cy = await graph();
    const node = cy.element(jwt.component_id)!;
    expect(node.hasClass('vuln')).toBe(true);
    expect(node.hasClass('critical')).toBe(true);
    expect(node.def.data.label).toBe('jsonwebtoken 0.4.0\nCrítica');
    expect(cy.element(lodash.component_id)!.hasClass('transitive')).toBe(true);
    expect(cy.element('dependency:npm:mocha@5.0.0')!.hasClass('dev')).toBe(true);
    expect(cy.element('entrypoint:npm:server.ts')!.hasClass('entrypoint')).toBe(true);
    expect(cy.layouts[0]).toMatchObject({ name: 'concentric', minNodeSpacing: 34 });
    const legend = screen.getByRole('list', { name: 'Leyenda' });
    expect(legend.textContent).toContain('Punto de entrada');
    expect(legend.textContent).toContain('Crítica');
  });

  it('lists the nodes as a table', () => {
    renderView(<StructureView scan={graphsScan} />);
    fireEvent.click(screen.getByRole('button', { name: 'Ver como tabla' }));
    const table = screen.getByRole('table', { name: 'Nodos del grafo de estructura' });
    const row = within(table).getByText('mocha').closest('tr')!;
    expect(row.textContent).toContain('Dependencia directa');
    expect(row.textContent).toContain('Desarrollo');
    expect(row.textContent).toContain('Baja');
    expect(within(table).getAllByRole('row')).toHaveLength(8);
  });
});

function view(id: string): ScanView {
  return {
    id,
    project_id: 'juice-shop',
    target: '/src/juice-shop',
    scope: 'static',
    ai_mode: 'none',
    status: 'completed',
    created_at: '2026-12-01T09:40:00Z',
    started_at: '2026-12-01T09:42:00Z',
  };
}

describe('paths page', () => {
  function serve(scan: Scan) {
    const api = getFakeApi();
    api.on('GET', /^\/api\/scans$/, () => json({ scans: [view('scan-g')], limit: 20, offset: 0 }));
    api.on('GET', /^\/api\/scans\/scan-g\/result$/, () => json(scan));
    return api;
  }

  it('loads the latest scan and switches between attack and structure', async () => {
    const api = serve(graphsScan);
    renderApp('/paths');
    expect(await screen.findByRole('heading', { level: 1, name: 'Rutas de ataque MITRE ATT&CK' })).toBeTruthy();
    await screen.findByText(/2 cadenas potenciales derivadas de dependencias vulnerables en juice-shop/);
    expect(api.requests.some((r) => r.path === '/api/scans/scan-g/result')).toBe(true);
    const tabs = screen.getByRole('tablist', { name: 'Tipo de grafo' });
    expect(within(tabs).getByRole('tab', { name: 'Ataque' }).getAttribute('aria-selected')).toBe('true');
    expect(chains()).toHaveLength(2);
    showGraph();
    expect(pathButtons()).toHaveLength(2);
    await graph();

    fireEvent.click(within(tabs).getByRole('tab', { name: 'Estructura' }));
    expect(screen.getByRole('checkbox', { name: /Solo con hallazgos/ })).toBeTruthy();
    await graph();
  });

  it('tells the user to run a scan when there is none', async () => {
    renderApp('/paths');
    expect(await screen.findByText('Este proyecto aún no tiene evaluaciones terminadas')).toBeTruthy();
  });

  it('is translated to English', async () => {
    window.localStorage.setItem('pim.lang', 'en');
    serve(graphsScan);
    renderApp('/paths');
    expect(await screen.findByRole('heading', { level: 1, name: 'MITRE ATT&CK attack paths' })).toBeTruthy();
    await screen.findByRole('list', { name: 'Paths by priority' });
    expect(screen.getByText('Path #1')).toBeTruthy();
    expect(screen.getByText('3 hops')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'View graph' }));
    expect(screen.getByText('Internet, no access → Initial access to the application → Code execution on the server → Access to data')).toBeTruthy();
    await graph();
  });
});

describe('catalogs', () => {
  it('has every graphs key in both languages', () => {
    const graphKeys = (lang: 'es' | 'en') =>
      Object.keys(catalogs[lang])
        .filter((k) => /^(graphs|paths|structure)\./.test(k))
        .sort();
    expect(graphKeys('en')).toEqual(graphKeys('es'));
    expect(graphKeys('es').length).toBeGreaterThan(60);
  });
});
