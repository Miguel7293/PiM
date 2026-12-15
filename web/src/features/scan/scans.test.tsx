import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { AgentEvent, ScanView } from '../../api/scans';
import { translate } from '../../i18n/catalogs';
import { json, openStream, sse } from '../../test/fakeApi';
import { getFakeApi, renderApp, resetPrefs, TEST_TOKEN } from '../../test/render';
import { agentProgress, progressRatio } from './agents';
import { apiErrorMessage, isNoManifest } from './apiErrors';
import { ApiError } from '../../api/client';
import { targetName } from './ActivityPage';

const scanId = '0123456789abcdef0123456789abcdef';
const heading = () => screen.getByRole('heading', { level: 1 }).textContent;
const button = (name: string | RegExp) => screen.getByRole('button', { name });

function scanView(status: ScanView['status'], extra: Partial<ScanView> = {}): ScanView {
  return {
    id: scanId,
    project_id: 'abcdef012345',
    target: 'C:\\lab\\shop',
    scope: 'lab',
    ai_mode: 'none',
    status,
    created_at: '2026-12-01T09:42:00Z',
    ...extra,
  };
}

function event(agent: string, kind: AgentEvent['kind'], message = ''): AgentEvent {
  return { time: '2026-12-01T09:42:01Z', scan_id: scanId, agent, kind, message };
}

function frame(id: number, e: AgentEvent): string {
  return `id: ${id}\nevent: agent\ndata: ${JSON.stringify(e)}\n\n`;
}

describe('session screen', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('asks to open the URL from pim serve when there is no token', () => {
    renderApp('/', { session: false });
    expect(heading()).toBe('Abre la URL que muestra pim serve');
    expect(screen.queryByRole('navigation')).toBeNull();
    expect(getFakeApi().requests).toHaveLength(0);
  });

  it('switches language on that screen', () => {
    renderApp('/', { session: false });
    fireEvent.click(button('EN'));
    expect(heading()).toBe('Open the URL that pim serve prints');
  });

  it('shows the expired-session screen after a 401, without retrying', async () => {
    const api = getFakeApi();
    api.on('GET', /^\/api\/projects$/, () => json({ error: 'unauthorized' }, 401));
    renderApp('/');
    expect(await screen.findByRole('heading', { name: 'La sesión ya no es válida' })).toBeTruthy();
    await new Promise((r) => setTimeout(r, 20));
    expect(api.requests.filter((r) => r.path === '/api/projects')).toHaveLength(1);
    expect(document.body.textContent).not.toContain(TEST_TOKEN);
  });
});

describe('dashboard with the API', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('invites to a new scan when there are no projects', async () => {
    getFakeApi().on('GET', /^\/api\/projects$/, () => json({ projects: [] }));
    renderApp('/');
    expect(await screen.findByText('Aún no hay proyectos evaluados')).toBeTruthy();
    const main = screen.getByRole('main');
    expect(within(main).getByRole('link', { name: 'Nueva evaluación' }).getAttribute('href')).toBe('/scans/new');
    expect(within(screen.getByRole('banner')).getByText('Sin proyectos')).toBeTruthy();
  });

  it('explains a project without completed scans', async () => {
    getFakeApi().on('GET', /\/dashboard$/, () => json({ error: 'the project has no completed scans' }, 404));
    renderApp('/');
    expect(await screen.findByText('Este proyecto aún no tiene evaluaciones terminadas')).toBeTruthy();
  });

  it('loads the dashboard of the project picked in the top bar', async () => {
    const api = getFakeApi();
    renderApp('/');
    const picker = await screen.findByRole('combobox', { name: 'Proyecto' });
    await screen.findByRole('region', { name: 'Hallazgos por evaluación' });
    fireEvent.change(picker, { target: { value: 'pim' } });
    await waitFor(() => expect(api.requests.some((r) => r.path === '/api/projects/pim/dashboard')).toBe(true));
  });
});

describe('new scan wizard', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('needs a target, then does not advance without authorization', () => {
    renderApp('/scans/new');
    const cont = button('Continuar') as HTMLButtonElement;
    expect(cont.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('Carpeta del proyecto'), { target: { value: 'C:\\lab\\shop' } });
    expect(cont.disabled).toBe(false);
    fireEvent.click(cont);

    expect(screen.getByRole('heading', { level: 2 }).textContent).toBe('Autorización');
    expect(document.body.textContent).toContain('Ley N.º 30096');
    const next = button('Continuar') as HTMLButtonElement;
    expect(next.disabled).toBe(true);
    fireEvent.click(next);
    fireEvent.submit(next.closest('form')!);
    expect(screen.getByRole('heading', { level: 2 }).textContent).toBe('Autorización');

    fireEvent.click(screen.getByRole('checkbox', { name: /Confirmo que tengo autorización/ }));
    expect(next.disabled).toBe(false);
    fireEvent.click(next);
    expect(screen.getByRole('heading', { level: 2 }).textContent).toBe('Análisis con IA');
    expect(getFakeApi().requests.some((r) => r.method === 'POST')).toBe(false);
  });

  it('warns that configured AI may send a summary to the cloud', () => {
    renderApp('/scans/new');
    fireEvent.change(screen.getByLabelText('Carpeta del proyecto'), { target: { value: '/src/app' } });
    fireEvent.click(button('Continuar'));
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(button('Continuar'));
    expect(screen.queryByText(/resumen de los hallazgos sale/)).toBeNull();
    fireEvent.click(screen.getByRole('radio', { name: /Con IA configurada/ }));
    expect(screen.getByText(/resumen de los hallazgos sale/)).toBeTruthy();
  });

  it('lists the supported ecosystems in the target help', () => {
    renderApp('/scans/new');
    const help = screen.getByRole('list', { name: 'Archivos que reconoce PiM en cada ecosistema' });
    const items = within(help).getAllByRole('listitem').map((li) => li.textContent ?? '');
    expect(items.map((text) => text.split(':')[0])).toEqual(['Go', 'npm', 'Python', 'Java', 'Rust', 'PHP']);
    expect(items[4]).toContain('Cargo.lock');
    expect(items[5]).toMatch(/composer\.lock.*«no evaluadas»/);
  });

  it('explains a missing manifest and links back to the help', async () => {
    getFakeApi().on('POST', /^\/api\/scans$/, () => json({ error: 'target has no recognized manifest' }, 400));
    renderApp('/scans/new');
    fireEvent.change(screen.getByLabelText('Carpeta del proyecto'), { target: { value: '/tmp' } });
    fireEvent.click(button('Continuar'));
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(button('Continuar'));
    fireEvent.click(button('Iniciar evaluación'));
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('La carpeta no tiene ningún manifiesto reconocido. Elige la carpeta raíz del proyecto.');
    expect(alert.textContent).not.toMatch(/go\.mod|package\.json/);
    expect(heading()).toBe('Nueva evaluación');
    fireEvent.click(within(alert).getByRole('button', { name: 'Ver qué archivos reconoce PiM' }));
    expect(screen.getByRole('list', { name: 'Archivos que reconoce PiM en cada ecosistema' })).toBeTruthy();
    expect((screen.getByLabelText('Carpeta del proyecto') as HTMLInputElement).value).toBe('/tmp');
  });
});

describe('scan flow', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('creates a scan, follows its progress and offers the results', async () => {
    const api = getFakeApi();
    let done = false;
    api.on('POST', /^\/api\/scans$/, () => json({ id: scanId, status: 'queued' }, 202));
    api.on('GET', /^\/api\/scans\/[0-9a-f]{32}$/, () =>
      json(done ? scanView('completed', { duration_ms: 4000, summary: { findings: 3, counts: { critical: 1, high: 1, medium: 1, low: 0, unknown: 0 }, kev: 0, gaps: 0, paths: 1 } }) : scanView('queued')),
    );
    api.on('GET', /\/events$/, (req) => {
      const events = [
        frame(1, event('recon', 'started', 'leyendo go.mod')),
        frame(2, event('recon', 'finished', 'grafo de estructura listo')),
        frame(3, event('osint', 'started')),
        frame(4, event('osint', 'finished', '3 hallazgos candidatos')),
        frame(5, event('prioritize', 'finished')),
        frame(6, event('attackgraph', 'finished')),
        frame(7, event('verifier', 'finished')),
        'event: end\ndata: {"status":"completed"}\n\n',
      ].join('');
      done = true;
      // Split mid-event to exercise the parser on the real path.
      return sse([events.slice(0, 50), events.slice(50, 333), events.slice(333)], req.signal);
    });

    renderApp('/scans/new');
    fireEvent.change(screen.getByLabelText('Carpeta del proyecto'), { target: { value: '  C:\\lab\\shop  ' } });
    fireEvent.click(button('Continuar'));
    fireEvent.change(screen.getByLabelText('Alcance autorizado'), { target: { value: 'lab interno' } });
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(button('Continuar'));
    fireEvent.click(button('Iniciar evaluación'));

    expect(await screen.findByRole('heading', { name: 'Evaluación completada' })).toBeTruthy();
    const post = api.requests.find((r) => r.method === 'POST')!;
    expect(post.body).toEqual({ target: 'C:\\lab\\shop', scope: 'lab interno', authorized: true, ai: 'none' });
    expect(heading()).toBe('Evaluando shop');

    const progress = screen.getByRole('progressbar', { name: 'Avance' });
    expect(progress.getAttribute('aria-valuenow')).toBe('100');
    const agents = screen.getByRole('region', { name: 'Agentes' });
    expect(within(agents).getAllByRole('listitem')).toHaveLength(5);
    expect(within(agents).getAllByText('Terminado')).toHaveLength(5);
    const log = screen.getByRole('log');
    expect(log.textContent).toContain('[recon]');
    expect(log.textContent).toContain('3 hallazgos candidatos');
    expect(document.body.textContent).toContain('3 hallazgos potenciales.');
    expect(screen.queryByRole('button', { name: 'Cancelar evaluación' })).toBeNull();
    for (const name of ['Informe Markdown (ES)', 'Informe Markdown (EN)', 'Informe JSON (ES)', 'Informe JSON (EN)']) {
      expect(button(name)).toBeTruthy();
    }

    fireEvent.click(button('Ver en el dashboard'));
    expect(heading()).toBe('Dashboard');
    for (const r of api.requests) expect(r.headers.get('Authorization')).toBe(`Bearer ${TEST_TOKEN}`);
  });

  it('cancels a running scan', async () => {
    const api = getFakeApi();
    api.on('GET', /^\/api\/scans\/[0-9a-f]{32}$/, () => json(scanView('running')));
    api.on('GET', /\/events$/, (req) => openStream(req.signal));
    api.on('DELETE', /^\/api\/scans\/[0-9a-f]{32}$/, () => json({ id: scanId }, 202));
    renderApp(`/activity/${scanId}`);
    fireEvent.click(await screen.findByRole('button', { name: 'Cancelar evaluación' }));
    await waitFor(() => expect(api.requests.some((r) => r.method === 'DELETE' && r.path === `/api/scans/${scanId}`)).toBe(true));
  });

  it('lists recent scans with their status and links to each one', async () => {
    getFakeApi().on('GET', /^\/api\/scans$/, () =>
      json({ scans: [scanView('completed', { duration_ms: 72000, summary: { findings: 4, counts: { critical: 0, high: 1, medium: 2, low: 1, unknown: 0 }, kev: 0, gaps: 0, paths: 0 } })] }),
    );
    renderApp('/activity');
    const link = await screen.findByRole('link', { name: 'shop' });
    expect(link.getAttribute('href')).toBe(`/activity/${scanId}`);
    const row = link.closest('tr')!;
    expect(row.textContent).toContain('Completada');
    expect(row.textContent).toContain('1 min 12 s');
  });
});

describe('scan helpers', () => {
  it('folds events into per-agent states', () => {
    const agents = agentProgress([event('recon', 'finished', 'ok'), event('osint', 'started', 'consultando'), event('extra', 'failed')]);
    expect(agents.map((a) => [a.agent, a.state])).toEqual([
      ['recon', 'done'],
      ['osint', 'running'],
      ['prioritize', 'waiting'],
      ['attackgraph', 'waiting'],
      ['verifier', 'waiting'],
      ['extra', 'failed'],
    ]);
    expect(agents[1]!.message).toBe('consultando');
    expect(progressRatio(agents)).toBeCloseTo(2 / 6);
    expect(agentProgress([event('osint', 'started')], 'failed')[1]!.state).toBe('failed');
  });

  it('names targets by their folder', () => {
    expect(targetName('C:\\lab\\shop')).toBe('shop');
    expect(targetName('/src/app/go.mod')).toBe('app');
    expect(targetName('C:\\lab\\billing\\pom.xml')).toBe('billing');
    expect(targetName('/src/engine/Cargo.toml')).toBe('engine');
    expect(targetName('/src/api/poetry.lock')).toBe('api');
    // A lockfile read next to a manifest is not a target on its own.
    expect(targetName('/src/engine/Cargo.lock')).toBe('Cargo.lock');
  });

  it('lists manifest targets by their project folder', async () => {
    getFakeApi().on('GET', /^\/api\/scans$/, () =>
      json({ scans: [scanView('completed', { id: 'a'.repeat(32), target: 'C:\\lab\\billing\\pom.xml' }), scanView('queued', { target: '/src/engine/Cargo.toml' })] }),
    );
    renderApp('/activity');
    expect(await screen.findByRole('link', { name: 'billing' })).toBeTruthy();
    expect(screen.getByRole('link', { name: 'engine' })).toBeTruthy();
  });

  it('translates known API errors and passes others through', () => {
    const t = (key: Parameters<typeof translate>[1], vars?: Record<string, string | number>) => translate('en', key, vars);
    expect(apiErrorMessage(t, new ApiError('scan already finished', 409))).toBe('The scan had already finished.');
    const noManifest = 'The folder has no recognized manifest. Pick the root folder of the project.';
    expect(apiErrorMessage(t, new ApiError('target has no recognized manifest', 400))).toBe(noManifest);
    // v1.0 servers still send the old text.
    expect(apiErrorMessage(t, new ApiError('target has no go.mod or package.json', 400))).toBe(noManifest);
    expect(isNoManifest(new ApiError('target has no go.mod or package.json', 400))).toBe(true);
    expect(isNoManifest(new ApiError('target does not exist', 400))).toBe(false);
    expect(apiErrorMessage(t, new ApiError('something new', 400))).toBe('PiM answered with an error: something new');
    expect(apiErrorMessage(t, new TypeError('Failed to fetch'))).toMatch(/Could not reach PiM/);
  });
});
