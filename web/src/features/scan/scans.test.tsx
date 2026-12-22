import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { AgentEvent, ScanView } from '../../api/scans';
import type { ModelsView } from '../../api/settings';
import { translate } from '../../i18n/catalogs';
import { json, openStream, sse } from '../../test/fakeApi';
import { getFakeApi, renderApp, resetPrefs, TEST_TOKEN } from '../../test/render';
import { agentProgress, progressRatio } from './agents';
import { apiErrorMessage, isNoManifest, isTargetError } from './apiErrors';
import { ApiError } from '../../api/client';
import { targetName } from './ActivityPage';
import { recentTargets } from './NewScanPage';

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

const models = (view: Partial<ModelsView>) => () =>
  json({ configured: true, valid: true, models: {}, agents: {}, cooldown_seconds: 0, ...view });
const localModel = { provider: 'ollama', model: 'llama3', key_configured: false };
const cloudModel = { provider: 'anthropic', model: 'claude', key_env: 'ANTHROPIC_API_KEY', key_configured: true };
const targetInput = () => screen.getByLabelText('Carpeta del proyecto') as HTMLInputElement;
const modelBox = () => screen.getByRole('checkbox', { name: 'Usar modelo configurado' }) as HTMLInputElement;

describe('new scan form', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('shows every field and the start button on one screen', async () => {
    getFakeApi().on('GET', /^\/api\/settings\/models$/, models({ models: { local: localModel } }));
    renderApp('/scans/new');
    expect(targetInput()).toBeTruthy();
    expect(screen.getByLabelText('Alcance autorizado')).toBeTruthy();
    expect(screen.getByRole('checkbox', { name: /Confirmo que tengo autorización/ })).toBeTruthy();
    expect(document.body.textContent).toContain('Ley N.º 30096');
    expect(button('Iniciar evaluación')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Continuar' })).toBeNull();
    await waitFor(() => expect(modelBox().disabled).toBe(false));
    expect(modelBox().checked).toBe(false);
  });

  it('asks for a target, then for authorization, without posting', async () => {
    renderApp('/scans/new');
    fireEvent.click(button('Iniciar evaluación'));
    const target = targetInput();
    await waitFor(() => expect(document.activeElement).toBe(target));
    expect(target.getAttribute('aria-invalid')).toBe('true');
    const described = (target.getAttribute('aria-describedby') ?? '').split(' ').map((id) => document.getElementById(id)?.textContent);
    expect(described).toContain('Escribe la ruta de la carpeta del proyecto.');

    fireEvent.change(target, { target: { value: 'C:\\lab\\shop' } });
    expect(target.getAttribute('aria-invalid')).toBeNull();
    fireEvent.click(button('Iniciar evaluación'));
    const auth = screen.getByRole('checkbox', { name: /Confirmo que tengo autorización/ });
    await waitFor(() => expect(document.activeElement).toBe(auth));
    expect(document.getElementById(auth.getAttribute('aria-describedby') ?? '')?.textContent).toBe('Marca la casilla para iniciar la evaluación.');
    expect(getFakeApi().requests.some((r) => r.method === 'POST')).toBe(false);
  });

  it('disables the model option with a link to settings when no model is configured', async () => {
    getFakeApi().on('GET', /^\/api\/settings\/models$/, models({ configured: false }));
    renderApp('/scans/new');
    const link = await screen.findByRole('link', { name: 'Ir a Ajustes' });
    expect(link.getAttribute('href')).toBe('/settings');
    expect(modelBox().disabled).toBe(true);
    expect(document.getElementById(modelBox().getAttribute('aria-describedby') ?? '')?.textContent).toContain('No hay modelos configurados.');
  });

  it('warns about the cloud only for a cloud model', async () => {
    const api = getFakeApi();
    api.on('GET', /^\/api\/settings\/models$/, models({ models: { local: localModel } }));
    renderApp('/scans/new');
    await waitFor(() => expect(modelBox().disabled).toBe(false));
    fireEvent.click(modelBox());
    expect(screen.queryByText(/resumen de los hallazgos sale/)).toBeNull();
    cleanup();

    api.on('GET', /^\/api\/settings\/models$/, models({ models: { local: localModel, cloud: cloudModel } }));
    renderApp('/scans/new');
    await waitFor(() => expect(modelBox().disabled).toBe(false));
    expect(screen.queryByText(/resumen de los hallazgos sale/)).toBeNull();
    fireEvent.click(modelBox());
    expect(screen.getByText(/resumen de los hallazgos sale/)).toBeTruthy();
  });

  it('sends the configured model when the option is ticked', async () => {
    const api = getFakeApi();
    api.on('GET', /^\/api\/settings\/models$/, models({ models: { local: localModel } }));
    api.on('POST', /^\/api\/scans$/, () => json({ error: 'too many scans waiting; try again later' }, 503));
    renderApp('/scans/new');
    await waitFor(() => expect(modelBox().disabled).toBe(false));
    fireEvent.change(targetInput(), { target: { value: '/src/app' } });
    fireEvent.click(screen.getByRole('checkbox', { name: /Confirmo que tengo autorización/ }));
    fireEvent.click(modelBox());
    fireEvent.click(button('Iniciar evaluación'));
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toBe('Hay demasiadas evaluaciones en espera. Inténtalo más tarde.');
    expect(api.requests.find((r) => r.method === 'POST')!.body).toMatchObject({ ai: 'config' });
  });

  it('reads the code unless the ticked option is cleared', async () => {
    const api = getFakeApi();
    api.on('POST', /^\/api\/scans$/, () => json({ error: 'too many scans waiting; try again later' }, 503));
    renderApp('/scans/new');
    const box = screen.getByRole('checkbox', { name: 'Leer el código del proyecto' }) as HTMLInputElement;
    expect(box.checked).toBe(true);
    const help = document.getElementById(box.getAttribute('aria-describedby') ?? '')?.textContent;
    expect(help).toContain('Se lee en este equipo y no se envía a ningún modelo.');

    fireEvent.change(targetInput(), { target: { value: '/src/app' } });
    fireEvent.click(screen.getByRole('checkbox', { name: /Confirmo que tengo autorización/ }));
    const posts = () => api.requests.filter((r) => r.method === 'POST').map((r) => (r.body as { source?: boolean }).source);
    fireEvent.click(button('Iniciar evaluación'));
    await waitFor(() => expect(posts()).toEqual([true]));
    await waitFor(() => expect((button('Iniciar evaluación') as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(box);
    fireEvent.click(button('Iniciar evaluación'));
    await waitFor(() => expect(posts()).toEqual([true, false]));
  });

  it('shows the recognized files and the six phases beside the form', () => {
    renderApp('/scans/new');
    const table = screen.getByRole('table', { name: 'Archivos que reconoce PiM' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows.map((row) => within(row).getByRole('rowheader').textContent)).toEqual(['Go', 'npm', 'Python', 'Java', 'Rust', 'PHP']);
    expect(rows[1]!.textContent).toContain('pnpm-lock.yaml');
    expect(rows[4]!.textContent).toContain('Cargo.lock; sin él no se evalúa');
    expect(within(table).getAllByRole('columnheader').map((th) => th.textContent)).toEqual(['Ecosistema', 'Archivos', 'Precisión']);

    const phases = within(screen.getByRole('region', { name: 'Qué hace PiM' })).getAllByRole('listitem');
    expect(phases.map((li) => li.firstChild?.textContent)).toEqual(['Reconocimiento', 'OSINT / CVE', 'Uso en el código', 'Priorización', 'Grafo de ataque', 'Verificador']);
    expect(document.body.textContent).toContain('Los hallazgos son potenciales');
  });

  it('fills the folder from a recent scan without posting and focuses the field', async () => {
    getFakeApi().on('GET', /^\/api\/scans$/, () =>
      json({ scans: [scanView('completed', { target: '/src/shop' }), scanView('failed', { target: '/src/shop' }), scanView('completed', { target: 'C:\\lab\\api' })] }),
    );
    renderApp('/scans/new');
    const recent = await screen.findByRole('list', { name: 'Evaluaciones recientes' });
    const items = within(recent).getAllByRole('button');
    expect(items.map((b) => b.textContent)).toEqual(['/src/shop', 'C:\\lab\\api']);
    fireEvent.click(items[1]!);
    await waitFor(() => expect(document.activeElement).toBe(targetInput()));
    expect(targetInput().value).toBe('C:\\lab\\api');
    expect(getFakeApi().requests.some((r) => r.method === 'POST')).toBe(false);
    expect(getFakeApi().requests.some((r) => r.path === '/api/scans?limit=50' && r.method === 'GET')).toBe(true);
  });

  it('hides the recent scans when there are none', async () => {
    renderApp('/scans/new');
    await waitFor(() => expect(getFakeApi().requests.some((r) => r.path === '/api/scans?limit=50')).toBe(true));
    expect(screen.queryByRole('list', { name: 'Evaluaciones recientes' })).toBeNull();
  });

  it('shows a missing manifest under the target, links to the help and focuses the field', async () => {
    getFakeApi().on('POST', /^\/api\/scans$/, () => json({ error: 'target has no recognized manifest' }, 400));
    renderApp('/scans/new');
    fireEvent.change(targetInput(), { target: { value: '/tmp' } });
    fireEvent.click(screen.getByRole('checkbox', { name: /Confirmo que tengo autorización/ }));
    fireEvent.click(button('Iniciar evaluación'));
    const target = targetInput();
    await waitFor(() => expect(document.activeElement).toBe(target));
    expect(target.getAttribute('aria-invalid')).toBe('true');
    const errorId = (target.getAttribute('aria-describedby') ?? '').split(' ')[0]!;
    const error = document.getElementById(errorId)!;
    expect(error.textContent).toContain('La carpeta no tiene ningún manifiesto reconocido.');
    expect(error.textContent).toContain('package.json, go.mod, requirements.txt, poetry.lock, pom.xml, Cargo.toml, composer.json');
    expect(error.textContent).toContain('una web estática sin dependencias no tiene nada que analizar');
    expect(target.closest('.pim-field')!.contains(error)).toBe(true);
    expect(screen.queryByRole('alert')).toBeNull();

    fireEvent.click(within(error).getByRole('button', { name: 'Ver qué archivos reconoce PiM' }));
    expect(document.activeElement).toBe(screen.getByRole('heading', { level: 2, name: 'Archivos que reconoce PiM' }));
    expect(targetInput().value).toBe('/tmp');

    fireEvent.change(targetInput(), { target: { value: '/src/app' } });
    expect(document.getElementById(errorId)).toBeNull();
  });

  it('shows a missing path under the target too', async () => {
    getFakeApi().on('POST', /^\/api\/scans$/, () => json({ error: 'target does not exist' }, 400));
    renderApp('/scans/new');
    fireEvent.change(targetInput(), { target: { value: '/nope' } });
    fireEvent.click(screen.getByRole('checkbox', { name: /Confirmo que tengo autorización/ }));
    fireEvent.click(button('Iniciar evaluación'));
    await waitFor(() => expect(document.activeElement).toBe(targetInput()));
    expect(targetInput().closest('.pim-field')!.textContent).toContain('La ruta no existe o no se puede usar.');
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
    fireEvent.change(screen.getByLabelText('Alcance autorizado'), { target: { value: 'lab interno' } });
    fireEvent.click(screen.getByRole('checkbox', { name: /Confirmo que tengo autorización/ }));
    fireEvent.click(button('Iniciar evaluación'));

    expect(await screen.findByRole('heading', { name: 'Evaluación completada' })).toBeTruthy();
    const post = api.requests.find((r) => r.method === 'POST')!;
    expect(post.body).toEqual({ target: 'C:\\lab\\shop', scope: 'lab interno', authorized: true, ai: 'none', source: true });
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
    expect(heading()).toBe('Dashboard de evaluación');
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
      ['reach', 'waiting'],
      ['prioritize', 'waiting'],
      ['attackgraph', 'waiting'],
      ['verifier', 'waiting'],
      ['extra', 'failed'],
    ]);
    expect(agents[1]!.message).toBe('consultando');
    expect(progressRatio(agents)).toBeCloseTo(2 / 7);
    expect(agentProgress([event('osint', 'started')], 'failed')[1]!.state).toBe('failed');
    // An old scan, without the agent that looks for uses, does not show it waiting.
    expect(agentProgress([event('recon', 'finished')], 'completed').map((a) => a.agent)).toEqual(['recon']);
  });

  it('keeps each recent folder once, newest first', () => {
    expect(recentTargets(['/a', ' /b ', '/a', '', '/c', '/d', '/e', '/f'])).toEqual(['/a', '/b', '/c', '/d', '/e']);
    expect(recentTargets(['/a', '/b', '/c'], 2)).toEqual(['/a', '/b']);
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
    const noManifest =
      'The folder has no recognized manifest. PiM looks for package.json, go.mod, requirements.txt, poetry.lock, pom.xml, Cargo.toml, composer.json... Pick the root folder of the project; a static website with no dependencies has nothing to analyse.';
    expect(apiErrorMessage(t, new ApiError('target has no recognized manifest', 400))).toBe(noManifest);
    // v1.0 servers still send the old text.
    expect(apiErrorMessage(t, new ApiError('target has no go.mod or package.json', 400))).toBe(noManifest);
    expect(isNoManifest(new ApiError('target has no go.mod or package.json', 400))).toBe(true);
    expect(isNoManifest(new ApiError('target does not exist', 400))).toBe(false);
    expect(isTargetError(new ApiError('target does not exist', 400))).toBe(true);
    expect(isTargetError(new ApiError('target has no recognized manifest', 400))).toBe(true);
    expect(isTargetError(new ApiError('scope is too long', 400))).toBe(false);
    expect(isTargetError(new TypeError('Failed to fetch'))).toBe(false);
    expect(apiErrorMessage(t, new ApiError('something new', 400))).toBe('PiM answered with an error: something new');
    expect(apiErrorMessage(t, new TypeError('Failed to fetch'))).toMatch(/Could not reach PiM/);
  });
});
