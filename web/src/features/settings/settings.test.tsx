import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { setToken } from '../../api/session';
import type { MirrorsView, MirrorUpdate, ModelsView, SourceState } from '../../api/settings';
import { json, type FakeApi } from '../../test/fakeApi';
import { getFakeApi, renderApp, renderWithI18n, resetPrefs, TEST_TOKEN } from '../../test/render';
import { MirrorsPanel } from './MirrorsPanel';

const SECRET = 'sk-test-0123456789-do-not-show';

function modelsView(): ModelsView {
  return {
    configured: true,
    valid: true,
    models: {
      cloud: { provider: 'anthropic', model: 'claude-x', key_env: 'ANTHROPIC_API_KEY', key_configured: true },
      local: { provider: 'ollama', model: 'llama3.1', base_url: 'http://localhost:11434', key_configured: false },
    },
    agents: { default: ['local'], verifier: ['cloud', 'local'] },
    cooldown_seconds: 0,
  };
}

function serveSettings(api: FakeApi, view: ModelsView = modelsView(), secrets: string[] = ['ANTHROPIC_API_KEY']) {
  api.on('GET', /^\/api\/settings\/models$/, () => json(view));
  api.on('GET', /^\/api\/settings\/secrets$/, () => json({ names: secrets }));
}

const button = (name: string | RegExp) => screen.getByRole('button', { name });
const tab = (name: string) => fireEvent.click(screen.getByRole('tab', { name }));
const modelRow = (name: string) => screen.getByText(name, { selector: '.pim-settings__name' }).closest('li')!;

describe('settings: AI models', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('offers a base URL only for the local provider', async () => {
    serveSettings(getFakeApi());
    renderApp('/settings');
    const cloud = await waitFor(() => modelRow('cloud'));
    expect(within(cloud).queryByLabelText(/Dirección local/)).toBeNull();
    expect(within(cloud).getByText(/servicio oficial del proveedor con la clave ANTHROPIC_API_KEY/)).toBeTruthy();
    expect(within(modelRow('local')).getByLabelText(/Dirección local/)).toBeTruthy();

    // Switching the local model to a keyed provider drops its base URL.
    fireEvent.change(within(modelRow('local')).getByLabelText('Proveedor'), { target: { value: 'openai' } });
    expect(within(modelRow('local')).queryByLabelText(/Dirección local/)).toBeNull();
    let body: unknown;
    getFakeApi().on('PUT', /^\/api\/settings\/models$/, (req) => {
      body = req.body;
      return json(modelsView());
    });
    fireEvent.click(button('Guardar configuración'));
    await screen.findByText(/Guardado/);
    expect(body).toEqual({
      models: {
        cloud: { provider: 'anthropic', model: 'claude-x', key_env: 'ANTHROPIC_API_KEY' },
        local: { provider: 'openai', model: 'llama3.1', key_env: 'OPENAI_API_KEY' },
      },
      agents: { default: ['local'], verifier: ['cloud', 'local'] },
    });
  });

  it('validates like the API before saving', async () => {
    serveSettings(getFakeApi());
    renderApp('/settings');
    const url = await waitFor(() => within(modelRow('local')).getByLabelText(/Dirección local/));
    fireEvent.change(url, { target: { value: 'http://10.0.0.5:11434' } });
    expect(screen.getByRole('alert').textContent).toMatch(/127\.0\.0\.1, localhost o ::1/);
    expect((button('Guardar configuración') as HTMLButtonElement).disabled).toBe(true);

    fireEvent.change(url, { target: { value: 'http://127.0.0.1:11434' } });
    expect(screen.queryByRole('alert')).toBeNull();
    expect((button('Guardar configuración') as HTMLButtonElement).disabled).toBe(false);
  });

  it('shows API errors in plain language', async () => {
    const api = getFakeApi();
    serveSettings(api);
    api.on('PUT', /^\/api\/settings\/models$/, () =>
      json({ error: 'model "cloud": a model with key_env must use the provider\'s official endpoint; remove base_url' }, 400),
    );
    renderApp('/settings');
    fireEvent.change(await waitFor(() => within(modelRow('cloud')).getByLabelText('Modelo')), { target: { value: 'claude-y' } });
    fireEvent.click(button('Guardar configuración'));
    expect((await screen.findByRole('alert')).textContent).toMatch(/^PiM rechazó la configuración: model "cloud"/);
  });

  it('reorders a fallback chain', async () => {
    const api = getFakeApi();
    serveSettings(api);
    let body: { agents?: Record<string, string[]> } = {};
    api.on('PUT', /^\/api\/settings\/models$/, (req) => {
      body = req.body as typeof body;
      return json(modelsView());
    });
    renderApp('/settings');
    const chain = await screen.findByRole('list', { name: 'Modelos de Verificador, en orden' });
    expect(within(chain).getAllByRole('listitem').map((li) => li.querySelector('.pim-mono')?.textContent)).toEqual(['cloud', 'local']);
    fireEvent.click(within(chain).getByRole('button', { name: 'Bajar cloud' }));
    expect(within(chain).getAllByRole('listitem').map((li) => li.querySelector('.pim-mono')?.textContent)).toEqual(['local', 'cloud']);
    fireEvent.click(button('Guardar configuración'));
    await screen.findByText(/Guardado/);
    expect(body.agents?.verifier).toEqual(['local', 'cloud']);
  });

  it('tests a model and reports success or failure', async () => {
    const api = getFakeApi();
    serveSettings(api);
    api.on('POST', /^\/api\/settings\/models\/local\/test$/, () => json({ ok: true }));
    api.on('POST', /^\/api\/settings\/models\/cloud\/test$/, () => json({ ok: false, failure: 'http_status', status: 401 }));
    renderApp('/settings');

    fireEvent.click(await screen.findByRole('button', { name: 'Probar local' }));
    expect((await within(modelRow('local')).findByRole('status')).textContent).toBe('Funciona. El modelo respondió correctamente.');

    fireEvent.click(button('Probar cloud'));
    expect((await within(modelRow('cloud')).findByRole('status')).textContent).toMatch(/^Falló\. El proveedor rechazó la clave \(HTTP 401\)/);
  });

  it('cannot test unsaved changes', async () => {
    serveSettings(getFakeApi());
    renderApp('/settings');
    fireEvent.change(await waitFor(() => within(modelRow('local')).getByLabelText('Modelo')), { target: { value: 'qwen' } });
    expect((button('Probar local') as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText('Guarda los cambios para poder probar los modelos.')).toBeTruthy();
  });
});

describe('settings: keys', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('sends a key once, then forgets it', async () => {
    const api = getFakeApi();
    serveSettings(api, modelsView(), []);
    let sent: unknown;
    api.on('PUT', /^\/api\/settings\/secrets\/OPENAI_API_KEY$/, (req) => {
      sent = req.body;
      return json({ name: 'OPENAI_API_KEY', configured: true });
    });
    renderApp('/settings');
    tab('Claves');
    const input = (await screen.findByLabelText('Valor de OPENAI_API_KEY')) as HTMLInputElement;
    expect(input.type).toBe('password');
    fireEvent.change(input, { target: { value: SECRET } });
    fireEvent.click(within(input.closest('li')!).getByRole('button', { name: 'Guardar' }));

    expect(input.value).toBe('');
    expect(await screen.findByText('Clave guardada.')).toBeTruthy();
    expect(sent).toEqual({ value: SECRET });
    expect(document.body.innerHTML).not.toContain(SECRET);
    const stored = JSON.stringify({ ...window.localStorage }) + JSON.stringify({ ...window.sessionStorage });
    expect(stored).not.toContain(SECRET);
    expect(document.body.textContent).not.toContain(TEST_TOKEN);
  });

  it('rejects an empty key without calling the API', async () => {
    serveSettings(getFakeApi(), modelsView(), []);
    renderApp('/settings');
    tab('Claves');
    const input = await screen.findByLabelText('Valor de NVD_API_KEY');
    fireEvent.click(within(input.closest('li')!).getByRole('button', { name: 'Guardar' }));
    expect((await screen.findByRole('alert')).textContent).toMatch(/no puede estar vacía/);
    expect(getFakeApi().requests.some((r) => r.method === 'PUT')).toBe(false);
  });

  it('deletes a key only after confirmation', async () => {
    const api = getFakeApi();
    serveSettings(api);
    api.on('DELETE', /^\/api\/settings\/secrets\/ANTHROPIC_API_KEY$/, () => new Response(null, { status: 204 }));
    renderApp('/settings');
    tab('Claves');

    fireEvent.click(await screen.findByRole('button', { name: 'Borrar ANTHROPIC_API_KEY' }));
    const dialog = screen.getByRole('group', { name: 'Confirmar el borrado de ANTHROPIC_API_KEY' });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancelar' }));
    expect(screen.queryByRole('group', { name: /Confirmar el borrado/ })).toBeNull();
    expect(api.requests.some((r) => r.method === 'DELETE')).toBe(false);

    fireEvent.click(button('Borrar ANTHROPIC_API_KEY'));
    fireEvent.click(within(screen.getByRole('group', { name: /Confirmar el borrado/ })).getByRole('button', { name: 'Sí, borrar' }));
    expect(await screen.findByText('Clave borrada.')).toBeTruthy();
    expect(api.requests.filter((r) => r.method === 'DELETE').map((r) => r.path)).toEqual(['/api/settings/secrets/ANTHROPIC_API_KEY']);
  });
});

function mirrorsView(status: 'ok' | 'updating' = 'ok', records = 10): MirrorsView {
  return {
    mirrors: [
      { source: 'osv', ecosystem: 'Go', updated_at: '2026-12-01T09:00:00Z', records, status },
      { source: 'osv', ecosystem: 'npm', updated_at: '2026-12-01T09:00:00Z', records, status },
      { source: 'nvd', updated_at: null, records: 0, status: 'never' },
      { source: 'kev', updated_at: '2026-12-01T09:00:00Z', records: 5, status: 'ok' },
      { source: 'epss', updated_at: '2026-12-01T09:00:00Z', records: 7, status: 'ok' },
    ],
    methodology: [{ name: 'MITRE ATT&CK', version: '17.1', date: '2025-05-06', url: 'local' }],
  };
}

const job = (state: MirrorUpdate['state'], osv: SourceState, kev: SourceState): MirrorUpdate => ({
  state,
  started_at: '2026-12-02T10:00:00Z',
  sources: [
    { source: 'osv', state: osv },
    { source: 'kev', state: kev },
  ],
});

describe('settings: local databases', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  function renderMirrors() {
    setToken(TEST_TOKEN);
    return renderWithI18n(<MirrorsPanel pollMs={5} />);
  }

  it('lists sources, embedded data and the public-data note', async () => {
    const api = getFakeApi();
    const view = mirrorsView();
    view.mirrors.splice(2, 0, { source: 'osv', ecosystem: 'crates.io', updated_at: '2026-12-01T09:00:00Z', records: 10, status: 'ok' });
    api.on('GET', /^\/api\/settings\/mirrors$/, () => json(view));
    api.on('GET', /^\/api\/settings\/mirrors\/update$/, () => json({ state: 'idle', sources: [] }));
    renderMirrors();
    expect(await screen.findByText('OSV · Go')).toBeTruthy();
    expect(screen.getByText('OSV · Rust (crates.io)')).toBeTruthy();
    expect(screen.getByText('Nunca')).toBeTruthy();
    expect(screen.getByText('Sin datos')).toBeTruthy();
    expect(screen.getByText('MITRE ATT&CK')).toBeTruthy();
    expect(screen.getByText(/versión 17\.1/)).toBeTruthy();
    expect(screen.getByText(/Solo se descargan bases públicas/)).toBeTruthy();
    // One update button per source, not per OSV ecosystem.
    expect(screen.getAllByRole('button', { name: 'Actualizar OSV' })).toHaveLength(1);
  });

  it('starts an update and follows its progress', async () => {
    const api = getFakeApi();
    const polls = [job('running', 'done', 'running'), job('done', 'done', 'done')];
    let finished = false;
    api.on('GET', /^\/api\/settings\/mirrors$/, () => json(finished ? mirrorsView('ok', 42) : mirrorsView()));
    api.on('GET', /^\/api\/settings\/mirrors\/update$/, () => {
      if (!api.requests.some((r) => r.method === 'POST')) return json({ state: 'idle', sources: [] });
      const next = polls.shift() ?? job('done', 'done', 'done');
      if (next.state === 'done') finished = true;
      return json(next);
    });
    let sources: unknown;
    api.on('POST', /^\/api\/settings\/mirrors\/update$/, (req) => {
      sources = req.body;
      return json(job('running', 'running', 'pending'), 202);
    });
    renderMirrors();
    fireEvent.click(await screen.findByRole('button', { name: 'Actualizar todas' }));

    const bar = await screen.findByRole('progressbar');
    expect(sources).toEqual({ sources: ['osv', 'nvd', 'kev', 'epss'] });
    expect(bar.getAttribute('aria-valuemax')).toBe('2');
    expect((button('Actualizar todas') as HTMLButtonElement).disabled).toBe(true);

    expect(await screen.findByText('Actualización terminada.')).toBeTruthy();
    expect(screen.getByRole('progressbar').getAttribute('aria-valuenow')).toBe('2');
    expect(screen.getAllByText('42')).toHaveLength(2);
    expect((button('Actualizar todas') as HTMLButtonElement).disabled).toBe(false);
  });

  it('explains a 409 and shows the running update', async () => {
    const api = getFakeApi();
    api.on('GET', /^\/api\/settings\/mirrors$/, () => json(mirrorsView()));
    api.on('GET', /^\/api\/settings\/mirrors\/update$/, () =>
      api.requests.some((r) => r.method === 'POST') ? json(job('running', 'running', 'pending')) : json({ state: 'idle', sources: [] }),
    );
    api.on('POST', /^\/api\/settings\/mirrors\/update$/, () => json({ error: 'a mirror update is already running' }, 409));
    renderMirrors();
    fireEvent.click(await screen.findByRole('button', { name: 'Actualizar CISA KEV' }));

    expect((await screen.findByRole('alert')).textContent).toBe('Ya hay una actualización en curso. Se muestra su progreso.');
    expect(await screen.findByRole('progressbar')).toBeTruthy();
    expect(screen.getByText('Actualizando…')).toBeTruthy();
  });

  it('shows how to get details when a source fails', async () => {
    const api = getFakeApi();
    api.on('GET', /^\/api\/settings\/mirrors$/, () => json(mirrorsView()));
    api.on('GET', /^\/api\/settings\/mirrors\/update$/, () =>
      json({ ...job('error', 'done', 'error'), sources: [{ source: 'kev', state: 'error', error: 'update failed' }] }),
    );
    renderMirrors();
    expect(await screen.findByText('La actualización terminó con errores.')).toBeTruthy();
    expect(screen.getByText('pim mirror update --source kev')).toBeTruthy();
  });
});

describe('settings: interface', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('changes language and theme and reminds to back up the key', async () => {
    serveSettings(getFakeApi());
    renderApp('/settings');
    tab('Interfaz');
    expect(screen.getByText(/secret\.key/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Tema'), { target: { value: 'light' } });
    expect(document.documentElement.dataset.theme).toBe('light');
    fireEvent.change(screen.getByLabelText('Idioma', { selector: 'select' }), { target: { value: 'en' } });
    expect(await screen.findByRole('heading', { level: 1, name: 'Settings' })).toBeTruthy();
    expect(window.localStorage.getItem('pim.lang')).toBe('en');
  });

  it('moves between tabs with the keyboard', async () => {
    serveSettings(getFakeApi());
    renderApp('/settings');
    const first = screen.getByRole('tab', { name: 'Modelos de IA' });
    fireEvent.keyDown(first, { key: 'End' });
    expect(screen.getByRole('tab', { name: 'Interfaz' }).getAttribute('aria-selected')).toBe('true');
    expect(screen.getByRole('tabpanel', { name: 'Interfaz' })).toBeTruthy();
  });
});
