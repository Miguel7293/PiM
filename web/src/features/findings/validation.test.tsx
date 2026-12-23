import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import type { Finding, Scan, Validation } from '../../api/types';
import { catalogs, LANGS } from '../../i18n/catalogs';
import { I18nProvider } from '../../i18n/I18nProvider';
import { json } from '../../test/fakeApi';
import { getFakeApi, renderApp, resetPrefs } from '../../test/render';
import { summarize } from '../report/model';
import css from './findings.css?raw';
import { debug, expressJwt, fixtureScan, jwt, lodash, marked, minimist } from './fixture';
import { FindingsView } from './FindingsView';
import { DEFAULT_FILTERS, facetCounts, filtersFromParams, sortFindings, VALIDATION_RESULTS, validationResult } from './model';
import { validationDate } from './validation';

// Read as text: neither the API nor the web may reach PoM. A new file counts too.
const pomSources = Object.entries(
  import.meta.glob<string>('../../../../internal/pom/{checks,runner}/*.go', { query: '?raw', import: 'default', eager: true }),
).filter(([path]) => !path.endsWith('_test.go'));

const HOSTILE = '<img src=x onerror=alert(1)> [x](http://evil.example) \u202Eana';
const DIGEST = `sha256:${'0a'.repeat(32)}`;
const withResult = (f: Finding, validation: Validation): Finding => ({ ...f, validation });

const confirmed = withResult(lodash, {
  result: 'confirmed',
  check: 'example-check',
  image_digest: DIGEST,
  authorized_by: 'ana',
  at: '2026-12-01T10:00:00Z',
  detail: 'control: HTTP 200, marker absent; check: HTTP 200, marker present',
});
const refuted = withResult(debug, { result: 'refuted' });
const inconclusive = withResult(minimist, { result: 'inconclusive', reason: 'copy_not_ready' });
const all = [refuted, marked, jwt, inconclusive, confirmed, expressJwt];

function renderView(path = '/findings', findings = all) {
  const scan: Scan = { ...fixtureScan, findings: { findings } };
  return render(
    <MemoryRouter initialEntries={[path]}>
      <I18nProvider>
        <FindingsView scan={scan} />
      </I18nProvider>
    </MemoryRouter>,
  );
}

const rows = () => within(screen.getByRole('list', { name: 'Lista de hallazgos' })).getAllByRole('button');
const rowIds = () => rows().map((r) => r.dataset.finding);
const section = () => screen.getByRole('region', { name: 'Resultado de la comprobación' });
const REFUTED = 'No ocurrió en las condiciones probadas (no significa que sea seguro)';

describe('validation texts', () => {
  const declared = pomSources.flatMap(([, source]) => source.match(/\bReason\w+\s*=\s/g) ?? []);
  const reasons = pomSources.flatMap(([, source]) =>
    Array.from(source.matchAll(/\bReason\w+\s*=\s*"([a-z0-9_.-]+)"/g), (m) => m[1] ?? ''),
  );

  it('every PoM reason has a text in both languages, and no text is left over', () => {
    expect(reasons).toHaveLength(declared.length);
    expect(reasons.length).toBeGreaterThan(15);
    for (const lang of LANGS) {
      const translated = Object.keys(catalogs[lang]).filter((k) => k.startsWith('validation.reason.'));
      expect(translated.sort(), lang).toEqual(reasons.map((r) => `validation.reason.${r}`).sort());
    }
  });

  it('refuted always says that it does not mean safe', () => {
    expect(catalogs.es['validation.state.refuted']).toBe(REFUTED);
    expect(catalogs.en['validation.state.refuted']).toContain('does not mean it is safe');
  });

  it('no result uses a colour that means fine', () => {
    const rules = css.match(/\.pim-validation--[^}]+\}/g) ?? [];
    expect(rules).toHaveLength(2);
    expect(rules.join()).not.toMatch(/refuted|--color-ok|--color-fix|--status-supported/);
  });

  it('shows a date with its year, and what is not a date as it came', () => {
    expect(validationDate('es', '2026-12-01T10:00:00Z')).toContain('2026');
    expect(validationDate('en', 'yesterday')).toBe('yesterday');
  });
});

describe('validation model', () => {
  it('counts each result, reads the filter from the URL and treats a newer one as inconclusive', () => {
    expect(facetCounts(all, { ...DEFAULT_FILTERS, showDismissed: true }).validation).toEqual({
      all: 6,
      confirmed: 1,
      inconclusive: 1,
      refuted: 1,
    });
    expect(filtersFromParams(new URLSearchParams('validation=refuted')).validation).toBe('refuted');
    expect(filtersFromParams(new URLSearchParams('validation=bogus')).validation).toBe('all');
    expect(validationResult(withResult(jwt, { result: 'brand_new' as Validation['result'] }))).toBe('inconclusive');
    expect(validationResult(jwt)).toBeUndefined();
  });

  it('does not change the default order or the totals', () => {
    const plain = all.map((f) => ({ ...f, validation: undefined }));
    expect(sortFindings(all, 'priority').map((f) => f.id)).toEqual(sortFindings(plain, 'priority').map((f) => f.id));
    const summary = (findings: Finding[]) => summarize({ ...fixtureScan, findings: { findings } });
    expect(summary(all)).toMatchObject({ checked: true, dismissed: summary(plain).dismissed, total: summary(plain).total });
    expect(summary(plain).checked).toBe(false);
  });
});

describe('validation in the findings page', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('rows with a result say it in words, and the filter finds each one', () => {
    renderView();
    const text = (f: Finding) => rows().find((r) => r.dataset.finding === f.id)?.textContent;
    expect(text(confirmed)).toContain('Comprobación: Confirmado en una copia de la aplicación');
    expect(text(refuted)).toContain(`Comprobación: ${REFUTED}`);
    expect(text(inconclusive)).toContain('Comprobación: No concluyente');
    expect(text(jwt)).not.toContain('Comprobación');

    const filter = screen.getByLabelText('Comprobación') as HTMLSelectElement;
    expect(Array.from(filter.options, (o) => o.value)).toEqual(['all', ...VALIDATION_RESULTS]);
    for (const f of [confirmed, refuted, inconclusive]) {
      fireEvent.change(filter, { target: { value: f.validation?.result } });
      expect(rowIds()).toEqual([f.id]);
    }
  });

  it('the detail shows every field of the result', () => {
    renderView(`/findings?f=${confirmed.id}`);
    const s = section();
    const value = (label: string) => within(s).getByText(label).nextSibling?.textContent;
    expect(s.textContent).toContain('Confirmado en una copia de la aplicación');
    expect(s.textContent).toContain('Solo vale para esa imagen y esas condiciones.');
    expect(value('Fecha')).toContain('2026');
    expect(value('Autorizado por')).toBe('ana');
    expect(value('Prueba usada')).toBe('example-check');
    expect(value('Imagen')).toBe(DIGEST);
    expect(value('Detalle')).toBe(confirmed.validation?.detail);
    // Read only, and no text beside it that denies the result.
    expect(within(s).queryAllByRole('button')).toEqual([]);
    expect(screen.queryByText(/no un ataque confirmado/)).toBeNull();
  });

  it('refuted and inconclusive are told apart, by text and by style', () => {
    renderView(`/findings?f=${refuted.id}`);
    expect(section().textContent).toContain(REFUTED);
    expect(section().querySelector('.pim-validation--refuted')).not.toBeNull();
    expect(section().querySelector('svg, img')).toBeNull();
    cleanup();
    renderView(`/findings?f=${inconclusive.id}`);
    expect(section().textContent).toContain('No concluyente');
    expect(section().textContent).toContain('no aceptó conexiones a tiempo');
    expect(section().querySelector('.pim-validation--inconclusive')).not.toBeNull();
  });

  it('an unknown reason shows a general text and the code; hostile values stay text', () => {
    const v = { result: 'inconclusive' as const, reason: HOSTILE, check: HOSTILE, authorized_by: HOSTILE, detail: HOSTILE };
    renderView('/findings?f=x', [withResult({ ...jwt, id: 'x' }, v)]);
    expect(section().textContent).toContain('El motivo no tiene una descripción en esta versión de PiM.');
    expect(within(section()).getByText('Código del motivo').nextSibling?.textContent).toBe(HOSTILE);
    expect(within(section()).getAllByText(HOSTILE)).toHaveLength(4);
    expect(section().querySelector('img, a')).toBeNull();
  });

  it('scans without results show no trace of it, even with the filter in the URL', () => {
    const plain = fixtureScan.findings!.findings;
    renderView(`/findings?validation=confirmed&f=${jwt.id}`, plain);
    expect(document.body.textContent).not.toContain('omprobación');
    expect(rows().length).toBeGreaterThan(1);
  });
});

describe('the notice of each page', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  const plain = all.map((f) => ({ ...f, validation: undefined }));
  const id = '0123456789abcdef0123456789abcdef';
  const view = { id, project_id: 'juice-shop', target: '/src/juice-shop', scope: 'lab', ai_mode: 'none', status: 'completed', created_at: '2026-12-01T09:42:00Z' };
  const PAGES = ['/', '/findings', '/paths', '/reports', `/activity/${id}`];

  /** Opens a page whose scan has these findings, or whose result fails. */
  async function open(path: string, findings?: Finding[]) {
    const api = getFakeApi();
    api.on('GET', /^\/api\/scans$/, () => json({ scans: [view] }));
    api.on('GET', /^\/api\/scans\/[^/]+$/, () => json(view));
    api.on('GET', /\/events$/, () => json({}, 404));
    api.on('GET', /^\/api\/scans\/[^/]+\/result$/, () =>
      findings ? json({ ...fixtureScan, findings: { findings } }) : json({ error: 'failed' }, 500),
    );
    renderApp(path);
    await waitFor(() => expect(api.requests.some((r) => r.path.endsWith('/result'))).toBe(true));
    // Lets the page draw the answer.
    await new Promise((r) => setTimeout(r, 20));
  }
  const page = () => screen.getByRole('main').textContent;

  for (const lang of LANGS) {
    const { 'notice.checked': checked, 'notice.potential': potential } = catalogs[lang];

    it.each(PAGES)(`says what was tried only if there are results (${lang}): %s`, async (path) => {
      window.localStorage.setItem('pim.lang', lang);
      await open(path, all);
      await waitFor(() => expect(page()).toContain(checked));
      expect(page()).not.toContain(potential);
      cleanup();
      resetPrefs();
      window.localStorage.setItem('pim.lang', lang);
      await open(path, plain);
      await waitFor(() => expect(page()).toContain(potential));
      expect(page()).not.toContain(checked);
    });
  }

  it.each(['/', `/activity/${id}`])('does not deny a result that could not be read: %s', async (path) => {
    await open(path);
    await waitFor(() => expect(page()).toContain(catalogs.es['notice.checked']));
  });
});
