import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import verifierSource from '../../../../internal/agents/verifier/verifier.go?raw';
import reasonsSource from '../../../../internal/agents/reach/reasons.go?raw';
import type { Finding, Scan, Usage } from '../../api/types';
import { catalogs, LANGS } from '../../i18n/catalogs';
import { I18nProvider } from '../../i18n/I18nProvider';
import { resetPrefs } from '../../test/render';
import { debug, expressJwt, fixtureScan, jwt, lodash, marked, minimist } from './fixture';
import { FindingsView } from './FindingsView';
import { DEFAULT_FILTERS, DEV_ONLY_DETAIL, facetCounts, filtersFromParams, sortFindings, USAGE_STATES, usageState } from './model';

const at = (file: string, line = 1) => ({ file, line });
const withUsage = (f: Finding, usage: Usage): Finding => ({ ...f, usage });

const HOSTILE = '<img src=x onerror=alert(1)>/`a|b`/[x](http://evil.example)/\u202Efdp.js';
const viaDebug = withUsage(debug, { state: 'via_dependency', via: 'express', locations: [at('app.js', 3)] });
const usedLodash = withUsage(lodash, {
  state: 'function_used',
  function: 'template',
  locations: [at('src/a.js', 2), at(HOSTILE, 10)],
  locations_total: 30,
});
const seenEjwt = withUsage(expressJwt, { state: 'package_used', function: 'default', reason: 'function_not_seen', locations: [at('b.js')] });
const notFoundJwt = withUsage(jwt, { state: 'not_found' });
const unknownMinimist = withUsage(minimist, { state: 'unknown', reason: 'dynamic_loading' });
// marked has no usage, as in another ecosystem.
const all = [viaDebug, marked, notFoundJwt, unknownMinimist, usedLodash, seenEjwt];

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
const filter = () => screen.getByLabelText('Uso en tu código') as HTMLSelectElement;
const section = () => screen.getByRole('region', { name: 'Uso en tu código' });

describe('usage texts', () => {
  const reasons = Array.from(reasonsSource.matchAll(/^\s+[A-Z]\w+ = "([a-z0-9_]+)"$/gm), (m) => m[1] ?? '');

  it('every reason of the reach agent has a text in both languages', () => {
    // As many as constants declared, so none escapes the pattern above.
    expect(reasons).toHaveLength((reasonsSource.match(/^\s+[A-Z]\w+\s*=/gm) ?? []).length);
    expect(reasons.length).toBeGreaterThan(20);
    for (const lang of LANGS) {
      const missing = reasons.filter((r) => !(`usage.reason.${r}` in catalogs[lang]));
      expect(missing, lang).toEqual([]);
    }
  });

  it('has no text for a reason that no longer exists', () => {
    const translated = Object.keys(catalogs.es).filter((k) => k.startsWith('usage.reason.'));
    expect(translated.sort()).toEqual(reasons.map((r) => `usage.reason.${r}`).sort());
  });

  it('not_found always says that it does not mean safe', () => {
    expect(catalogs.es['usage.state.not_found']).toBe('No se vio uso (no significa que sea seguro)');
    expect(catalogs.en['usage.state.not_found']).toContain('does not mean it is safe');
  });

  it('knows how the verifier marks development-only dependencies', () => {
    expect(verifierSource).toContain(`= "${DEV_ONLY_DETAIL};`);
  });
});

describe('usage model', () => {
  it('counts each state and leaves findings without usage only in "all"', () => {
    const counts = facetCounts(all, { ...DEFAULT_FILTERS, showDismissed: true }).usage;
    expect(counts).toEqual({ all: 6, function_used: 1, package_used: 1, via_dependency: 1, unknown: 1, not_found: 1 });
  });

  it('sorts used findings first, by priority within a state, and those without usage last', () => {
    const second = withUsage({ ...jwt, id: 'second' }, { state: 'function_used', function: 'verify', locations: [at('a.js')] });
    expect(sortFindings([...all, second], 'usage').map((f) => f.id)).toEqual([
      'second',
      lodash.id,
      expressJwt.id,
      debug.id,
      minimist.id,
      jwt.id,
      marked.id,
    ]);
    const plain = all.map((f) => ({ ...f, usage: undefined }));
    expect(sortFindings(all, 'priority').map((f) => f.id)).toEqual(sortFindings(plain, 'priority').map((f) => f.id));
  });

  it('reads the filter from the URL and treats a newer state as unknown', () => {
    expect(filtersFromParams(new URLSearchParams('usage=not_found')).usage).toBe('not_found');
    expect(filtersFromParams(new URLSearchParams('usage=bogus')).usage).toBe('all');
    expect(usageState({ ...jwt, usage: { state: 'brand_new' as Usage['state'] } })).toBe('unknown');
    expect(usageState(jwt)).toBeUndefined();
  });
});

describe('usage in the findings page', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('each row says the state in words', () => {
    renderView('/findings?dismissed=1');
    const text = (f: Finding) => rows().find((r) => r.dataset.finding === f.id)?.textContent;
    expect(text(lodash)).toContain('Uso en tu código: Usa la función vulnerable');
    expect(text(jwt)).toContain('Uso en tu código: No se vio uso (no significa que sea seguro)');
    expect(text(minimist)).toContain('Uso en tu código: No se pudo saber');
    expect(text(marked)).not.toContain('Uso en tu código');
  });

  it('filters by state and sorts by usage without changing the default order', () => {
    renderView();
    expect(rowIds()).toEqual([jwt.id, expressJwt.id, lodash.id, debug.id, minimist.id]);
    expect(Array.from(filter().options, (o) => o.value)).toEqual(['all', ...USAGE_STATES]);
    fireEvent.change(screen.getByLabelText('Ordenar por'), { target: { value: 'usage' } });
    expect(rowIds()).toEqual([lodash.id, expressJwt.id, debug.id, minimist.id, jwt.id]);
    fireEvent.change(filter(), { target: { value: 'via_dependency' } });
    expect(rowIds()).toEqual([debug.id]);
  });

  it('the detail shows function, locations and how many more there are', () => {
    renderView(`/findings?f=${lodash.id}`);
    const s = section();
    expect(s.textContent).toContain('El código usa una función que el aviso señala como vulnerable.');
    const places = Array.from(within(s).getByText('Ubicaciones').parentElement!.querySelectorAll('dd'), (d) => d.textContent);
    expect(places).toEqual(['src/a.js:2', `${HOSTILE}:10`, 'y 28 más']);
    expect(within(s).getByText('Función vulnerable').nextSibling?.textContent).toBe('template');
    // Hostile paths stay text.
    expect(s.querySelector('img, a, code')).toBeNull();
  });

  it('the detail shows the dependency and the reason', () => {
    renderView(`/findings?f=${debug.id}`);
    expect(within(section()).getByText('Llega por').nextSibling?.textContent).toBe('express');
    cleanup();
    renderView(`/findings?f=${minimist.id}`);
    expect(section().textContent).toContain('No se pudo saber');
    expect(section().textContent).toContain('El código carga módulos cuyo nombre no se puede saber sin ejecutarlo.');
    cleanup();
    renderView('/findings?f=x', [withUsage({ ...jwt, id: 'x' }, { state: 'unknown', reason: 'constructor' })]);
    expect(section().textContent).toContain('Motivo: constructor');
  });

  it('scans without usage show no trace of it', () => {
    renderView(`/findings?f=${fixtureScan.findings!.findings[0]!.id}`, fixtureScan.findings!.findings);
    expect(document.body.textContent).not.toContain('Uso en tu código');
    const sorts = Array.from((screen.getByLabelText('Ordenar por') as HTMLSelectElement).options, (o) => o.value);
    expect(sorts).toEqual(['priority', 'cvss', 'epss', 'package']);
  });

  it('labels development-only evidence as such', () => {
    const dev = { kind: 'reachability' as const, source: 'verifier', location: '', detail: `${DEV_ONLY_DETAIL}; no llega a produccion: a -> b` };
    renderView(`/findings?f=${debug.id}`, [{ ...debug, evidence: [dev] }]);
    const kinds = Array.from(document.querySelectorAll('.pim-evidence dt'), (d) => d.textContent);
    expect(kinds).toContain('Solo en desarrollo');
    expect(kinds).not.toContain('Presente en producción');
  });
});
