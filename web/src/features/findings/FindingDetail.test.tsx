import { cleanup, render, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import type { Evidence, Finding } from '../../api/types';
import { I18nProvider } from '../../i18n/I18nProvider';
import { resetPrefs } from '../../test/render';
import { FindingDetail } from './FindingDetail';

const NVD_URL = 'https://nvd.nist.gov/vuln/detail/CVE-2015-9235';
const EPSS_URL = 'https://www.first.org/epss/';
const KEV_URL = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
const VECTOR = 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';

// The evidence of jsonwebtoken 0.4.0 as the agents write it, plus a KEV
// note and a source PiM does not know.
const evidence: Evidence[] = [
  { kind: 'manifest', source: 'lockfile', detail: 'jsonwebtoken@0.4.0, scope=prod', location: '' },
  { kind: 'advisory', source: 'OSV', detail: 'GHSA-c7hr-j4mj-j2w6', location: '' },
  { kind: 'version_range', source: 'OSV', detail: 'SEMVER: introduced 0; fixed 4.2.2', location: '' },
  { kind: 'advisory', source: 'OSV', detail: 'CWE segun OSV: CWE-20', location: '' },
  { kind: 'advisory', source: 'NVD', detail: `CVSS 9.8; vector ${VECTOR}`, location: NVD_URL },
  { kind: 'advisory', source: 'EPSS', detail: 'probability 0.08367; date 2026-12-01', location: EPSS_URL },
  { kind: 'advisory', source: 'CISA KEV', detail: 'date added 2022-01-10; known ransomware false', location: KEV_URL },
  { kind: 'advisory', source: 'GitHub', detail: 'reviewed 2018-10-09', location: 'javascript:alert(1)' },
  { kind: 'reachability', source: 'verifier', detail: 'produccion: component:npm:juice-shop -> dependency:npm:jsonwebtoken@0.4.0', location: '' },
  { kind: 'model', source: 'verifier', detail: 'supported: jwt.verify is called without an algorithm list.', location: '' },
];

const jsonwebtoken: Finding = {
  id: 'f-jsonwebtoken',
  component_id: 'dependency:npm:jsonwebtoken@0.4.0',
  ecosystem: 'npm',
  package: 'jsonwebtoken',
  version: '0.4.0',
  vuln_id: 'GHSA-c7hr-j4mj-j2w6',
  aliases: ['CVE-2015-9235'],
  summary: 'Verification Bypass in jsonwebtoken',
  severity: 'critical',
  score: { cvss: 9.8, cvss_vector: VECTOR, epss: 0.08367, kev: true, priority: 62.1 },
  techniques: [
    { framework: 'CWE', id: 'CWE-20', name: 'Improper Input Validation' },
    { framework: 'OWASP', id: 'A03', name: 'Injection' },
  ],
  evidence,
  status: 'supported',
  agent: 'osint',
};

function renderDetail(f: Finding) {
  render(
    <MemoryRouter>
      <I18nProvider>
        <FindingDetail finding={f} inPath={false} onClose={() => {}} />
      </I18nProvider>
    </MemoryRouter>,
  );
  return document.querySelector('.pim-finding-detail') as HTMLElement;
}

const cells = (root: HTMLElement) => Array.from(root.querySelectorAll<HTMLElement>('.pim-evidence__cell'));
const cell = (root: HTMLElement, kind: string) => cells(root).find((c) => c.querySelector('dt')?.textContent === kind)!;

describe('FindingDetail evidence', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('shows only the advisory in its cell and the score sources under the scores', () => {
    const d = renderDetail(jsonwebtoken);
    expect(cells(d).map((c) => c.querySelector('dt')?.textContent)).toEqual([
      'Manifiesto',
      'Aviso',
      'Rango afectado',
      'Presente en producción',
      'Modelo',
      'Otra evidencia',
      'Versión con corrección',
    ]);
    const advisory = cell(d, 'Aviso');
    expect(advisory.querySelectorAll('dd')).toHaveLength(1);
    expect(advisory.textContent).toBe('AvisoGHSA-c7hr-j4mj-j2w6Fuente: OSV');
    expect(advisory.querySelector('.pim-mono')?.textContent).toBe('GHSA-c7hr-j4mj-j2w6');

    const scores = within(d).getByRole('list', { name: 'Puntuaciones' });
    const [cvss, epss] = Array.from(scores.querySelectorAll('li')) as unknown as [HTMLElement, HTMLElement];
    expect(cvss.querySelector('.pim-finding-score__source')?.textContent).toBe('Fuente: NVD');
    expect(within(cvss).getByRole('link', { name: 'NVD' }).getAttribute('href')).toBe(NVD_URL);
    expect(epss.querySelector('.pim-finding-score__source')?.textContent).toBe('Fuente: EPSS (2026-12-01)');
    expect(within(epss).getByRole('link', { name: 'EPSS (2026-12-01)' }).getAttribute('href')).toBe(EPSS_URL);

    // Nothing raw from NVD, EPSS or the CWE note is left in the evidence.
    const box = d.querySelector('.pim-evidence')!;
    expect(box.textContent).not.toContain('probability');
    expect(box.textContent).not.toContain('CVSS 9.8');
    expect(box.textContent).not.toContain('CWE');
    // CWE stays in the mapping.
    expect(within(d).getByRole('region', { name: 'Mapeo ATT&CK y CWE' }).textContent).toContain('CWE-20');
  });

  it('keeps unknown evidence as it came and marks the model opinion', () => {
    const d = renderDetail(jsonwebtoken);
    const other = cell(d, 'Otra evidencia');
    expect(other.textContent).toContain('date added 2022-01-10; known ransomware false');
    expect(other.textContent).toContain('Fuente: CISA KEV');
    expect(other.textContent).toContain('reviewed 2018-10-09');
    expect(other.textContent).toContain('Ubicación: javascript:alert(1)');
    expect(cell(d, 'Presente en producción').textContent).toContain('jsonwebtoken@0.4.0');
    expect(cell(d, 'Modelo').textContent).toContain('Opinión del modelo');
  });

  it('links only to the http(s) URLs the evidence carries, without opener', () => {
    const d = renderDetail(jsonwebtoken);
    const links = Array.from(d.querySelectorAll<HTMLAnchorElement>('a[target="_blank"]'));
    expect(links.map((a) => a.getAttribute('href')).sort()).toEqual([EPSS_URL, KEV_URL, NVD_URL].sort());
    for (const a of links) expect(a.getAttribute('rel')).toBe('noopener noreferrer');
  });

  it('links the advisory ID when its evidence has a URL', () => {
    const url = 'https://osv.dev/vulnerability/GHSA-c7hr-j4mj-j2w6';
    const d = renderDetail({
      ...jsonwebtoken,
      evidence: [{ kind: 'advisory', source: 'OSV', detail: 'GHSA-c7hr-j4mj-j2w6', location: url }],
    });
    const link = within(cell(d, 'Aviso')).getByRole('link', { name: 'GHSA-c7hr-j4mj-j2w6' });
    expect(link.getAttribute('href')).toBe(url);
    expect(link.getAttribute('rel')).toBe('noopener noreferrer');
  });

  it('loses no piece of the original evidence', () => {
    const d = renderDetail(jsonwebtoken);
    const text = d.textContent ?? '';
    const hrefs = Array.from(d.querySelectorAll('a')).map((a) => a.getAttribute('href'));
    const shown = (value: string) => value === '' || text.includes(value) || hrefs.includes(value);
    for (const e of evidence) {
      const nvd = /^CVSS (\S+); vector (.*)$/.exec(e.detail);
      const epss = /^probability (\S+); date (.*)$/.exec(e.detail);
      const cwe = /^CWE segun OSV: (.*)$/.exec(e.detail);
      if (epss) {
        // The probability is the EPSS score the block shows as a percent.
        expect(Number(epss[1])).toBe(jsonwebtoken.score.epss);
        expect(text).toMatch(/8\s?%/);
      }
      // Score evidence is shown by the score block, the CWE by the mapping.
      const parts = (nvd ? [nvd[1], nvd[2]] : epss ? [epss[2]] : cwe ? [cwe[1]] : [e.detail]).map((v) => v ?? '');
      for (const value of [...parts, e.source, e.location]) {
        expect(shown(value), `${e.source}: ${value}`).toBe(true);
      }
    }
  });
});
