import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { json } from '../test/fakeApi';
import { getFakeApi, resetPrefs, TEST_TOKEN } from '../test/render';
import { setToken } from './session';
import { downloadReport, REPORT_FORMATS, reportFileName, reportPath } from './reports';

const scanId = 'b'.repeat(32);

describe('reports', () => {
  const original = { createObjectURL: URL.createObjectURL, revokeObjectURL: URL.revokeObjectURL };
  let saved: string[];
  let blobs: Blob[];

  beforeEach(() => {
    resetPrefs();
    setToken(TEST_TOKEN);
    saved = [];
    blobs = [];
    Object.assign(URL, {
      createObjectURL: vi.fn((blob: Blob) => {
        blobs.push(blob);
        return 'blob:report';
      }),
      revokeObjectURL: vi.fn(),
    });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      saved.push(`${this.download} ${this.href}`);
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    Object.assign(URL, original);
  });

  it('builds the report URL without any token', () => {
    expect(reportPath('scan 1', 'html', 'en')).toBe('/api/scans/scan%201/report?format=html&lang=en');
    expect(reportFileName('0123456789', 'md', 'es')).toBe('pim-report-01234567-es.md');
  });

  it('downloads html, json and md with the token in the header and saves each as a file', async () => {
    const api = getFakeApi();
    api.on('GET', /^\/api\/scans\/[^/]+\/report$/, (r) => new Response(`body ${r.path}`));

    for (const format of REPORT_FORMATS) await downloadReport(scanId, format, 'es');

    expect(api.requests.map((r) => r.path)).toEqual(REPORT_FORMATS.map((f) => `/api/scans/${scanId}/report?format=${f}&lang=es`));
    for (const r of api.requests) {
      expect(r.headers.get('Authorization')).toBe(`Bearer ${TEST_TOKEN}`);
      expect(r.path).not.toContain(TEST_TOKEN);
    }
    expect(saved).toEqual(['html', 'json', 'md'].map((f) => `pim-report-bbbbbbbb-es.${f} blob:report`));
    expect(await blobs[0]!.text()).toBe(`body /api/scans/${scanId}/report?format=html&lang=es`);
    expect(document.querySelector('a[download]')).toBeNull();
  });

  it('saves nothing when the API fails', async () => {
    getFakeApi().on('GET', /^\/api\/scans\/[^/]+\/report$/, () => json({ error: 'boom' }, 500));
    await expect(downloadReport(scanId, 'html', 'en')).rejects.toMatchObject({ status: 500, message: 'boom' });
    expect(saved).toEqual([]);
  });
});
