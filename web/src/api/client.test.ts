import { beforeEach, describe, expect, it, vi } from 'vitest';
import { json } from '../test/fakeApi';
import { getFakeApi, resetPrefs, TEST_TOKEN } from '../test/render';
import { ApiError } from './client';
import { getDashboard } from './dashboard';
import { getReport } from './reports';
import { cancelScan, createScan, getScan, listProjects, listScans } from './scans';
import { sessionStatus, setToken } from './session';

const scanId = 'a'.repeat(32);

describe('API client', () => {
  beforeEach(() => {
    resetPrefs();
    setToken(TEST_TOKEN);
  });

  it('sends the bearer token on every call', async () => {
    const api = getFakeApi();
    api.on('GET', /^\/api\/scans\/[^/]+$/, () => json({ id: scanId, status: 'queued' }));
    api.on('DELETE', /^\/api\/scans\/[^/]+$/, () => json({ id: scanId }, 202));
    api.on('POST', /^\/api\/scans$/, () => json({ id: scanId, status: 'queued' }, 202));
    api.on('GET', /^\/api\/scans\/[^/]+\/report$/, () => new Response('# informe'));

    await listProjects();
    await getDashboard('juice-shop');
    await listScans({ limit: 5 });
    await getScan(scanId);
    await createScan({ target: '/src/app', scope: '', authorized: true, ai: 'none' });
    await cancelScan(scanId);
    await getReport(scanId, 'md', 'en');

    expect(api.requests).toHaveLength(7);
    for (const request of api.requests) {
      expect(request.headers.get('Authorization'), request.path).toBe(`Bearer ${TEST_TOKEN}`);
      expect(request.path).not.toContain(TEST_TOKEN);
    }
    expect(api.requests.map((r) => `${r.method} ${r.path}`)).toEqual([
      'GET /api/projects',
      'GET /api/projects/juice-shop/dashboard',
      'GET /api/scans?limit=5',
      `GET /api/scans/${scanId}`,
      'POST /api/scans',
      `DELETE /api/scans/${scanId}`,
      `GET /api/scans/${scanId}/report?format=md&lang=en`,
    ]);
    expect(api.requests[4]!.body).toEqual({ target: '/src/app', scope: '', authorized: true, ai: 'none' });
    expect(api.requests[4]!.headers.get('Content-Type')).toBe('application/json');
  });

  it('turns {"error": ...} into an ApiError with that message', async () => {
    getFakeApi().on('POST', /^\/api\/scans$/, () => json({ error: 'target does not exist' }, 400));
    const error = await createScan({ target: 'x', scope: '', authorized: true, ai: 'none' }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).status).toBe(400);
    expect((error as ApiError).message).toBe('target does not exist');
  });

  it('ends the session on 401 without retrying', async () => {
    const api = getFakeApi();
    api.on('GET', /^\/api\/projects$/, () => json({ error: 'unauthorized' }, 401));
    await expect(listProjects()).rejects.toMatchObject({ status: 401 });
    expect(api.requests).toHaveLength(1);
    expect(sessionStatus()).toBe('rejected');
  });

  it('makes no request without a token', async () => {
    resetPrefs();
    const api = getFakeApi();
    await expect(listProjects()).rejects.toMatchObject({ status: 401 });
    expect(api.requests).toHaveLength(0);
    expect(sessionStatus()).toBe('missing');
  });

  it('never logs the token', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) => vi.spyOn(console, m));
    getFakeApi().on('GET', /^\/api\/projects$/, () => json({ error: 'boom' }, 500));
    await listProjects().catch(() => undefined);
    for (const spy of spies) {
      for (const call of spy.mock.calls) expect(JSON.stringify(call)).not.toContain(TEST_TOKEN);
    }
  });
});
