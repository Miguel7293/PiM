// A stand-in for the PiM API in tests: routes fetch calls to handlers and
// records every request. Defaults serve the sample dashboard.
import { vi } from 'vitest';
import { sampleDashboard } from '../api/dashboardSample';
import { sampleProjects } from '../api/sample';
import type { Project } from '../api/scans';

export interface FakeRequest {
  method: string;
  path: string;
  headers: Headers;
  body: unknown;
  signal?: AbortSignal;
}

type Handler = (request: FakeRequest, match: RegExpMatchArray) => Response | Promise<Response>;

export interface FakeApi {
  requests: FakeRequest[];
  /** Adds a route; later routes win over earlier ones and the defaults. */
  on: (method: string, pattern: RegExp, handler: Handler) => void;
}

export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

/** An event stream that sends chunks in order, then closes (or errors on abort). */
export function sse(chunks: string[], signal?: AbortSignal): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      signal?.addEventListener('abort', () => controller.error(new DOMException('aborted', 'AbortError')));
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
      controller.close();
    },
  });
  return new Response(stream, { status: 200, headers: { 'Content-Type': 'text/event-stream' } });
}

/** A stream that stays open until the request is aborted. */
export function openStream(signal?: AbortSignal): Response {
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      signal?.addEventListener('abort', () => controller.error(new DOMException('aborted', 'AbortError')));
    },
  });
  return new Response(stream, { status: 200, headers: { 'Content-Type': 'text/event-stream' } });
}

export const fakeProjects: Project[] = sampleProjects.map((p) => ({
  ...p,
  path: `/src/${p.name}`,
  created_at: '2026-11-20T10:00:00Z',
}));

export function installFakeApi(): FakeApi {
  const routes: [string, RegExp, Handler][] = [];
  const api: FakeApi = {
    requests: [],
    on: (method, pattern, handler) => {
      routes.unshift([method, pattern, handler]);
    },
  };
  api.on('GET', /^\/api\/projects$/, () => json({ projects: fakeProjects }));
  api.on('GET', /^\/api\/projects\/([^/]+)\/dashboard$/, (_, m) => json(sampleDashboard(decodeURIComponent(m[1] ?? ''))));
  api.on('GET', /^\/api\/scans$/, () => json({ scans: [], limit: 20, offset: 0 }));

  const fetchMock = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = new URL(String(input), window.location.origin);
    const method = (init.method ?? 'GET').toUpperCase();
    let body: unknown = init.body;
    if (typeof init.body === 'string') {
      try {
        body = JSON.parse(init.body);
      } catch {
        // Keep the raw text.
      }
    }
    const request: FakeRequest = {
      method,
      path: url.pathname + url.search,
      headers: new Headers(init.headers),
      body,
      signal: init.signal ?? undefined,
    };
    api.requests.push(request);
    if (init.signal?.aborted) throw new DOMException('aborted', 'AbortError');
    for (const [m, pattern, handler] of routes) {
      const match = url.pathname.match(pattern);
      if (m === method && match) return handler(request, match);
    }
    return json({ error: 'not found' }, 404);
  });
  vi.stubGlobal('fetch', fetchMock);
  return api;
}
