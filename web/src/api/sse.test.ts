import { beforeEach, describe, expect, it } from 'vitest';
import { json, sse } from '../test/fakeApi';
import { getFakeApi, resetPrefs, TEST_TOKEN } from '../test/render';
import { setToken } from './session';
import { SSEParser, streamSSE, type SSEMessage } from './sse';

describe('SSE parser', () => {
  it('assembles events split across chunks', () => {
    const parser = new SSEParser();
    const chunks = ['id: 1\nevent: ag', 'ent\ndata: {"a"', ':1}\n', '\nid: 2\nevent: end\ndata: {}\n\n'];
    const messages = chunks.flatMap((c) => parser.push(c));
    expect(messages).toEqual([
      { event: 'agent', data: '{"a":1}', id: '1' },
      { event: 'end', data: '{}', id: '2' },
    ]);
  });

  it('handles CRLF split between chunks, CR alone and multi-line data', () => {
    const parser = new SSEParser();
    const messages = [...parser.push('data: one\r'), ...parser.push('\ndata: two\r\r'), ...parser.push('data:three\r\n\r\n')];
    expect(messages).toEqual([
      { event: 'message', data: 'one\ntwo' },
      { event: 'message', data: 'three' },
    ]);
  });

  it('ignores comments, keep-alives and unknown fields', () => {
    const parser = new SSEParser();
    expect(parser.push(': keep-alive\n\nretry: 10\nfoo: bar\n\n')).toEqual([]);
    expect(parser.push('event: x\n\n')).toEqual([]);
    expect(parser.push('data: y\n\n')).toEqual([{ event: 'message', data: 'y' }]);
  });

  it('waits for the blank line before emitting', () => {
    const parser = new SSEParser();
    expect(parser.push('data: partial\n')).toEqual([]);
    expect(parser.push('\n')).toEqual([{ event: 'message', data: 'partial' }]);
  });
});

describe('streamSSE', () => {
  beforeEach(() => {
    resetPrefs();
    setToken(TEST_TOKEN);
  });

  it('reconnects with Last-Event-ID after the stream drops, then ends', async () => {
    const api = getFakeApi();
    let calls = 0;
    api.on('GET', /\/events$/, (req) => {
      calls++;
      return calls === 1
        ? sse(['id: 1\nevent: agent\ndata: a\n\nid: 2\nevent: agent\ndata: b\n\n'], req.signal)
        : sse(['id: 3\nevent: agent\ndata: c\n\nevent: end\ndata: {"status":"completed"}\n\n'], req.signal);
    });
    const got: SSEMessage[] = [];
    const outcome = await streamSSE('/api/scans/x/events', {
      signal: new AbortController().signal,
      onMessage: (m) => got.push(m),
      retryDelayMs: 1,
    });
    expect(outcome).toBe('ended');
    expect(got.map((m) => m.data)).toEqual(['a', 'b', 'c', '{"status":"completed"}']);
    expect(api.requests[0]!.headers.get('Last-Event-ID')).toBeNull();
    expect(api.requests[1]!.headers.get('Last-Event-ID')).toBe('2');
    for (const r of api.requests) {
      expect(r.headers.get('Authorization')).toBe(`Bearer ${TEST_TOKEN}`);
      expect(r.path).toBe('/api/scans/x/events');
    }
  });

  it('gives up after maxRetries failed reconnections', async () => {
    const api = getFakeApi();
    api.on('GET', /\/events$/, () => json({ error: 'internal error' }, 500));
    const outcome = await streamSSE('/api/scans/x/events', {
      signal: new AbortController().signal,
      onMessage: () => undefined,
      maxRetries: 2,
      retryDelayMs: 1,
    });
    expect(outcome).toBe('gave-up');
    expect(api.requests).toHaveLength(3);
  });

  it('does not retry client errors', async () => {
    const api = getFakeApi();
    api.on('GET', /\/events$/, () => json({ error: 'scan not found' }, 404));
    await expect(
      streamSSE('/api/scans/x/events', { signal: new AbortController().signal, onMessage: () => undefined, retryDelayMs: 1 }),
    ).rejects.toMatchObject({ status: 404 });
    expect(api.requests).toHaveLength(1);
  });

  it('stops when aborted', async () => {
    const api = getFakeApi();
    const controller = new AbortController();
    api.on('GET', /\/events$/, (req) => {
      const stream = new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(new TextEncoder().encode('event: agent\ndata: a\n\n'));
          req.signal?.addEventListener('abort', () => c.error(new DOMException('aborted', 'AbortError')));
        },
      });
      return new Response(stream);
    });
    const outcome = streamSSE('/api/scans/x/events', {
      signal: controller.signal,
      onMessage: () => controller.abort(),
    });
    await expect(outcome).resolves.toBe('aborted');
    expect(api.requests).toHaveLength(1);
  });
});
