// Server-sent events over fetch. EventSource cannot send the Authorization
// header and the token must not travel in the query string, so the stream is
// read and parsed here.
import { ApiError, apiFetch } from './client';

export interface SSEMessage {
  event: string;
  data: string;
  /** Last event ID seen on the stream, if any. */
  id?: string;
}

/** Incremental parser: feed it text chunks as they arrive. */
export class SSEParser {
  private buffer = '';
  private data: string[] = [];
  private event = '';
  lastEventId = '';

  push(chunk: string): SSEMessage[] {
    this.buffer += chunk;
    const messages: SSEMessage[] = [];
    for (;;) {
      const end = /\r\n|\r|\n/.exec(this.buffer);
      if (!end) break;
      // A trailing \r may be the first half of a \r\n split across chunks.
      if (end[0] === '\r' && end.index === this.buffer.length - 1) break;
      const line = this.buffer.slice(0, end.index);
      this.buffer = this.buffer.slice(end.index + end[0].length);
      const message = this.line(line);
      if (message) messages.push(message);
    }
    return messages;
  }

  private line(line: string): SSEMessage | null {
    if (line === '') {
      const data = this.data;
      const event = this.event || 'message';
      this.data = [];
      this.event = '';
      if (data.length === 0) return null;
      return { event, data: data.join('\n'), ...(this.lastEventId ? { id: this.lastEventId } : {}) };
    }
    if (line.startsWith(':')) return null;
    const colon = line.indexOf(':');
    const field = colon < 0 ? line : line.slice(0, colon);
    let value = colon < 0 ? '' : line.slice(colon + 1);
    if (value.startsWith(' ')) value = value.slice(1);
    switch (field) {
      case 'event':
        this.event = value;
        break;
      case 'data':
        this.data.push(value);
        break;
      case 'id':
        if (!value.includes('\0')) this.lastEventId = value;
        break;
      default:
      // "retry" and unknown fields are ignored.
    }
    return null;
  }
}

export type StreamState = 'connecting' | 'open' | 'retrying';
export type StreamOutcome = 'ended' | 'aborted' | 'gave-up';

export interface StreamOptions {
  signal: AbortSignal;
  onMessage: (message: SSEMessage) => void;
  onState?: (state: StreamState) => void;
  /** The event that closes the stream for good. */
  endEvent?: string;
  /** Reconnections in a row without receiving anything. */
  maxRetries?: number;
  retryDelayMs?: number;
}

function wait(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(done, ms);
    signal.addEventListener('abort', done, { once: true });
    function done() {
      clearTimeout(timer);
      signal.removeEventListener('abort', done);
      resolve();
    }
  });
}

/**
 * Reads the event stream at path until endEvent arrives, the signal aborts,
 * or maxRetries reconnections fail in a row. Reconnections send
 * Last-Event-ID so the server skips what was already delivered. API errors
 * (4xx) are thrown and not retried.
 */
export async function streamSSE(path: string, options: StreamOptions): Promise<StreamOutcome> {
  const { signal, onMessage, onState, endEvent = 'end', maxRetries = 3, retryDelayMs = 1000 } = options;
  let lastEventId = '';
  let failures = 0;
  for (;;) {
    if (signal.aborted) return 'aborted';
    onState?.(failures === 0 ? 'connecting' : 'retrying');
    try {
      const headers: Record<string, string> = { Accept: 'text/event-stream' };
      if (lastEventId) headers['Last-Event-ID'] = lastEventId;
      const response = await apiFetch(path, { headers, signal });
      if (!response.body) throw new Error('event stream without a body');
      onState?.('open');
      const parser = new SSEParser();
      parser.lastEventId = lastEventId;
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        for (const message of parser.push(decoder.decode(value, { stream: true }))) {
          failures = 0;
          lastEventId = parser.lastEventId;
          onMessage(message);
          if (message.event === endEvent) {
            await reader.cancel().catch(() => undefined);
            return 'ended';
          }
        }
      }
    } catch (err) {
      if (signal.aborted) return 'aborted';
      if (err instanceof ApiError && err.status >= 400 && err.status < 500) throw err;
    }
    failures++;
    if (failures > maxRetries) return 'gave-up';
    onState?.('retrying');
    await wait(retryDelayMs * 2 ** (failures - 1), signal);
  }
}
