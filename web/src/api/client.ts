import { getToken, rejectSession } from './session';
import type { Health } from './types';

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

/** Reads the API's {"error": "..."} body; other bodies keep the HTTP status. */
async function errorFrom(response: Response): Promise<ApiError> {
  let message = `HTTP ${response.status}`;
  try {
    const body: unknown = await response.json();
    if (body && typeof body === 'object' && 'error' in body && typeof body.error === 'string') {
      message = body.error;
    }
  } catch {
    // Not JSON: keep the status.
  }
  return new ApiError(message, response.status);
}

/**
 * Calls the PiM API on the same origin with the session token. A 401 ends
 * the session, which shows the "open the URL from pim serve" screen; it is
 * never retried.
 */
export async function apiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const token = getToken();
  if (!token) throw new ApiError('no session', 401);
  const headers = new Headers(init.headers);
  headers.set('Authorization', `Bearer ${token}`);
  if (!headers.has('Accept')) headers.set('Accept', 'application/json');
  const response = await fetch(path, { ...init, headers, credentials: 'same-origin', cache: 'no-store' });
  if (response.status === 401) {
    rejectSession();
    throw await errorFrom(response);
  }
  if (!response.ok) throw await errorFrom(response);
  return response;
}

export async function apiJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await apiFetch(path, init);
  return (await response.json()) as T;
}

export async function getHealth(signal?: AbortSignal): Promise<Health> {
  const response = await fetch('/healthz', { headers: { Accept: 'application/json' }, credentials: 'same-origin', signal });
  if (!response.ok) throw await errorFrom(response);
  return (await response.json()) as Health;
}
