// Session token handed out by `pim serve` in the URL fragment. It lives in
// memory and in sessionStorage (so a reload keeps working) but never in
// localStorage, the address bar or the console.

const STORAGE_KEY = 'pim.session';

export type SessionStatus = 'active' | 'missing' | 'rejected';

let token: string | null | undefined;
let rejected = false;
const listeners = new Set<() => void>();

function readStored(): string | null {
  try {
    return window.sessionStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

function writeStored(value: string | null): void {
  try {
    if (value === null) window.sessionStorage.removeItem(STORAGE_KEY);
    else window.sessionStorage.setItem(STORAGE_KEY, value);
  } catch {
    // Without sessionStorage the token only lasts until the page reloads.
  }
}

function emit(): void {
  for (const listener of listeners) listener();
}

/**
 * Takes the token from "#token=..." and removes the fragment from the URL,
 * so it stays out of the history and of anything copied from the address
 * bar. Call once, before the router reads the location.
 */
export function captureToken(): void {
  const hash = window.location.hash.replace(/^#/, '');
  if (!hash) return;
  const params = new URLSearchParams(hash);
  if (!params.has('token')) return;
  const value = params.get('token') ?? '';
  params.delete('token');
  const rest = params.toString();
  const { pathname, search } = window.location;
  window.history.replaceState(window.history.state, '', `${pathname}${search}${rest ? `#${rest}` : ''}`);
  if (value) setToken(value);
}

export function getToken(): string | null {
  if (token === undefined) token = readStored();
  return token;
}

export function setToken(value: string): void {
  token = value;
  rejected = false;
  writeStored(value);
  emit();
}

/** The server answered 401: the token is wrong or from an earlier run. */
export function rejectSession(): void {
  token = null;
  rejected = true;
  writeStored(null);
  emit();
}

export function sessionStatus(): SessionStatus {
  if (getToken()) return 'active';
  return rejected ? 'rejected' : 'missing';
}

export function subscribeSession(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** Forgets the in-memory state; tests call it between cases. */
export function resetSession(): void {
  token = undefined;
  rejected = false;
  writeStored(null);
  emit();
}
