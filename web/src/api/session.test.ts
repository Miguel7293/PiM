import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { resetPrefs } from '../test/render';
import { captureToken, getToken, rejectSession, resetSession, sessionStatus } from './session';

function visit(url: string) {
  window.history.replaceState(null, '', url);
}

describe('session token', () => {
  beforeEach(resetPrefs);
  afterEach(() => visit('/'));

  it('reads the token from the fragment and removes it from the URL', () => {
    visit('/activity?x=1#token=s3cret');
    const before = window.history.length;
    captureToken();
    expect(getToken()).toBe('s3cret');
    expect(sessionStatus()).toBe('active');
    expect(window.location.hash).toBe('');
    expect(window.location.pathname).toBe('/activity');
    expect(window.location.search).toBe('?x=1');
    expect(window.location.href).not.toContain('s3cret');
    // Replaced, not pushed: the token is not left in the history.
    expect(window.history.length).toBe(before);
  });

  it('keeps it in sessionStorage, never in localStorage', () => {
    visit('/#token=abc');
    captureToken();
    expect(window.sessionStorage.getItem('pim.session')).toBe('abc');
    expect(JSON.stringify({ ...window.localStorage })).not.toContain('abc');
  });

  it('survives a reload through sessionStorage', () => {
    visit('/#token=abc');
    captureToken();
    resetSessionMemoryOnly();
    expect(getToken()).toBe('abc');
  });

  it('keeps other fragment parameters', () => {
    visit('/#token=abc&tab=2');
    captureToken();
    expect(window.location.hash).toBe('#tab=2');
  });

  it('leaves the URL alone without a token', () => {
    visit('/findings#section');
    captureToken();
    expect(window.location.hash).toBe('#section');
    expect(sessionStatus()).toBe('missing');
  });

  it('a rejected session forgets the token', () => {
    visit('/#token=abc');
    captureToken();
    rejectSession();
    expect(sessionStatus()).toBe('rejected');
    expect(getToken()).toBeNull();
    expect(window.sessionStorage.getItem('pim.session')).toBeNull();
  });
});

// resetSession also clears storage; a reload only loses memory.
function resetSessionMemoryOnly() {
  const stored = window.sessionStorage.getItem('pim.session');
  resetSession();
  if (stored) window.sessionStorage.setItem('pim.session', stored);
}
