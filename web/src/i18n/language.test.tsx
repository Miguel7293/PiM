import { cleanup, fireEvent, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderApp, resetPrefs } from '../test/render';
import { LANG_STORAGE_KEY } from './I18nProvider';

describe('language selector', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it('defaults to Spanish and sets <html lang>', () => {
    renderApp('/findings');
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Hallazgos');
    expect(document.documentElement.lang).toBe('es');
  });

  it('switches to English, updates <html lang> and remembers the choice', () => {
    renderApp('/findings');
    fireEvent.click(screen.getByRole('button', { name: 'EN' }));
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Findings');
    expect(document.documentElement.lang).toBe('en');
    expect(window.localStorage.getItem(LANG_STORAGE_KEY)).toBe('en');
    expect(screen.getByRole('button', { name: 'EN' }).getAttribute('aria-pressed')).toBe('true');

    cleanup();
    renderApp('/findings');
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Findings');
  });

  it('ignores an invalid stored language', () => {
    window.localStorage.setItem(LANG_STORAGE_KEY, 'fr');
    renderApp('/');
    expect(document.documentElement.lang).toBe('es');
  });

  it('keeps working when localStorage throws', () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('denied');
    });
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('denied');
    });
    renderApp('/findings');
    fireEvent.click(screen.getByRole('button', { name: 'EN' }));
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Findings');
  });
});
