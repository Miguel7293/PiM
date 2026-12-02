import { render } from '@testing-library/react';
import type { ReactElement } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { vi } from 'vitest';
import { App } from '../App';
import { resetSession, setToken } from '../api/session';
import { I18nProvider } from '../i18n/I18nProvider';
import { installFakeApi, type FakeApi } from './fakeApi';

export const TEST_TOKEN = 'test-token';

let fakeApi: FakeApi | null = null;

/** The fake API of the current test, installed on first use. */
export function getFakeApi(): FakeApi {
  fakeApi ??= installFakeApi();
  return fakeApi;
}

/**
 * Renders the whole app at path. By default it has a session token and the
 * fake API serving the sample data.
 */
export function renderApp(path = '/', { session = true }: { session?: boolean } = {}) {
  getFakeApi();
  if (session) setToken(TEST_TOKEN);
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}

/** Renders a component with i18n (Spanish unless localStorage says otherwise). */
export function renderWithI18n(ui: ReactElement) {
  return render(<I18nProvider>{ui}</I18nProvider>);
}

export function resetPrefs() {
  window.localStorage.clear();
  window.sessionStorage.clear();
  document.documentElement.removeAttribute('lang');
  document.documentElement.removeAttribute('data-theme');
  resetSession();
  vi.unstubAllGlobals();
  fakeApi = null;
}
