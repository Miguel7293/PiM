import { cleanup, fireEvent, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { renderApp, resetPrefs } from '../test/render';

// Path, sidebar entry and page heading.
const pages: [string, string, string][] = [
  ['/', 'Dashboard', 'Dashboard de evaluación'],
  ['/findings', 'Hallazgos', 'Hallazgos'],
  ['/paths', 'Rutas de ataque', 'Rutas de ataque'],
  ['/reports', 'Informes', 'Informes'],
  ['/scans/new', 'Nueva evaluación', 'Nueva evaluación'],
  ['/activity', 'Actividad', 'Actividad'],
  ['/settings', 'Ajustes', 'Ajustes'],
];

const heading = () => screen.getByRole('heading', { level: 1 }).textContent;

describe('routes', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it.each(pages)('%s renders its title', (path, _entry, title) => {
    renderApp(path);
    expect(heading()).toBe(title);
  });

  it('navigates between every page from the sidebar', () => {
    renderApp('/');
    const nav = screen.getByRole('navigation', { name: 'Navegación principal' });
    for (const [, entry, title] of [...pages.slice(1), pages[0]!]) {
      const link = within(nav).getByRole('link', { name: new RegExp(`^${entry}`) });
      fireEvent.click(link);
      expect(heading()).toBe(title);
      expect(link.getAttribute('aria-current')).toBe('page');
    }
  });

  it('the top bar button opens a new scan', () => {
    renderApp('/');
    fireEvent.click(within(screen.getByRole('banner')).getByRole('link', { name: 'Nueva evaluación' }));
    expect(heading()).toBe('Nueva evaluación');
  });

  it('unknown paths go to the dashboard', () => {
    renderApp('/does-not-exist');
    expect(heading()).toBe('Dashboard de evaluación');
  });

  it('shows the wordmark, no icons and the local-only footer', () => {
    renderApp('/');
    const nav = screen.getByRole('navigation', { name: 'Navegación principal' });
    expect(within(nav).getByRole('link', { name: 'PiM, inicio' })).toBeTruthy();
    expect(nav.querySelector('.pim-wordmark__i')?.textContent).toBe('i');
    expect(nav.querySelector('svg')).toBeNull();
    expect(nav.querySelector('.pim-local')?.textContent).toMatch(/^Solo local · 127\.0\.0\.1/);
    // The API reports no product version, so none is shown.
    expect(nav.textContent).not.toMatch(/v\d+\.\d+/);
  });

  it('the project picker has an accessible name', async () => {
    renderApp('/');
    expect(await within(screen.getByRole('banner')).findByRole('combobox', { name: 'Proyecto' })).toBeTruthy();
  });
});
