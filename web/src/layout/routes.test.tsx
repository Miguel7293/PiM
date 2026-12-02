import { cleanup, fireEvent, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { renderApp, resetPrefs } from '../test/render';

const pages: [string, string][] = [
  ['/', 'Dashboard'],
  ['/findings', 'Hallazgos'],
  ['/paths', 'Rutas de ataque'],
  ['/reports', 'Informes'],
  ['/scans/new', 'Nueva evaluación'],
  ['/activity', 'Actividad'],
  ['/settings', 'Ajustes'],
];

const heading = () => screen.getByRole('heading', { level: 1 }).textContent;

describe('routes', () => {
  beforeEach(resetPrefs);
  afterEach(cleanup);

  it.each(pages)('%s renders its title', (path, title) => {
    renderApp(path);
    expect(heading()).toBe(title);
  });

  it('navigates between every page from the sidebar', () => {
    renderApp('/');
    const nav = screen.getByRole('navigation', { name: 'Navegación principal' });
    for (const [, title] of [...pages.slice(1), pages[0]!]) {
      const link = within(nav).getByRole('link', { name: new RegExp(`^${title}`) });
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
    expect(heading()).toBe('Dashboard');
  });

  it('shows the logo, wordmark and local-only pill', () => {
    renderApp('/');
    const nav = screen.getByRole('navigation', { name: 'Navegación principal' });
    expect(within(nav).getByRole('link', { name: 'PiM, inicio' })).toBeTruthy();
    expect(nav.querySelector('.pim-wordmark__i')?.textContent).toBe('i');
    expect(nav.textContent).toContain('Solo local');
    expect(nav.textContent).toContain('127.0.0.1');
  });
});
