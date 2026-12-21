import { waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { fixtureScan } from './features/findings/fixture';
import { json } from './test/fakeApi';
import { getFakeApi, resetPrefs, TEST_TOKEN } from './test/render';

beforeEach(resetPrefs);

afterEach(() => {
  document.body.innerHTML = '';
  window.history.replaceState(null, '', '/');
});

it('keeps the text and the caret while typing in a field bound to the URL', async () => {
  const api = getFakeApi();
  const scan = {
    id: 'scan-1',
    project_id: 'juice-shop',
    status: 'completed',
    created_at: '2026-12-01T09:40:00Z',
    started_at: '2026-12-01T09:42:00Z',
  };
  api.on('GET', /^\/api\/scans$/, () => json({ scans: [scan] }));
  api.on('GET', /^\/api\/scans\/scan-1\/result$/, () => json(fixtureScan));
  document.body.innerHTML = '<div id="root"></div>';
  window.history.replaceState(null, '', `/findings?q=lodsh#token=${TEST_TOKEN}`);
  await import('./main');
  const input = await waitFor(() => {
    const found = document.querySelector<HTMLInputElement>('.pim-finding-search__input');
    expect(found?.value).toBe('lodsh');
    return found!;
  });

  // A native event, not fireEvent: act() would flush a deferred navigation
  // and hide that React had already restored the old value.
  const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!;
  setValue.call(input, 'lodash');
  input.setSelectionRange(4, 4);
  input.dispatchEvent(new Event('input', { bubbles: true }));

  expect(input.value).toBe('lodash');
  expect(input.selectionStart).toBe(4);
  await waitFor(() => expect(window.location.search).toBe('?q=lodash'));
});
