import { test as base, expect, type Page, type TestInfo } from '@playwright/test';
import { join } from 'node:path';
import { en } from '../src/i18n/en';
import { es } from '../src/i18n/es';

export { expect, en, es };

function env(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set: run the tests with "npm run test:e2e"`);
  return value;
}

/** Address printed by "pim serve", token included. */
export const serveURL = () => env('PIM_E2E_URL');
/** Same server, without the token. */
export const serveOrigin = () => new URL(serveURL()).origin;
export const juiceShop = () => join(env('PIM_E2E_ROOT'), 'testdata', 'e2e', 'juice-shop');
/** A small project with code, in which each package is used in a different way. */
export const usageApp = () => join(env('PIM_E2E_ROOT'), 'web', 'e2e', 'usage-app');
export const storedSecret = () => env('PIM_E2E_SECRET');

/** Saves a full-page screenshot in the test's output folder and the report. */
export async function snap(page: Page, testInfo: TestInfo, name: string) {
  const path = testInfo.outputPath(`${name}.png`);
  await page.screenshot({ path, fullPage: true });
  await testInfo.attach(name, { path, contentType: 'image/png' });
}

/**
 * Every test fails if the page requests anything outside the "pim serve"
 * origin: the UI must work fully offline.
 */
export const test = base.extend<{ externalRequests: string[] }>({
  externalRequests: [
    async ({ page }, use) => {
      const origin = serveOrigin();
      const seen: string[] = [];
      page.on('request', (request) => {
        const url = new URL(request.url());
        if (url.protocol === 'data:' || url.protocol === 'blob:') return;
        if (url.origin !== origin) seen.push(request.url());
      });
      await use(seen);
      expect(seen, 'requests to origins other than pim serve').toEqual([]);
    },
    { auto: true },
  ],
});
