import { readFile } from 'node:fs/promises';
import type { Page } from '@playwright/test';
import { es, expect, serveURL, snap, test, usageApp } from './fixtures';

// Runs after smoke.spec.ts, on the same server. The second scan replaces the
// first as the latest one of the project, so the order matters.
test.describe.configure({ mode: 'serial' });

const TITLE = es['usage.title'];
const JWT = 'jsonwebtoken@0.4.0';
const LONG_FILE = 'verify-enterprise-token.js';
const WIDTHS = [375, 768, 1280];

/** At every width: nothing makes the page scroll sideways. Leaves a screenshot of each. */
async function checkWidths(page: Page, name: string, testInfo: Parameters<typeof snap>[1]) {
  for (const width of WIDTHS) {
    await page.setViewportSize({ width, height: 900 });
    await expect
      .poll(() => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth), { message: `${name} at ${width}px` })
      .toBeLessThanOrEqual(0);
    await snap(page, testInfo, `${name}-${width}`);
  }
  await page.setViewportSize({ width: 1280, height: 900 });
}

async function scan(page: Page, readSource: boolean) {
  await page.goto(serveURL());
  await page.getByRole('banner').getByRole('link', { name: es['nav.newScan'] }).click();
  await page.getByRole('textbox', { name: es['newScan.targetLabel'] }).fill(usageApp());
  await page.getByRole('checkbox', { name: es['newScan.authConfirm'] }).check();
  const source = page.getByRole('checkbox', { name: es['newScan.readSource'] });
  await expect(source).toBeChecked();
  if (!readSource) await source.uncheck();
}

async function start(page: Page) {
  await page.getByRole('button', { name: es['newScan.start'] }).click();
  await expect(page.getByRole('region', { name: es['progress.doneTitle'] })).toBeVisible({ timeout: 60_000 });
  await page.getByRole('button', { name: es['progress.openDashboard'] }).click();
}

async function openFindings(page: Page) {
  await page.getByRole('navigation').getByRole('link', { name: es['nav.findings'] }).click();
  await expect(page.getByRole('list', { name: es['findings.list'] })).toBeVisible();
}

const rows = (page: Page) => page.getByRole('list', { name: es['findings.list'] }).getByRole('button');

test('6. ver, filtrar y abrir un hallazgo con su uso en el código', async ({ page }, testInfo) => {
  await scan(page, true);
  await checkWidths(page, 'nueva-evaluacion', testInfo);
  await start(page);
  await openFindings(page);

  // The project has one package for each state.
  const filter = page.getByLabel(TITLE, { exact: true });
  for (const state of ['function_used', 'package_used', 'via_dependency', 'unknown', 'not_found'] as const) {
    await filter.selectOption(state);
    await expect(rows(page).first()).toContainText(`${TITLE}: ${es[`usage.state.${state}`]}`);
  }
  await filter.selectOption('all');
  await page.getByLabel(es['findings.sort']).selectOption('usage');
  await expect(rows(page).first()).toContainText(es['usage.state.function_used']);
  await checkWidths(page, 'hallazgos', testInfo);

  await filter.selectOption('function_used');
  await expect(page).toHaveURL(/usage=function_used/);
  const row = rows(page).filter({ hasText: JWT }).first();
  // With the keyboard, as any other row.
  await row.focus();
  await page.keyboard.press('Enter');
  const usage = page.getByRole('region', { name: TITLE });
  await expect(usage).toContainText(es['usage.help.function_used']);
  await expect(usage).toContainText('verify');
  await expect(usage).toContainText(`${LONG_FILE}:4`);
  await checkWidths(page, 'detalle', testInfo);
});

test('7. el informe HTML muestra el uso y no se desborda', async ({ page }, testInfo) => {
  await page.goto(serveURL());
  const projects = page.getByRole('banner').getByRole('combobox', { name: es['topbar.project'] });
  const id = await projects.locator('option', { hasText: 'usage-app' }).getAttribute('value');
  await projects.selectOption(id);
  await page.getByRole('navigation').getByRole('link', { name: es['nav.reports'] }).click();
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: es['reports.download.html'] }).click(),
  ]);
  const path = testInfo.outputPath('informe.html');
  await download.saveAs(path);
  // On a blank page, so the CSP of pim serve does not apply to the report.
  await page.goto('about:blank');
  await page.setContent(await readFile(path, 'utf8'));
  await expect(page.getByRole('table', { name: 'Uso en el código del proyecto' })).toBeVisible();
  await expect(page.getByText(`${LONG_FILE}:4`).first()).toBeVisible();
  await checkWidths(page, 'informe', testInfo);
});

test('8. con la casilla desmarcada no se lee el código', async ({ page }) => {
  await scan(page, false);
  await start(page);
  await openFindings(page);
  const total = await rows(page).count();
  await page.getByLabel(TITLE, { exact: true }).selectOption('unknown');
  await expect(rows(page)).toHaveCount(total);
  await rows(page).first().click();
  await expect(page.getByRole('region', { name: TITLE })).toContainText(es['usage.reason.source_disabled']);
});
