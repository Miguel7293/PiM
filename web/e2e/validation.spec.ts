import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { Page, TestInfo } from '@playwright/test';
import { es, expect, serveURL, snap, test } from './fixtures';

// Runs after usage.spec.ts, on the same server: the results are added to the
// last scan it left, which is already finished.
test.describe.configure({ mode: 'serial' });

const RESULTS = ['confirmed', 'inconclusive', 'refuted'] as const;
const DIGEST = `sha256:${'0123456789abcdef'.repeat(4)}`;
const WIDTHS = [375, 768, 1280];

async function checkWidths(page: Page, name: string, testInfo: TestInfo) {
  for (const width of WIDTHS) {
    await page.setViewportSize({ width, height: 900 });
    await expect
      .poll(() => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth), { message: `${name} at ${width}px` })
      .toBeLessThanOrEqual(0);
    await snap(page, testInfo, `${name}-${width}`);
  }
  await page.setViewportSize({ width: 1280, height: 900 });
}

async function openProject(page: Page, link: string) {
  await page.goto(serveURL());
  const projects = page.getByRole('banner').getByRole('combobox', { name: es['topbar.project'] });
  const id = await projects.locator('option', { hasText: 'usage-app' }).getAttribute('value');
  await projects.selectOption(id);
  await page.getByRole('navigation').getByRole('link', { name: link }).click();
}

const rows = (page: Page) => page.getByRole('list', { name: es['findings.list'] }).getByRole('button');
const notice = (page: Page) => page.getByRole('main').getByText(es['notice.potential']);
const checkedNotice = (page: Page) => page.getByRole('main').getByText(es['notice.checked']);
const filter = (page: Page) => page.getByLabel(es['validation.label'], { exact: true });

test('9. sin resultados no hay filtro ni indicación', async ({ page }) => {
  await openProject(page, es['nav.findings']);
  await expect(rows(page).first()).toBeVisible();
  await expect(notice(page)).toBeVisible();
  await expect(checkedNotice(page)).toHaveCount(0);
  await expect(filter(page)).toHaveCount(0);
  await expect(rows(page).filter({ hasText: `${es['validation.label']}:` })).toHaveCount(0);
});

test('10. ver, filtrar y abrir los tres resultados', async ({ page }, testInfo) => {
  const saved = spawnSync('go', ['run', './web/e2e/results', '--db', join(process.env.PIM_E2E_DIR ?? '', 'data', 'pim.db')], {
    cwd: process.env.PIM_E2E_ROOT,
    encoding: 'utf8',
  });
  expect(saved.status, saved.stderr).toBe(0);

  await openProject(page, es['nav.findings']);
  await expect(rows(page).filter({ hasText: `${es['validation.label']}:` })).toHaveCount(3);
  await expect(checkedNotice(page)).toBeVisible();
  await expect(notice(page)).toHaveCount(0);
  await checkWidths(page, 'resultados-lista', testInfo);

  for (const result of RESULTS) {
    await filter(page).selectOption(result);
    await expect(page).toHaveURL(new RegExp(`validation=${result}`));
    await expect(rows(page)).toHaveCount(1);
    await expect(rows(page)).toContainText(`${es['validation.label']}: ${es[`validation.state.${result}`]}`);
    await rows(page).focus();
    await page.keyboard.press('Enter');
    const section = page.getByRole('region', { name: es['validation.title'] });
    await expect(section).toContainText(es[`validation.state.${result}`]);
    await expect(section).toContainText(DIGEST);
    await expect(section).toContainText('persona-inventada-');
    await expect(section).toContainText('<b>&_*');
    await expect(section).toContainText(es['validation.scope']);
    if (result === 'inconclusive') await expect(section).toContainText(es['validation.reason.check_missing']);
    // Nothing to start, authorize or stop from here.
    await expect(section.getByRole('button')).toHaveCount(0);
    await checkWidths(page, `resultados-detalle-${result}`, testInfo);
    await page.keyboard.press('Escape');
  }
});

test('11. el aviso de cada página no niega lo que se probó', async ({ page }) => {
  for (const link of ['nav.dashboard', 'nav.paths', 'nav.reports'] as const) {
    await openProject(page, es[link]);
    await expect(checkedNotice(page)).toBeVisible();
    await expect(notice(page)).toHaveCount(0);
  }
});

test('12. el informe HTML incluye los resultados guardados después', async ({ page }, testInfo) => {
  await openProject(page, es['nav.reports']);
  await expect(page.getByText(es['reports.summary.checked'])).toBeVisible();
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: es['reports.download.html'] }).click(),
  ]);
  const path = testInfo.outputPath('informe.html');
  await download.saveAs(path);
  // On a blank page, so the CSP of pim serve does not apply to the report.
  await page.goto('about:blank');
  await page.setContent(await readFile(path, 'utf8'));
  const table = page.getByRole('table', { name: 'Comprobaciones en una copia de la aplicación' });
  for (const result of RESULTS) {
    await expect(table.getByRole('row').filter({ hasText: es[`validation.state.${result}`] })).toContainText(/1$/);
  }
  await expect(page.getByText(DIGEST)).toHaveCount(3);
  await checkWidths(page, 'resultados-informe', testInfo);
});
