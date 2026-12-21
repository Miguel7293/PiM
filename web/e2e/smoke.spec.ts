import { readFile } from 'node:fs/promises';
import { en, es, expect, juiceShop, serveOrigin, serveURL, snap, storedSecret, test } from './fixtures';

const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/** Matches a label followed by a count, such as "Crítica 11". */
const counted = (label: string) => new RegExp(`^${escape(label)} (\\d+)$`);

// Each test gets a fresh browser context, so it opens the URL with token
// again; the scenarios share one server and depend on running in order.
test.describe.configure({ mode: 'serial' });

test.describe('PiM en español', () => {
  test('1. la URL con token abre un dashboard vacío que invita a evaluar', async ({ page }, testInfo) => {
    await page.goto(serveURL());
    await expect(page).not.toHaveURL(/token=/);
    const main = page.getByRole('main');
    await expect(main.getByRole('heading', { level: 1, name: es['dashboard.title'] })).toBeVisible();
    await expect(main.getByText(es['dashboard.noProjects'])).toBeVisible();
    await expect(main.getByRole('link', { name: es['nav.newScan'] })).toBeVisible();
    await snap(page, testInfo, 'dashboard-vacio');
  });

  test('2. nueva evaluación de juice-shop con progreso en vivo hasta completarse', async ({ page }, testInfo) => {
    await page.goto(serveURL());
    await page.getByRole('main').getByRole('link', { name: es['nav.newScan'] }).click();
    await expect(page.getByRole('heading', { level: 1, name: es['scans.newTitle'] })).toBeVisible();

    // One screen: every field and the start button are there from the start.
    const start = page.getByRole('button', { name: es['newScan.start'] });
    await expect(start).toBeVisible();
    await expect(page.getByRole('checkbox', { name: es['newScan.useModel'] })).not.toBeChecked();

    const target = page.getByRole('textbox', { name: es['newScan.targetLabel'] });
    await target.fill(juiceShop());
    // Without authorization nothing is sent and the checkbox gets the focus.
    await start.click();
    const auth = page.getByRole('checkbox', { name: es['newScan.authConfirm'] });
    await expect(auth).toBeFocused();
    await expect(page).toHaveURL(/\/scans\/new$/);

    await auth.check();
    await snap(page, testInfo, 'nueva-evaluacion');
    await start.click();
    await expect(page).toHaveURL(/\/activity\/[0-9a-f]+$/);

    // Live progress: the bar, the agents and the event log from the stream.
    const main = page.getByRole('main');
    await expect(main.getByRole('progressbar', { name: es['progress.overall'] })).toBeVisible();
    const log = main.getByRole('region', { name: es['progress.log'] }).getByRole('log');
    await expect(log).toContainText('[recon]');
    await snap(page, testInfo, 'evaluacion-en-curso');

    const done = main.getByRole('region', { name: es['progress.doneTitle'] });
    await expect(done).toBeVisible({ timeout: 60_000 });
    await expect(main.getByText(es['progress.failedTitle'])).toHaveCount(0);
    await expect(done).toContainText(/\d+ hallazgos potenciales/);
    await expect(log).toContainText('[verifier]');
    await snap(page, testInfo, 'evaluacion-completada');
  });

  test('3a. dashboard con KPIs y gráficos', async ({ page }, testInfo) => {
    await page.goto(serveURL());
    const main = page.getByRole('main');
    await expect(main.getByRole('heading', { level: 1, name: es['dashboard.title'] })).toBeVisible();
    await expect(main.getByText(es['dashboard.noProjects'])).toHaveCount(0);

    const kpis = main.getByRole('region', { name: es['dashboard.kpis'] });
    await expect(kpis).toBeVisible();
    await expect(kpis.getByRole('img')).toBeVisible();
    await expect(kpis).toContainText(es['severity.critical']);

    for (const key of [
      'dashboard.history.title',
      'dashboard.scatter.title',
      'dashboard.priority',
      'dashboard.topPath',
      'dashboard.coverage',
      'dashboard.owasp',
      'dashboard.components',
      'dashboard.agents',
      'dashboard.mirrors',
      'dashboard.recent',
    ] as const) {
      await expect(main.getByRole('heading', { level: 2, name: es[key], exact: true })).toBeVisible();
    }
    const history = main.getByRole('region', { name: es['dashboard.history.title'] });
    await expect(history.getByRole('img').first()).toBeVisible();
    const scatter = main.getByRole('region', { name: es['dashboard.scatter.title'] });
    expect(await scatter.getByRole('img').count()).toBeGreaterThan(10);
    await expect(main.getByRole('table', { name: es['dashboard.priority'] }).getByRole('row').nth(1)).toBeVisible();
    await snap(page, testInfo, 'dashboard');
  });

  test('3b. hallazgos: filtrar críticas y abrir el detalle', async ({ page }, testInfo) => {
    await page.goto(serveURL());
    await page.getByRole('navigation').getByRole('link', { name: es['nav.findings'] }).click();
    const main = page.getByRole('main');
    await expect(main.getByRole('heading', { level: 1, name: es['nav.findings'] })).toBeVisible();

    const critical = main
      .getByRole('group', { name: es['findings.filter'] })
      .getByRole('button', { name: counted(es['severity.critical']) });
    const label = (await critical.textContent()) ?? '';
    const count = Number(/(\d+)\s*$/.exec(label.trim())?.[1]);
    expect(count).toBeGreaterThan(0);
    await critical.click();
    await expect(critical).toHaveAttribute('aria-pressed', 'true');

    const items = main.getByRole('listitem').getByRole('button', { name: new RegExp(`^${escape(es['severity.critical'])} `) });
    await expect(items).toHaveCount(count);
    await expect(main.getByRole('status').filter({ hasText: `Mostrando ${count} de` })).toBeVisible();
    await snap(page, testInfo, 'hallazgos-criticas');

    const first = items.first();
    const id = /GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}/.exec((await first.textContent()) ?? '')?.[0];
    expect(id).toBeTruthy();
    await first.click();
    const detail = main.getByRole('complementary', { name: es['findings.detail'] });
    await expect(detail).toContainText(id ?? '');
    await snap(page, testInfo, 'hallazgo-detalle');
  });

  test('3c. rutas de ataque: al menos una ruta', async ({ page }, testInfo) => {
    await page.goto(serveURL());
    await page.getByRole('navigation').getByRole('link', { name: es['nav.paths'] }).click();
    const main = page.getByRole('main');
    await expect(main.getByRole('heading', { level: 1, name: es['paths.title'] })).toBeVisible();
    await expect(main.getByRole('tablist', { name: es['graphs.tabs'] })).toBeVisible();
    const paths = main.getByRole('list', { name: es['paths.list'] }).getByRole('listitem');
    await expect(paths.first()).toBeVisible();
    expect(await paths.count()).toBeGreaterThanOrEqual(1);
    await snap(page, testInfo, 'rutas');
  });

  test('3d. informes: descargar el HTML', async ({ page }, testInfo) => {
    await page.goto(serveURL());
    await page.getByRole('navigation').getByRole('link', { name: es['nav.reports'] }).click();
    const main = page.getByRole('main');
    await expect(main.getByRole('heading', { level: 1, name: es['nav.reports'] })).toBeVisible();
    await snap(page, testInfo, 'informes');

    const [download] = await Promise.all([
      page.waitForEvent('download'),
      main.getByRole('button', { name: es['reports.download.html'] }).click(),
    ]);
    expect(download.suggestedFilename()).toMatch(/\.html$/);
    const path = testInfo.outputPath(download.suggestedFilename());
    await download.saveAs(path);
    const html = await readFile(path, 'utf8');
    expect(html).toMatch(/<html[\s>]/i);
    expect(html).toContain('juice-shop');
    await testInfo.attach('informe.html', { path, contentType: 'text/html' });
  });

  test('3e. ajustes: pestañas visibles y las claves no se muestran', async ({ page }, testInfo) => {
    await page.goto(serveURL());
    await page.getByRole('navigation').getByRole('link', { name: es['nav.settings'] }).click();
    const main = page.getByRole('main');
    const tabs = main.getByRole('tablist', { name: es['settings.tabs'] });
    for (const key of ['settings.tab.models', 'settings.tab.keys', 'settings.tab.mirrors', 'settings.tab.ui'] as const) {
      await expect(tabs.getByRole('tab', { name: es[key] })).toBeVisible();
    }
    await snap(page, testInfo, 'ajustes');

    await tabs.getByRole('tab', { name: es['settings.tab.keys'] }).click();
    const keys = main.getByRole('region', { name: es['settings.keys.title'] });
    const nvd = keys.getByRole('listitem').filter({ hasText: 'NVD_API_KEY' });
    await expect(nvd).toContainText(es['settings.keys.configured']);
    await expect(nvd.getByRole('textbox')).toHaveValue('');
    // The stored value must not be anywhere in the page, visible or not.
    expect(await page.content()).not.toContain(storedSecret());
    await snap(page, testInfo, 'ajustes-claves');
  });

  test('4. sin token se pide abrir la URL de pim serve', async ({ page }, testInfo) => {
    await page.goto(serveOrigin());
    await expect(page.getByRole('heading', { level: 1, name: es['session.missingTitle'] })).toBeVisible();
    await expect(page.getByText('pim serve', { exact: true })).toBeVisible();
    await expect(page.getByRole('navigation')).toHaveCount(0);
    await snap(page, testInfo, 'sin-token');
  });
});

test.describe('PiM in English', () => {
  test('5. English and the light theme survive a reload', async ({ page }, testInfo) => {
    await page.goto(serveURL());
    const html = page.locator('html');
    await expect(html).toHaveAttribute('lang', 'es');
    await expect(html).toHaveAttribute('data-theme', 'dark');

    await page.getByRole('group', { name: es['topbar.language'] }).getByRole('button', { name: es['lang.en'] }).click();
    await expect(html).toHaveAttribute('lang', 'en');
    await page.getByRole('button', { name: en['topbar.themeToLight'] }).click();
    await expect(html).toHaveAttribute('data-theme', 'light');

    await page.reload();
    await expect(html).toHaveAttribute('lang', 'en');
    await expect(html).toHaveAttribute('data-theme', 'light');
    await expect(page.getByRole('button', { name: en['topbar.themeToDark'] })).toBeVisible();
    const main = page.getByRole('main');
    await expect(main.getByRole('heading', { level: 1, name: en['dashboard.title'] })).toBeVisible();
    await expect(main.getByRole('region', { name: en['dashboard.kpis'] })).toBeVisible();
    await expect(page.getByRole('navigation').getByRole('link', { name: en['nav.findings'] })).toBeVisible();
    await snap(page, testInfo, 'dashboard-en-claro');
  });
});
