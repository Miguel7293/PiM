import { defineConfig } from '@playwright/test';

// Browser smoke test against a real "pim serve". It uses an installed
// browser instead of downloading one: Microsoft Edge by default, or the
// channel in PIM_E2E_CHANNEL (for example "chrome"). See e2e/README.md.
export default defineConfig({
  testDir: './e2e',
  // Screenshots, traces and downloads stay out of git (see e2e/.gitignore).
  outputDir: './e2e/.results/artifacts',
  globalSetup: './e2e/global-setup.ts',
  globalTeardown: './e2e/global-teardown.ts',
  // The scenarios share one server and run in order: the first sees an empty
  // database and a later one fills it.
  workers: 1,
  fullyParallel: false,
  retries: 0,
  timeout: 90_000,
  expect: { timeout: 15_000 },
  reporter: [['list'], ['html', { open: 'never', outputFolder: './e2e/.results/report' }]],
  use: {
    browserName: 'chromium',
    channel: process.env.PIM_E2E_CHANNEL || 'msedge',
    viewport: { width: 1440, height: 900 },
    locale: 'es-PE',
    acceptDownloads: true,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
});
