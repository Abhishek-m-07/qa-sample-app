import path from 'node:path';

import { defineConfig, devices } from '@playwright/test';

// Locally the variables come from the gitignored qa.env; in CI they are already exported (loadEnvFile never
// overrides existing variables).
try {
  process.loadEnvFile(path.resolve(__dirname, '../../qa.env'));
} catch {
  /* no qa.env: rely on the process environment */
}

const webBaseUrl = (process.env.WEB_BASE_URL ?? 'http://127.0.0.1:3000').replace(/\/$/, '');

export default defineConfig({
  testDir: './tests',
  // One worker: the tests share two tenants on one SUT (scan lists, per-account "one RUNNING scan" rule). Every
  // test cleans up what it creates, but serial execution keeps list-order assertions deterministic.
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0, // a retry is reported as "flaky" in the summary: it is never silent
  timeout: 45_000,
  expect: { timeout: 7_000 },
  reporter: [
    ['list'],
    ['html', { outputFolder: 'playwright-report', open: 'never' }],
    ['junit', { outputFile: 'test-results/junit.xml' }],
    ['json', { outputFile: 'test-results/results.json' }],
  ],
  use: {
    baseURL: webBaseUrl,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'off',
    locale: 'en-US',
    timezoneId: 'UTC',
    actionTimeout: 10_000,
    navigationTimeout: 20_000,
  },
  projects: [
    { name: 'e2e', testMatch: /tests\/(auth|scans)\/.*\.spec\.ts/, use: { ...devices['Desktop Chrome'] } },
    { name: 'a11y', testMatch: /tests\/a11y\/.*\.spec\.ts/, use: { ...devices['Desktop Chrome'] } },
  ],
});
