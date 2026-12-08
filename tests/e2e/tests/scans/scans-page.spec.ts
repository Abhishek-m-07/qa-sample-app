import { expect, knownBug, test } from '../../fixtures';
import { ACME_GCP_ACCOUNT } from '../../support/env';
import { awsSnapshot } from '../../support/api';
import { fakeScan, json, mockScanList, scanPage, SCAN_LIST } from '../../support/mocks';

const durationText = (start: string, end: string) => `${((Date.parse(end) - Date.parse(start)) / 1000).toFixed(1)} s`;
const localTime = (iso: string, timeZone: string) =>
  new Intl.DateTimeFormat('en-US', { dateStyle: 'medium', timeStyle: 'long', timeZone }).format(new Date(iso));

test.describe('scan list', () => {
  test('a completed scan row shows start time, status, account count, duration and score', async ({
    acmeApi,
    loginAs,
    scansPage,
  }) => {
    const scan = await acmeApi.createCompletedScan();
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(scansPage.statusOf(scan.id)).toHaveText('COMPLETED');
    await expect(scansPage.cell(scan.id, 'accounts')).toHaveText('4');
    await expect(scansPage.cell(scan.id, 'duration')).toHaveText(durationText(scan.started_at, scan.finished_at!));
    await expect(scansPage.cell(scan.id, 'score')).toHaveText(scan.score!.toFixed(1));
  });

  test('scans are listed newest first', async ({ acmeApi, loginAs, scansPage }) => {
    const first = await acmeApi.createCompletedScan([ACME_GCP_ACCOUNT]);
    const second = await acmeApi.createCompletedScan([ACME_GCP_ACCOUNT]);
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(scansPage.rows.nth(0)).toHaveAttribute('data-scan-id', second.id);
    await expect(scansPage.rows.nth(1)).toHaveAttribute('data-scan-id', first.id);
  });

  test('a scan without any PASS/FAIL finding shows "N/A" instead of a number', async ({ acmeApi, loginAs, scansPage }) => {
    const scan = await acmeApi.createScanFromSnapshot(
      awsSnapshot('na-acct', {}, { s3_buckets: 'AccessDenied', security_groups: 'AccessDenied' }),
    );
    expect(scan.score).toBeNull();
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(scansPage.cell(scan.id, 'score')).toHaveText('N/A');
  });

  for (const timeZone of ['Asia/Kolkata', 'America/Los_Angeles', 'Pacific/Auckland']) {
    test.describe(`in ${timeZone}`, () => {
      test.use({ timezoneId: timeZone, locale: 'en-US' });

      test('start time is rendered in the browser\'s local time zone', async ({ acmeApi, loginAs, scansPage }) => {
        const scan = await acmeApi.createCompletedScan([ACME_GCP_ACCOUNT]);
        await loginAs('acmeAdmin');
        await scansPage.goto();
        await expect(scansPage.startedLink(scan.id)).toHaveText(localTime(scan.started_at, timeZone));
      });
    });
  }

  test('rows link to the scan details page', async ({ acmeApi, loginAs, scansPage, scanDetails }) => {
    const scan = await acmeApi.createCompletedScan([ACME_GCP_ACCOUNT]);
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await scansPage.openScan(scan.id);
    await scanDetails.waitUntilLoaded();
  });
});

test.describe('pagination (mocked list of 45 scans, 20 per page)', () => {
  const all = Array.from({ length: 45 }, (_, i) => fakeScan({ id: `scn_mock${String(i).padStart(6, '0')}` }));

  test('Previous/Next, range text and the ?page= URL stay in sync', async ({ loginAs, scansPage, page }) => {
    await mockScanList(page, all);
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(scansPage.rows).toHaveCount(20);
    await expect(scansPage.range).toHaveText('Showing 1–20 of 45');
    await expect(scansPage.previousButton).toBeDisabled();

    await scansPage.nextButton.click();
    await expect(page).toHaveURL(/\/scans\?page=2$/);
    await expect(scansPage.range).toHaveText('Showing 21–40 of 45');
    await expect(scansPage.rows.first()).toHaveAttribute('data-scan-id', all[20].id);

    await scansPage.nextButton.click();
    await expect(scansPage.range).toHaveText('Showing 41–45 of 45');
    await expect(scansPage.rows).toHaveCount(5);
    await expect(scansPage.nextButton).toBeDisabled();

    await scansPage.previousButton.click();
    await expect(scansPage.range).toHaveText('Showing 21–40 of 45');
  });

  test('a deep link to ?page=3 opens the last page directly', async ({ loginAs, scansPage, page }) => {
    await mockScanList(page, all);
    await loginAs('acmeAdmin');
    await scansPage.goto('?page=3');
    await expect(scansPage.range).toHaveText('Showing 41–45 of 45');
  });
});

test.describe('new scan', () => {
  test('dialog lists every account pre-selected; with none selected Start is disabled', async ({ loginAs, scansPage }) => {
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await scansPage.newScanButton.click();
    await expect(scansPage.newScanDialog.dialog).toBeVisible();
    await expect(scansPage.newScanDialog.accountCheckboxes).toHaveCount(4);
    for (const box of await scansPage.newScanDialog.accountCheckboxes.all()) await expect(box).toBeChecked();
    for (const box of await scansPage.newScanDialog.accountCheckboxes.all()) await box.uncheck();
    await expect(scansPage.newScanDialog.startButton).toBeDisabled();
  });

  test('Cancel and Escape close the dialog without sending a scan request', async ({ loginAs, scansPage, page }) => {
    const posts: string[] = [];
    page.on('request', (r) => r.method() === 'POST' && posts.push(r.url()));
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await scansPage.newScanButton.click();
    await scansPage.newScanDialog.cancelButton.click();
    await expect(scansPage.newScanDialog.dialog).toBeHidden();
    await scansPage.newScanButton.click();
    await page.keyboard.press('Escape');
    await expect(scansPage.newScanDialog.dialog).toBeHidden();
    expect(posts).toEqual([]);
  });

  test('starting a scan adds a row that finishes by itself, without a page reload', async ({
    acmeApi,
    loginAs,
    scansPage,
    page,
  }) => {
    await loginAs('acmeAdmin');
    await scansPage.goto();
    const before = new Set(await acmeApi.listScanIds());
    await page.evaluate(() => ((window as unknown as { __noReload: boolean }).__noReload = true));

    await scansPage.startScan('acme-gcp-platform');
    // find the new scan through the API (cleanup is registered by listing + deleting it afterwards)
    await expect.poll(async () => (await acmeApi.listScanIds()).find((id) => !before.has(id))).toBeTruthy();
    const newId = (await acmeApi.listScanIds()).find((id) => !before.has(id))!;
    acmeApi.track(newId);

    await expect(scansPage.rows.first()).toHaveAttribute('data-scan-id', newId);
    await expect(scansPage.statusOf(newId)).toHaveText('COMPLETED', { timeout: 20_000 });
    await expect(scansPage.cell(newId, 'score')).toHaveText(/^\d+\.\d$/);
    expect(await page.evaluate(() => (window as unknown as { __noReload?: boolean }).__noReload)).toBe(true);
  });

  test('a server error while starting is shown inside the dialog (409 conflict, mocked)', async ({
    loginAs,
    scansPage,
    page,
  }) => {
    await page.route('**/api/scans', (route) =>
      route.request().method() === 'POST'
        ? route.fulfill(json({ detail: 'An account already has a RUNNING scan' }, 409))
        : route.fallback(),
    );
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await scansPage.newScanButton.click();
    await expect(scansPage.newScanDialog.accountCheckboxes.first()).toBeVisible();
    await scansPage.newScanDialog.startButton.click();
    await expect(scansPage.newScanDialog.alert).toHaveText('An account already has a RUNNING scan');
    await expect(scansPage.newScanDialog.dialog).toBeVisible();
  });
});

test.describe('live polling (mocked list, controlled clock)', () => {
  /**
   * The mock answers according to `phase`, which the TEST flips - never according to how many requests arrived:
   * the dev server runs React in StrictMode (double effects) while the Docker build does not, so absolute request
   * counts differ between environments. Time is frozen; only clock.runFor() fires the 1 s polling interval.
   */
  async function arrange(page: import('@playwright/test').Page, id: string) {
    const state = { phase: 'RUNNING' as 'RUNNING' | 'COMPLETED' | 'FAILED', calls: 0 };
    await page.route(SCAN_LIST, (route) => {
      state.calls += 1;
      const running = state.phase === 'RUNNING';
      return route.fulfill(
        json(
          scanPage([
            fakeScan({
              id,
              status: state.phase,
              finished_at: running ? null : '2026-12-01T10:00:01.200Z',
              score: state.phase === 'COMPLETED' ? 75 : null,
            }),
          ]),
        ),
      );
    });
    await page.clock.install({ time: new Date('2026-12-08T10:00:00Z') });
    await page.clock.pauseAt(new Date('2026-12-08T10:00:05Z'));
    return state;
  }

  test('RUNNING is polled, COMPLETED is picked up without reload, and polling then stops', async ({
    loginAs,
    scansPage,
    page,
  }) => {
    const id = 'scn_mockpoll001';
    const state = await arrange(page, id);
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await page.evaluate(() => ((window as unknown as { __noReload: boolean }).__noReload = true));
    await expect(scansPage.statusOf(id)).toHaveText('RUNNING');
    await expect(scansPage.deleteButton(id)).toBeDisabled(); // a RUNNING scan cannot be deleted
    await expect(scansPage.cell(id, 'score')).toHaveText('N/A');

    const callsWhileRunning = state.calls;
    await page.clock.runFor(1000);
    await expect.poll(() => state.calls).toBeGreaterThan(callsWhileRunning); // it keeps polling while RUNNING

    state.phase = 'COMPLETED';
    await page.clock.runFor(1000);
    await expect(scansPage.statusOf(id)).toHaveText('COMPLETED');
    await expect(scansPage.cell(id, 'score')).toHaveText('75.0');
    await expect(scansPage.deleteButton(id)).toBeEnabled();

    const callsAtCompletion = state.calls;
    await page.clock.runFor(10_000); // ten more seconds of virtual time
    expect(state.calls).toBe(callsAtCompletion); // polling stopped
    expect(await page.evaluate(() => (window as unknown as { __noReload?: boolean }).__noReload)).toBe(true);
  });

  test('a FAILED scan also ends polling', async ({ loginAs, scansPage, page }) => {
    const id = 'scn_mockfail001';
    const state = await arrange(page, id);
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(scansPage.statusOf(id)).toHaveText('RUNNING');
    state.phase = 'FAILED';
    await page.clock.runFor(1000);
    await expect(scansPage.statusOf(id)).toHaveText('FAILED');
    const callsAtFailure = state.calls;
    await page.clock.runFor(10_000);
    expect(state.calls).toBe(callsAtFailure);
  });
});

test.describe('delete scan', () => {
  test('Escape closes the dialog and never deletes', async ({ acmeApi, loginAs, scansPage, page }) => {
    const scan = await acmeApi.createCompletedScan([ACME_GCP_ACCOUNT]);
    const deletes: string[] = [];
    page.on('request', (r) => r.method() === 'DELETE' && deletes.push(r.url()));
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await scansPage.deleteButton(scan.id).click();
    await expect(scansPage.deleteDialog.dialog).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(scansPage.deleteDialog.dialog).toBeHidden();
    await expect(scansPage.row(scan.id)).toBeVisible();
    expect(deletes).toEqual([]);
    expect(await acmeApi.scanStatus(scan.id)).toBe(200);
  });

  // BUG-017: the dialog's Cancel button is wired to the delete handler.
  test('Cancel closes the dialog and never deletes', async ({ acmeApi, loginAs, scansPage, page }) => {
    knownBug('BUG-017', 'the Cancel button in the Delete dialog deletes the scan');
    const scan = await acmeApi.createCompletedScan([ACME_GCP_ACCOUNT]);
    const deletes: string[] = [];
    page.on('request', (r) => r.method() === 'DELETE' && deletes.push(r.url()));
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await scansPage.deleteButton(scan.id).click();
    await scansPage.deleteDialog.cancelButton.click();
    await expect(scansPage.deleteDialog.dialog).toBeHidden();
    await expect(scansPage.row(scan.id)).toBeVisible();
    expect(deletes, 'Cancel must not send DELETE').toEqual([]);
    expect(await acmeApi.scanStatus(scan.id)).toBe(200);
  });

  test('confirming deletes the scan: the row disappears and the API says 404', async ({ acmeApi, loginAs, scansPage }) => {
    const scan = await acmeApi.createCompletedScan([ACME_GCP_ACCOUNT]);
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(scansPage.deleteDialog.dialog).toBeHidden();
    await scansPage.deleteButton(scan.id).click();
    await expect(scansPage.deleteDialog.dialog).toContainText('permanently');
    await scansPage.deleteDialog.confirmButton.click();
    await expect(scansPage.deleteDialog.dialog).toBeHidden();
    await expect(scansPage.row(scan.id)).toHaveCount(0);
    expect(await acmeApi.scanStatus(scan.id)).toBe(404);
  });

  test('a server error on delete is shown in the dialog and the row stays (mocked 500)', async ({
    acmeApi,
    loginAs,
    scansPage,
    page,
  }) => {
    const scan = await acmeApi.createCompletedScan([ACME_GCP_ACCOUNT]);
    await page.route(`**/api/scans/${scan.id}`, (route) =>
      route.request().method() === 'DELETE' ? route.fulfill(json({ detail: 'database is locked' }, 500)) : route.fallback(),
    );
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await scansPage.deleteButton(scan.id).click();
    await scansPage.deleteDialog.confirmButton.click();
    await expect(scansPage.deleteDialog.alert).toHaveText('database is locked');
    await expect(scansPage.deleteDialog.dialog).toBeVisible();
    expect(await acmeApi.scanStatus(scan.id)).toBe(200);
  });
});

test.describe('loading, error and API-down states (mocked)', () => {
  test('loading indicator is shown while the list request is pending', async ({ loginAs, scansPage, page }) => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    await page.route(SCAN_LIST, async (route) => {
      await gate;
      await route.fulfill(json(scanPage([fakeScan({ id: 'scn_mockload001' })])));
    });
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(scansPage.loading).toBeVisible();
    await expect(scansPage.rows).toHaveCount(0);
    release();
    await expect(scansPage.loading).toBeHidden();
    await expect(scansPage.rows).toHaveCount(1);
  });

  test('a 500 shows a role=alert with Retry; Retry recovers', async ({ loginAs, scansPage, page }) => {
    let fail = true;
    await page.route(SCAN_LIST, (route) =>
      fail
        ? route.fulfill(json({ detail: 'Internal failure' }, 500))
        : route.fulfill(json(scanPage([fakeScan({ id: 'scn_mockretry01' })]))),
    );
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(scansPage.alert).toContainText('Internal failure');
    fail = false;
    await scansPage.retryButton.click();
    await expect(scansPage.rows).toHaveCount(1);
    await expect(scansPage.alert).toHaveCount(0);
  });

  test('API unreachable -> alert with the friendly message', async ({ loginAs, scansPage, page }) => {
    await page.route(SCAN_LIST, (route) => route.abort('connectionrefused'));
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(scansPage.alert).toContainText("Can't reach the Mini Gauntlet API");
  });

  test('a gateway timeout (504) is also reported as unreachable', async ({ loginAs, scansPage, page }) => {
    await page.route(SCAN_LIST, (route) => route.fulfill({ status: 504, body: 'Gateway Timeout' }));
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(scansPage.alert).toContainText("Can't reach the Mini Gauntlet API");
  });
});
