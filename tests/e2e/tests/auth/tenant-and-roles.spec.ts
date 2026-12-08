import { expect, knownBug, test } from '../../fixtures';
import { accounts } from '../../support/env';
import { json, scanPage, SCAN_LIST } from '../../support/mocks';

test.describe('tenant switching & cached state', () => {
  // BUG-019: sign-out does not clear the in-memory scans cache, so the next user (another tenant) is first shown
  // the previous tenant's scan list.
  test('after sign-out + sign-in as another tenant, the previous tenant\'s scans are never shown', async ({
    acmeApi,
    loginAs,
    scansPage,
    shell,
    signInPage,
    page,
  }) => {
    knownBug('BUG-019', 'sign-out leaves cached tenant scans in memory; they flash for the next user');
    const acmeScan = await acmeApi.createCompletedScan([ 'acme-gcp-platform' ]);

    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(scansPage.row(acmeScan.id)).toBeVisible();
    await shell.signOut();

    // Hold Globex's list response so we can look at what the page shows *while it is still loading*.
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    await page.route(SCAN_LIST, async (route) => {
      await gate;
      await route.continue();
    });

    await signInPage.signInWithApiKey(accounts().globexAdmin); // SPA navigation: no page reload
    await expect(scansPage.heading).toBeVisible();
    await expect(scansPage.orgInfo).toContainText('Org Globex');
    // while Globex's data is still in flight, nothing from Acme may be on screen
    await expect(scansPage.row(acmeScan.id)).toHaveCount(0, { timeout: 2_000 });
    release();
    await expect(scansPage.row(acmeScan.id)).toHaveCount(0);
  });

  test('sign-out removes every trace of the session from sessionStorage', async ({ loginAs, scansPage, shell, page }) => {
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await shell.signOut();
    const keys = await page.evaluate(() => Object.keys(sessionStorage).filter((k) => k !== '__qa_seeded'));
    expect(keys).toEqual([]);
  });

  test('another tenant opening a scan URL gets "Scan not found" and none of the scan data', async ({
    acmeApi,
    loginAs,
    scanDetails,
  }) => {
    const acmeScan = await acmeApi.createCompletedScan(['acme-gcp-platform']);
    await loginAs('globexAdmin');
    await scanDetails.goto(acmeScan.id);
    await expect(scanDetails.notFoundHeading).toBeVisible();
    await expect(scanDetails.findingRows).toHaveCount(0);
    await expect(scanDetails.score).toHaveCount(0);
  });

  test('each tenant sees only its own scans in the list', async ({ acmeApi, globexApi, loginAs, scansPage }) => {
    const acme = await acmeApi.createCompletedScan(['acme-gcp-platform']);
    const globex = await globexApi.createCompletedScan();
    await loginAs('globexAdmin');
    await scansPage.goto();
    await expect(scansPage.row(globex.id)).toBeVisible();
    await expect(scansPage.row(acme.id)).toHaveCount(0);
  });
});

test.describe('role based UI', () => {
  test('viewer: "New scan" is disabled, but the scan list and details stay readable', async ({
    acmeApi,
    loginAs,
    scansPage,
    scanDetails,
  }) => {
    const scan = await acmeApi.createCompletedScan(['acme-gcp-platform']);
    await loginAs('acmeViewer');
    await scansPage.goto();
    await expect(scansPage.orgInfo).toContainText('Role: viewer');
    await expect(scansPage.newScanButton).toBeDisabled();
    await expect(scansPage.row(scan.id)).toBeVisible();
    await scansPage.openScan(scan.id);
    await scanDetails.waitUntilLoaded();
    await expect(scanDetails.exportButton).toBeEnabled();
  });

  test('admin: "New scan" is enabled', async ({ loginAs, scansPage }) => {
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(scansPage.orgInfo).toContainText('Role: admin');
    await expect(scansPage.newScanButton).toBeEnabled();
  });

  test('viewer cannot start a scan by any UI path', async ({ loginAs, scansPage, page }) => {
    const posts: string[] = [];
    page.on('request', (r) => r.method() === 'POST' && posts.push(r.url()));
    await loginAs('acmeViewer');
    await scansPage.goto();
    await scansPage.newScanButton.click({ trial: true }).catch(() => undefined); // disabled: trial click must not act
    await expect(scansPage.newScanDialog.dialog).toBeHidden();
    expect(posts.filter((u) => u.includes('/api/scans'))).toEqual([]);
  });

  // BUG-006: the API lets a viewer delete scans, and the UI offers the Delete button to viewers.
  test('viewer deleting a scan through the UI must not remove it', async ({ acmeApi, loginAs, scansPage }) => {
    knownBug('BUG-006', 'viewer can DELETE scans (API answers 204 instead of 403)');
    const scan = await acmeApi.createCompletedScan(['acme-gcp-platform']);
    await loginAs('acmeViewer');
    await scansPage.goto();
    await scansPage.deleteButton(scan.id).click();
    await scansPage.deleteDialog.confirmButton.click();
    await expect(scansPage.deleteDialog.alert).toBeVisible(); // a 403 is shown to the user
    expect(await acmeApi.scanStatus(scan.id)).toBe(200); // ...and the scan is still there
  });

  test('empty state is shown for a tenant without scans (mocked)', async ({ loginAs, scansPage, page }) => {
    await page.route(SCAN_LIST, (route) => route.fulfill(json(scanPage([]))));
    await loginAs('globexViewer');
    await scansPage.goto();
    await expect(scansPage.empty).toBeVisible();
    await expect(scansPage.table).toHaveCount(0);
  });
});
