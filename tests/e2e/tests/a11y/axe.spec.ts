import { expect, knownBug, test } from '../../fixtures';
import { audit } from '../../support/axe';
import { fakeScan, json, scanPage, SCAN_LIST } from '../../support/mocks';

test.describe('axe: sign-in', () => {
  test('API key form', async ({ signInPage }, testInfo) => {
    await signInPage.goto();
    expect(await audit(signInPage.page, testInfo, 'signin-apikey')).toEqual([]);
  });

  test('email & MFA form (credentials step)', async ({ signInPage }, testInfo) => {
    await signInPage.goto();
    await signInPage.passwordTab.click();
    await expect(signInPage.emailInput).toBeVisible();
    expect(await audit(signInPage.page, testInfo, 'signin-password')).toEqual([]);
  });

  test('MFA code step', async ({ signInPage, page }, testInfo) => {
    await page.route('**/api/auth/login', (route) => route.fulfill(json({ mfa_required: true, challenge_token: 'mfa_x' })));
    await signInPage.goto();
    await signInPage.submitCredentials('alice@acme.example', 'irrelevant');
    await expect(signInPage.mfaInput).toBeVisible();
    expect(await audit(page, testInfo, 'signin-mfa')).toEqual([]);
  });

  test('error state (role=alert) after a rejected key', async ({ signInPage, page }, testInfo) => {
    await signInPage.goto();
    await signInPage.submitApiKey('bad-key');
    await expect(signInPage.alert).toBeVisible();
    expect(await audit(page, testInfo, 'signin-error')).toEqual([]);
  });
});

test.describe('axe: scans list', () => {
  test('with data', async ({ acmeScan, loginAs, scansPage, page }, testInfo) => {
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(scansPage.row(acmeScan.id)).toBeVisible();
    expect(await audit(page, testInfo, 'scans-data')).toEqual([]);
  });

  test('empty state', async ({ loginAs, scansPage, page }, testInfo) => {
    await page.route(SCAN_LIST, (route) => route.fulfill(json(scanPage([]))));
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(scansPage.empty).toBeVisible();
    expect(await audit(page, testInfo, 'scans-empty')).toEqual([]);
  });

  test('error state with Retry', async ({ loginAs, scansPage, page }, testInfo) => {
    await page.route(SCAN_LIST, (route) => route.fulfill(json({ detail: 'boom' }, 500)));
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(scansPage.alert).toBeVisible();
    expect(await audit(page, testInfo, 'scans-error')).toEqual([]);
  });

  test('viewer (New scan disabled)', async ({ loginAs, scansPage, page }, testInfo) => {
    await page.route(SCAN_LIST, (route) => route.fulfill(json(scanPage([fakeScan({ id: 'scn_a11yviewer1' })]))));
    await loginAs('acmeViewer');
    await scansPage.goto();
    await expect(scansPage.newScanButton).toBeDisabled();
    expect(await audit(page, testInfo, 'scans-viewer')).toEqual([]);
  });

  test('New scan dialog', async ({ loginAs, scansPage, page }, testInfo) => {
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await scansPage.newScanButton.click();
    await expect(scansPage.newScanDialog.accountCheckboxes.first()).toBeVisible();
    expect(await audit(page, testInfo, 'dialog-new-scan')).toEqual([]);
  });

  test('Delete confirmation dialog', async ({ acmeScan, loginAs, scansPage, page }, testInfo) => {
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await scansPage.deleteButton(acmeScan.id).click();
    await expect(scansPage.deleteDialog.dialog).toBeVisible();
    expect(await audit(page, testInfo, 'dialog-delete')).toEqual([]);
    await page.keyboard.press('Escape'); // leave the scan alone
  });
});

test.describe('axe: scan details', () => {
  test('summary + findings table', async ({ acmeScan, loginAs, scanDetails, page }, testInfo) => {
    knownBug('BUG-020', 'axe select-name (critical): filter <select>s have no accessible name');
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id);
    await scanDetails.waitUntilLoaded();
    await expect(scanDetails.findingRows).toHaveCount(25);
    expect(await audit(page, testInfo, 'scan-details')).toEqual([]);
  });

  test('empty filter result', async ({ acmeScan, loginAs, scanDetails, page }, testInfo) => {
    knownBug('BUG-020', 'axe select-name (critical): filter <select>s have no accessible name');
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id, '?status=PASS&severity=LOW&provider=aws');
    await expect(scanDetails.emptyFindings).toBeVisible();
    expect(await audit(page, testInfo, 'scan-details-empty')).toEqual([]);
  });

  test('Finding details dialog', async ({ acmeScan, loginAs, scanDetails, page }, testInfo) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id, '?provider=aws&status=PASS');
    await scanDetails.waitUntilLoaded();
    await scanDetails.openFinding('acme-prod-assets');
    expect(await audit(page, testInfo, 'dialog-finding')).toEqual([]);
  });

  test('scan not found', async ({ loginAs, scanDetails, page }, testInfo) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto('scn_000000000000');
    await expect(scanDetails.notFoundHeading).toBeVisible();
    expect(await audit(page, testInfo, 'scan-not-found')).toEqual([]);
  });
});

test.describe('accessible names & semantics', () => {
  // BUG-020: the filter <select>s are labelled by a bare <span>, so they have no accessible name.
  for (const name of ['Status', 'Severity', 'Provider', 'Account'] as const) {
    test(`the ${name} filter is exposed as a combobox named "${name}"`, async ({ acmeScan, loginAs, scanDetails }) => {
      knownBug('BUG-020', 'filter <select>s have no accessible name (their label is a plain <span>)');
      await loginAs('acmeAdmin');
      await scanDetails.goto(acmeScan.id);
      await scanDetails.waitUntilLoaded();
      await expect(scanDetails.filterByAccessibleName(name)).toBeVisible();
    });
  }

  test('each page has one h1, a main landmark and named tables', async ({ acmeScan, loginAs, scansPage, scanDetails, page }) => {
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await expect(page.getByRole('main')).toHaveCount(1);
    await expect(page.getByRole('heading', { level: 1 })).toHaveCount(1);
    await expect(scansPage.table).toBeVisible();
    await scanDetails.goto(acmeScan.id);
    await scanDetails.waitUntilLoaded();
    await expect(page.getByRole('main')).toHaveCount(1);
    await expect(page.getByRole('heading', { level: 1 })).toHaveCount(1);
    await expect(page.getByRole('table', { name: 'Score by account' })).toBeVisible();
    await expect(scanDetails.findingsTable).toBeVisible();
  });

  test('row action buttons have unique accessible names', async ({ acmeScan, loginAs, scanDetails, page }) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id);
    await scanDetails.waitUntilLoaded();
    const names = await page.getByRole('button', { name: /^View details of/ }).evaluateAll((els) => els.map((e) => e.getAttribute('aria-label')));
    expect(names).toHaveLength(25);
    expect(new Set(names).size).toBe(names.length);
  });
});

test.describe('keyboard', () => {
  test('sign-in: Tab order is tabs -> field -> submit', async ({ signInPage, page }) => {
    await signInPage.goto();
    await signInPage.apiKeyTab.focus();
    await page.keyboard.press('Tab');
    await expect(signInPage.passwordTab).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(signInPage.apiKeyInput).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(page.getByRole('button', { name: 'Sign in' })).toBeFocused();
  });

  test('dialogs keep focus inside, close with Escape and give focus back to the opener', async ({
    loginAs,
    scansPage,
    page,
  }) => {
    const focusArea = () =>
      page.evaluate(() => {
        const el = document.activeElement;
        if (!el || el === document.body) return 'body';
        return el.closest('dialog') ? 'dialog' : 'page';
      });
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await scansPage.newScanButton.focus();
    await page.keyboard.press('Enter');
    await expect(scansPage.newScanDialog.accountCheckboxes.first()).toBeVisible();
    await expect.poll(focusArea).toBe('dialog'); // focus moved into the modal on open
    for (let i = 0; i < 10; i++) {
      await page.keyboard.press('Tab');
      expect(await focusArea(), `after Tab #${i + 1}`).not.toBe('page'); // never reaches the inert page behind
    }
    await page.keyboard.press('Escape');
    await expect(scansPage.newScanDialog.dialog).toBeHidden();
    await expect(scansPage.newScanButton).toBeFocused();
  });

  test('a finding can be opened and closed using only the keyboard', async ({ acmeScan, loginAs, scanDetails, page }) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id, '?provider=aws&status=PASS');
    await scanDetails.waitUntilLoaded();
    await scanDetails.viewButton('acme-prod-assets').focus();
    await page.keyboard.press('Enter');
    await expect(scanDetails.findingDialog.dialog).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(scanDetails.findingDialog.dialog).toBeHidden();
    await expect(scanDetails.viewButton('acme-prod-assets')).toBeFocused();
  });

  test('filters are operable from the keyboard', async ({ acmeScan, loginAs, scanDetails }) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id);
    await scanDetails.waitUntilLoaded();
    await scanDetails.filter('Status').focus();
    await scanDetails.filter('Status').selectOption('FAIL'); // keyboard-equivalent for a native select
    await expect(scanDetails.findingRows).toHaveCount(10);
  });
});
