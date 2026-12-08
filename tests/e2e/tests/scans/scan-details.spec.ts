import { ApiHelper, FindingDto } from '../../support/api';
import { expect, knownBug, test } from '../../fixtures';
import { parseCsv } from '../../support/csv';
import { accounts } from '../../support/env';
import { fakeFinding, fakeScan, json, mockScanDetail } from '../../support/mocks';

const score = (v: number | null) => (v === null ? 'N/A' : v.toFixed(1));
const resourceCell = (f: FindingDto) => f.resource_id ?? '—';

test.describe('summary', () => {
  test('cards show the same score, status counts and FAIL-by-severity as the API', async ({
    acmeScan,
    loginAs,
    scanDetails,
  }) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id);
    await scanDetails.waitUntilLoaded();
    await expect(scanDetails.status).toHaveText('COMPLETED');
    await expect(scanDetails.score).toHaveText(score(acmeScan.score));
    for (const status of ['PASS', 'FAIL', 'CANNOT_SCAN'] as const) {
      await expect(scanDetails.count(status)).toHaveText(String(acmeScan.counts[status]));
    }
    for (const severity of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const) {
      await expect(scanDetails.failBySeverity(severity)).toHaveText(String(acmeScan.fail_by_severity[severity]));
    }
  });

  test('per-account scores table lists every scanned account with its score', async ({ acmeScan, loginAs, scanDetails }) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id);
    await scanDetails.waitUntilLoaded();
    await expect(scanDetails.accountScoreRows).toHaveCount(acmeScan.account_ids.length);
    for (const id of acmeScan.account_ids) {
      await expect(scanDetails.accountScore(id)).toHaveText(score(acmeScan.account_scores[id]));
    }
  });

  test('a scan with no scorable findings shows N/A on the card and per account', async ({ acmeApi, loginAs, scanDetails }) => {
    const { awsSnapshot } = await import('../../support/api');
    const scan = await acmeApi.createScanFromSnapshot(awsSnapshot('na-acct', {}, { s3_buckets: 'AccessDenied' }));
    await loginAs('acmeAdmin');
    await scanDetails.goto(scan.id);
    await expect(scanDetails.score).toHaveText('N/A');
    await expect(scanDetails.accountScore('na-acct')).toHaveText('N/A');
    await expect(scanDetails.count('CANNOT_SCAN')).toHaveText('1');
  });
});

test.describe('findings filters', () => {
  let api: ApiHelper;

  test.beforeAll(async () => {
    api = await ApiHelper.create(accounts().acmeAdmin);
  });

  test.afterAll(async () => {
    await api.dispose();
  });

  const CASES = [
    { filter: 'Status', option: 'FAIL', query: { status: 'FAIL' } },
    { filter: 'Status', option: 'PASS', query: { status: 'PASS' } },
    { filter: 'Status', option: 'CANNOT_SCAN', query: { status: 'CANNOT_SCAN' } },
    { filter: 'Severity', option: 'CRITICAL', query: { severity: 'CRITICAL' } },
    { filter: 'Severity', option: 'LOW', query: { severity: 'LOW' } },
    { filter: 'Provider', option: 'AWS', query: { provider: 'aws' } },
    { filter: 'Provider', option: 'Azure', query: { provider: 'azure' } },
    { filter: 'Provider', option: 'Google Cloud', query: { provider: 'gcp' } },
    { filter: 'Account', option: 'acme-aws-sandbox (998877665544)', query: { account_id: '998877665544' } },
  ] as const;

  for (const c of CASES) {
    test(`${c.filter} = ${c.option} shows exactly the matching findings`, async ({ acmeScan, loginAs, scanDetails }) => {
      // expected set comes from the API's own filter, so a scanner defect cannot fail a UI filter test
      const expected = await api.findings(acmeScan.id, c.query);
      await loginAs('acmeAdmin');
      await scanDetails.goto(acmeScan.id);
      await scanDetails.waitUntilLoaded();
      await scanDetails.chooseFilter(c.filter, c.option);
      await expect(scanDetails.findingRows).toHaveCount(expected.length);
      expect((await scanDetails.columnTexts('resource')).sort()).toEqual(expected.map(resourceCell).sort());
    });
  }

  test('filters combine (AND), are reflected in the URL, survive a reload and can be cleared', async ({
    acmeScan,
    loginAs,
    scanDetails,
    page,
  }) => {
    const expected = await api.findings(acmeScan.id, { status: 'FAIL', provider: 'aws', severity: 'CRITICAL' });
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id);
    await scanDetails.waitUntilLoaded();
    await scanDetails.chooseFilter('Status', 'FAIL');
    await scanDetails.chooseFilter('Provider', 'AWS');
    await scanDetails.chooseFilter('Severity', 'CRITICAL');
    await expect(scanDetails.findingRows).toHaveCount(expected.length);
    await expect(page).toHaveURL(/status=FAIL/);
    await expect(page).toHaveURL(/provider=aws/);

    await page.reload();
    await expect(scanDetails.filter('Status')).toHaveValue('FAIL');
    await expect(scanDetails.findingRows).toHaveCount(expected.length);

    for (const [name, label] of [['Status', 'All statuses'], ['Provider', 'All providers'], ['Severity', 'All severities']] as const) {
      await scanDetails.chooseFilter(name, label);
    }
    await expect(scanDetails.findingRows).toHaveCount(25); // first page of all 26
    await expect(page).not.toHaveURL(/status=|provider=|severity=/);
  });

  test('filters that match nothing show the empty message', async ({ acmeScan, loginAs, scanDetails }) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id);
    await scanDetails.waitUntilLoaded();
    await scanDetails.chooseFilter('Status', 'PASS');
    await scanDetails.chooseFilter('Severity', 'LOW');
    await scanDetails.chooseFilter('Provider', 'AWS');
    await expect(scanDetails.emptyFindings).toBeVisible();
    await expect(scanDetails.findingRows).toHaveCount(0);
  });

  test('changing a filter returns to page 1', async ({ acmeScan, loginAs, scanDetails, page }) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id, '?page=2');
    await expect(scanDetails.findingRows).toHaveCount(1);
    await scanDetails.chooseFilter('Status', 'FAIL');
    await expect(page).not.toHaveURL(/page=/);
    await expect(scanDetails.findingRows.first()).toBeVisible();
  });
});

test.describe('findings pagination', () => {
  test('26 findings: 25 on page 1, 1 on page 2, with consistent range text, buttons and URL', async ({
    acmeScan,
    loginAs,
    scanDetails,
    page,
  }) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id);
    await scanDetails.waitUntilLoaded();
    await expect(scanDetails.findingRows).toHaveCount(25);
    await expect(scanDetails.range).toHaveText('Showing 1–25 of 26');
    await expect(scanDetails.previousButton).toBeDisabled();
    await expect(scanDetails.nextButton).toBeEnabled();

    await scanDetails.nextButton.click();
    await expect(page).toHaveURL(/page=2/);
    await expect(scanDetails.findingRows).toHaveCount(1);
    await expect(scanDetails.range).toHaveText('Showing 26–26 of 26');
    await expect(scanDetails.nextButton).toBeDisabled();

    await scanDetails.previousButton.click();
    await expect(scanDetails.findingRows).toHaveCount(25);
    await expect(page).not.toHaveURL(/page=/);
  });

  test('rows are sorted FAIL, then CANNOT_SCAN, then PASS', async ({ acmeScan, loginAs, scanDetails }) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id);
    await scanDetails.waitUntilLoaded();
    const statuses = await scanDetails.columnTexts('status');
    const order = { FAIL: 0, CANNOT_SCAN: 1, PASS: 2 } as const;
    const ranks = statuses.map((s) => order[s as keyof typeof order]);
    expect(ranks).toEqual([...ranks].sort((a, b) => a - b));
  });

  // BUG-013 shows up in the UI: the range text and Next button use the unfiltered total.
  test('with a filter the range text counts only matching findings', async ({ acmeScan, acmeApi, loginAs, scanDetails }) => {
    knownBug('BUG-013', 'findings total ignores filters, so the UI says "of 26" for a 10-row result');
    const expected = (await acmeApi.findings(acmeScan.id, { status: 'FAIL' })).length;
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id);
    await scanDetails.waitUntilLoaded();
    await scanDetails.chooseFilter('Status', 'FAIL');
    await expect(scanDetails.findingRows).toHaveCount(expected);
    await expect(scanDetails.range).toHaveText(`Showing 1–${expected} of ${expected}`);
  });

  test('with a filter that fits on one page, Next is disabled', async ({ acmeScan, loginAs, scanDetails }) => {
    knownBug('BUG-013', 'findings total ignores filters, so Next stays enabled on a single filtered page');
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id);
    await scanDetails.waitUntilLoaded();
    await scanDetails.chooseFilter('Status', 'FAIL');
    await expect(scanDetails.findingRows).toHaveCount(10);
    await expect(scanDetails.nextButton).toBeDisabled();
  });
});

test.describe('CSV export', () => {
  async function exportCsv(page: import('@playwright/test').Page, button: import('@playwright/test').Locator) {
    const [download] = await Promise.all([page.waitForEvent('download'), button.click()]);
    const chunks: Buffer[] = [];
    for await (const chunk of await download.createReadStream()) chunks.push(chunk as Buffer);
    return { name: download.suggestedFilename(), rows: parseCsv(Buffer.concat(chunks).toString('utf-8')) };
  }

  test('exports ALL findings, not just the 25 on screen, with the expected header and file name', async ({
    acmeScan,
    loginAs,
    scanDetails,
    page,
  }) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id);
    await scanDetails.waitUntilLoaded();
    await expect(scanDetails.findingRows).toHaveCount(25);
    const { name, rows } = await exportCsv(page, scanDetails.exportButton);
    expect(name).toBe(`scan-${acmeScan.id}-findings.csv`);
    expect(rows[0]).toEqual([
      'id', 'scan_id', 'check_id', 'title', 'provider', 'account_id',
      'region', 'resource_id', 'status', 'severity', 'details', 'resource_description',
    ]); // prettier-ignore
    expect(rows.length - 1).toBe(26);
  });

  test('exports the whole filtered result, regardless of the current page', async ({ acmeScan, acmeApi, loginAs, scanDetails, page }) => {
    const expected = await acmeApi.findings(acmeScan.id, { status: 'FAIL' });
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id, '?status=FAIL&page=2'); // page 2 of a one-page result: table empty, export still full
    await expect(scanDetails.filter('Status')).toHaveValue('FAIL');
    const { rows } = await exportCsv(page, scanDetails.exportButton);
    const body = rows.slice(1);
    expect(body).toHaveLength(expected.length);
    expect(new Set(body.map((r) => r[8]))).toEqual(new Set(['FAIL']));
  });

  test('a viewer can export too', async ({ acmeScan, loginAs, scanDetails, page }) => {
    await loginAs('acmeViewer');
    await scanDetails.goto(acmeScan.id);
    await scanDetails.waitUntilLoaded();
    const { rows } = await exportCsv(page, scanDetails.exportButton);
    expect(rows.length - 1).toBe(26);
  });

  test('an export failure is reported in a role=alert (mocked 500)', async ({ acmeScan, loginAs, scanDetails, page }) => {
    await page.route(`**/api/scans/${acmeScan.id}/findings.csv?*`, (route) => route.fulfill(json({ detail: 'export failed' }, 500)));
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id);
    await scanDetails.waitUntilLoaded();
    await scanDetails.exportButton.click();
    await expect(scanDetails.alert).toContainText('export failed');
  });
});

test.describe('finding details dialog', () => {
  test('shows every field of the selected finding, closes with Close and returns focus', async ({
    acmeScan,
    loginAs,
    scanDetails,
  }) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id, '?provider=aws&status=PASS');
    await scanDetails.waitUntilLoaded();
    await scanDetails.openFinding('acme-prod-assets');
    const dlg = scanDetails.findingDialog;
    await expect(dlg.field('check_id')).toHaveText('AWS-S3-01');
    await expect(dlg.field('status')).toHaveText('PASS');
    await expect(dlg.field('severity')).toHaveText('HIGH');
    await expect(dlg.field('provider')).toHaveText('aws');
    await expect(dlg.field('resource_id')).toHaveText('acme-prod-assets');
    await expect(dlg.field('scan_id')).toHaveText(acmeScan.id);
    await expect(dlg.field('resource_description')).toHaveText('None'); // null is rendered as "None"
    await dlg.closeButton.click();
    await expect(dlg.dialog).toBeHidden();
    await expect(scanDetails.viewButton('acme-prod-assets')).toBeFocused();
  });

  test('Escape closes the dialog', async ({ acmeScan, loginAs, scanDetails }) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id, '?provider=aws&status=PASS');
    await scanDetails.waitUntilLoaded();
    await scanDetails.openFinding('acme-prod-assets');
    await scanDetails.findingDialog.closeWithEscape();
    await expect(scanDetails.findingDialog.dialog).toBeHidden();
  });

  test('only one finding is shown at a time: opening another replaces the content', async ({ acmeScan, loginAs, scanDetails }) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id, '?provider=aws&status=PASS');
    await scanDetails.waitUntilLoaded();
    await scanDetails.openFinding('acme-prod-assets');
    await scanDetails.findingDialog.closeButton.click();
    await scanDetails.openFinding('acme-sandbox-artifacts');
    await expect(scanDetails.findingDialog.field('resource_id')).toHaveText('acme-sandbox-artifacts');
  });
});

test.describe('untrusted inventory text (XSS)', () => {
  const PAYLOAD = "<img src=x onerror=alert('xss-probe')> vendor temp rule";

  // BUG-018: resource_description is injected with dangerouslySetInnerHTML.
  test('the XSS probe in resource_description is shown as text, never parsed as HTML', async ({
    acmeScan,
    loginAs,
    scanDetails,
    page,
  }) => {
    knownBug('BUG-018', 'resource_description is rendered with dangerouslySetInnerHTML (stored XSS)');
    const alerts: string[] = [];
    page.on('dialog', (d) => {
      alerts.push(d.message());
      void d.dismiss();
    });
    await loginAs('acmeAdmin');
    await scanDetails.goto(acmeScan.id, '?provider=gcp&status=FAIL');
    await scanDetails.waitUntilLoaded();
    await scanDetails.openFinding('fw-vendor-rdp');
    const description = scanDetails.findingDialog.field('resource_description');
    await expect(scanDetails.findingDialog.dialog.locator('img')).toHaveCount(0);
    await expect(description).toHaveText(PAYLOAD);
    expect(alerts).toEqual([]);
  });

  test('HTML in every other text field is rendered inertly (mocked findings)', async ({ loginAs, scanDetails, page }) => {
    const scan = fakeScan({ id: 'scn_mockxss0001' });
    const html = '<b id="pwned">bold</b><script>window.__xss=1</script>';
    const finding = fakeFinding({
      id: 1,
      scan_id: scan.id,
      title: `title ${html}`,
      details: `details ${html}`,
      resource_id: `res ${html}`,
      region: `region ${html}`,
      account_id: `acct ${html}`,
    });
    await mockScanDetail(page, scan, () => ({ body: { items: [finding], total: 1, page: 1, page_size: 25 } }));
    await loginAs('acmeAdmin');
    await scanDetails.goto(scan.id);
    await scanDetails.waitUntilLoaded();
    await expect(scanDetails.findingRows).toHaveCount(1);
    await expect(page.locator('#pwned')).toHaveCount(0);
    await expect(scanDetails.findingRows.first()).toContainText(`details ${html}`); // literal text
    await scanDetails.findingRows.first().getByRole('button', { name: /^View details/ }).click();
    await expect(page.locator('#pwned')).toHaveCount(0);
    expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
  });
});

test.describe('loading, empty, 401, 404 and 500 handling (mocked)', () => {
  const scan = fakeScan({ id: 'scn_mockdetail1' });
  const emptyPage = { items: [], total: 0, page: 1, page_size: 25 };

  test('findings loading indicator while the findings request is pending', async ({ loginAs, scanDetails, page }) => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    await page.route(`**/api/scans/${scan.id}`, (route) => route.fulfill(json(scan)));
    await page.route(`**/api/scans/${scan.id}/findings?*`, async (route) => {
      await gate;
      await route.fulfill(json({ items: [fakeFinding({ id: 1 })], total: 1, page: 1, page_size: 25 }));
    });
    await loginAs('acmeAdmin');
    await scanDetails.goto(scan.id);
    await expect(scanDetails.loadingFindings).toBeVisible();
    release();
    await expect(scanDetails.loadingFindings).toBeHidden();
    await expect(scanDetails.findingRows).toHaveCount(1);
  });

  test('scan loading indicator while the scan request is pending', async ({ loginAs, scanDetails, page }) => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    await page.route(`**/api/scans/${scan.id}`, async (route) => {
      await gate;
      await route.fulfill(json(scan));
    });
    await page.route(`**/api/scans/${scan.id}/findings?*`, (route) => route.fulfill(json(emptyPage)));
    await loginAs('acmeAdmin');
    await scanDetails.goto(scan.id);
    await expect(scanDetails.loadingScan).toBeVisible();
    release();
    await expect(scanDetails.heading).toBeVisible();
  });

  test('a scan with zero findings shows the empty message', async ({ loginAs, scanDetails, page }) => {
    await mockScanDetail(page, scan, () => ({ body: emptyPage }));
    await loginAs('acmeAdmin');
    await scanDetails.goto(scan.id);
    await expect(scanDetails.emptyFindings).toBeVisible();
    await expect(scanDetails.range).toHaveText('Showing 0 of 0');
  });

  test('scan request 500 -> role=alert with Retry; Retry recovers', async ({ loginAs, scanDetails, page }) => {
    let fail = true;
    await page.route(`**/api/scans/${scan.id}`, (route) =>
      fail ? route.fulfill(json({ detail: 'scan lookup failed' }, 500)) : route.fulfill(json(scan)),
    );
    await page.route(`**/api/scans/${scan.id}/findings?*`, (route) => route.fulfill(json(emptyPage)));
    await loginAs('acmeAdmin');
    await scanDetails.goto(scan.id);
    await expect(scanDetails.alert).toContainText('scan lookup failed');
    fail = false;
    await scanDetails.retryButton.click();
    await expect(scanDetails.heading).toBeVisible();
    await expect(scanDetails.alert).toHaveCount(0);
  });

  test('findings request 500 -> role=alert with Retry; Retry recovers', async ({ loginAs, scanDetails, page }) => {
    let fail = true;
    await mockScanDetail(page, scan, () =>
      fail
        ? { status: 500, body: { detail: 'findings unavailable' } }
        : { body: { items: [fakeFinding({ id: 7 })], total: 1, page: 1, page_size: 25 } },
    );
    await loginAs('acmeAdmin');
    await scanDetails.goto(scan.id);
    await expect(scanDetails.alert).toContainText('findings unavailable');
    fail = false;
    await scanDetails.retryButton.click();
    await expect(scanDetails.findingRows).toHaveCount(1);
  });

  test('401 on the scan request signs the user out', async ({ loginAs, scanDetails, page, signInPage }) => {
    await page.route(`**/api/scans/${scan.id}`, (route) => route.fulfill(json({ detail: 'Token expired' }, 401)));
    await loginAs('acmeAdmin');
    await scanDetails.goto(scan.id);
    await expect(page).toHaveURL(/\/signin/);
    await expect(signInPage.notice).toContainText('Your session expired');
  });

  test('401 on the findings request signs the user out', async ({ loginAs, scanDetails, page, signInPage }) => {
    await mockScanDetail(page, scan, () => ({ status: 401, body: { detail: 'Invalid API key' } }));
    await loginAs('acmeAdmin');
    await scanDetails.goto(scan.id);
    await expect(page).toHaveURL(/\/signin/);
    await expect(signInPage.notice).toContainText('Your session expired');
  });

  test('API unreachable while loading findings -> friendly alert', async ({ loginAs, scanDetails, page }) => {
    await page.route(`**/api/scans/${scan.id}`, (route) => route.fulfill(json(scan)));
    await page.route(`**/api/scans/${scan.id}/findings?*`, (route) => route.abort('connectionrefused'));
    await loginAs('acmeAdmin');
    await scanDetails.goto(scan.id);
    await expect(scanDetails.alert).toContainText("Can't reach the Mini Gauntlet API");
  });

  test('unknown scan id -> "Scan not found" with a way back', async ({ loginAs, scanDetails, page }) => {
    await loginAs('acmeAdmin');
    await scanDetails.goto('scn_000000000000');
    await expect(scanDetails.notFoundHeading).toBeVisible();
    await scanDetails.backLink.click();
    await expect(page).toHaveURL(/\/scans$/);
  });

  test('a FAILED scan explains itself and offers no findings', async ({ loginAs, scanDetails, page }) => {
    const failed = fakeScan({ id: 'scn_mockfailed01', status: 'FAILED', score: null });
    await page.route(`**/api/scans/${failed.id}`, (route) => route.fulfill(json(failed)));
    await loginAs('acmeAdmin');
    await scanDetails.goto(failed.id);
    await expect(scanDetails.failedAlert).toBeVisible();
    await expect(scanDetails.findingsTable).toHaveCount(0);
  });

  test('a RUNNING scan shows a status notice and turns into results by itself (frozen clock)', async ({
    loginAs,
    scanDetails,
    page,
  }) => {
    const phase = { value: 'RUNNING' as 'RUNNING' | 'COMPLETED' };
    await page.route(`**/api/scans/${scan.id}`, (route) =>
      route.fulfill(json(phase.value === 'RUNNING' ? { ...scan, status: 'RUNNING', finished_at: null, score: null } : scan)),
    );
    await page.route(`**/api/scans/${scan.id}/findings?*`, (route) =>
      route.fulfill(json({ items: [fakeFinding({ id: 1 })], total: 1, page: 1, page_size: 25 })),
    );
    await page.clock.install({ time: new Date('2026-12-08T10:00:00Z') });
    await page.clock.pauseAt(new Date('2026-12-08T10:00:05Z'));
    await loginAs('acmeAdmin');
    await scanDetails.goto(scan.id);
    await expect(scanDetails.runningNotice).toBeVisible();
    await expect(scanDetails.score).toHaveCount(0);
    phase.value = 'COMPLETED';
    await page.clock.runFor(1000);
    await expect(scanDetails.score).toHaveText('75.0');
    await expect(scanDetails.runningNotice).toBeHidden();
    await expect(scanDetails.findingRows).toHaveCount(1);
  });
});
