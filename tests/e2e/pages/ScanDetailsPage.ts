import { Locator, Page, expect } from '@playwright/test';

import { FindingDetailsDialog } from './FindingDetailsDialog';

export type FilterName = 'Status' | 'Severity' | 'Provider' | 'Account';
const FILTER_TEST_ID: Record<FilterName, string> = {
  Status: 'filter-status',
  Severity: 'filter-severity',
  Provider: 'filter-provider',
  Account: 'filter-account',
};

export class ScanDetailsPage {
  readonly heading: Locator;
  readonly status: Locator;
  readonly runningNotice: Locator;
  readonly failedAlert: Locator;
  readonly score: Locator;
  readonly accountScoreRows: Locator;
  readonly findingsTable: Locator;
  readonly findingRows: Locator;
  readonly emptyFindings: Locator;
  readonly exportButton: Locator;
  readonly range: Locator;
  readonly previousButton: Locator;
  readonly nextButton: Locator;
  readonly loadingScan: Locator;
  readonly loadingFindings: Locator;
  readonly alert: Locator;
  readonly retryButton: Locator;
  readonly notFoundHeading: Locator;
  readonly backLink: Locator;
  readonly findingDialog: FindingDetailsDialog;

  constructor(private readonly page: Page) {
    this.heading = page.getByRole('heading', { name: /^Scan started/ });
    this.status = page.locator('.scan-meta .badge');
    this.runningNotice = page.getByRole('status').filter({ hasText: 'Scanning accounts' });
    this.failedAlert = page.getByRole('alert').filter({ hasText: 'This scan failed' });
    this.score = page.getByTestId('scan-score');
    this.accountScoreRows = page.getByTestId('account-score-row');
    this.findingsTable = page.getByRole('table', { name: 'Findings' });
    this.findingRows = page.getByTestId('finding-row');
    this.emptyFindings = page.getByText('No findings match these filters.');
    this.exportButton = page.getByRole('button', { name: /Export CSV|Exporting/ });
    this.range = page.getByTestId('range-text');
    this.previousButton = page.getByRole('button', { name: 'Previous' });
    this.nextButton = page.getByRole('button', { name: 'Next' });
    this.loadingScan = page.getByText('Loading scan…');
    this.loadingFindings = page.getByText('Loading findings…');
    this.alert = page.getByRole('alert');
    this.retryButton = page.getByRole('button', { name: 'Retry' });
    this.notFoundHeading = page.getByRole('heading', { name: 'Scan not found' });
    this.backLink = page.getByRole('link', { name: 'Back to scans' });
    this.findingDialog = new FindingDetailsDialog(page);
  }

  async goto(scanId: string, query = ''): Promise<void> {
    await this.page.goto(`/scans/${scanId}${query}`);
  }

  async waitUntilLoaded(): Promise<void> {
    await expect(this.heading).toBeVisible();
    await expect(this.findingsTable).toBeVisible();
  }

  count(status: 'PASS' | 'FAIL' | 'CANNOT_SCAN'): Locator {
    return this.page.getByTestId(`count-${status}`);
  }

  failBySeverity(severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'): Locator {
    return this.page.getByTestId(`fail-${severity}`);
  }

  accountScore(accountId: string): Locator {
    return this.page.locator(`[data-testid="account-score-row"][data-account-id="${accountId}"]`).getByTestId('account-score');
  }

  /**
   * The filter <select>s expose NO accessible name (their label is a bare <span>), so functional tests address them
   * by the data-testid the app ships. The accessible-name contract itself is verified separately by
   * `filterByAccessibleName` (see BUG-020).
   */
  filter(name: FilterName): Locator {
    return this.page.getByTestId(FILTER_TEST_ID[name]);
  }

  filterByAccessibleName(name: FilterName): Locator {
    return this.page.getByRole('combobox', { name });
  }

  async chooseFilter(name: FilterName, optionLabel: string): Promise<void> {
    await this.filter(name).selectOption({ label: optionLabel });
  }

  findingRow(resourceId: string): Locator {
    return this.findingRows.filter({ has: this.page.locator('td.mono', { hasText: new RegExp(`^${resourceId}$`) }) });
  }

  viewButton(resourceId: string): Locator {
    return this.findingRow(resourceId).getByRole('button', { name: /^View details of/ });
  }

  async openFinding(resourceId: string): Promise<void> {
    await this.viewButton(resourceId).click();
    await expect(this.findingDialog.dialog).toBeVisible();
  }

  /** Text of one column of every visible finding row. */
  async columnTexts(column: 'status' | 'severity' | 'check' | 'provider' | 'account' | 'resource'): Promise<string[]> {
    const index = { status: 0, severity: 1, check: 2, provider: 3, account: 4, resource: 6 }[column];
    return this.findingRows.locator(`td:nth-child(${index + 1})`).allInnerTexts();
  }
}
