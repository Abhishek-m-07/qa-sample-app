import { Locator, Page, expect } from '@playwright/test';

import { DeleteConfirmationDialog } from './DeleteConfirmationDialog';
import { NewScanDialog } from './NewScanDialog';

export class ScansPage {
  readonly heading: Locator;
  readonly orgInfo: Locator;
  readonly newScanButton: Locator;
  readonly table: Locator;
  readonly rows: Locator;
  readonly loading: Locator;
  readonly empty: Locator;
  readonly alert: Locator;
  readonly retryButton: Locator;
  readonly range: Locator;
  readonly previousButton: Locator;
  readonly nextButton: Locator;
  readonly newScanDialog: NewScanDialog;
  readonly deleteDialog: DeleteConfirmationDialog;

  constructor(private readonly page: Page) {
    this.heading = page.getByRole('heading', { name: 'Scans', level: 1 });
    this.orgInfo = this.heading.locator('xpath=following-sibling::p');
    this.newScanButton = page.getByRole('button', { name: 'New scan' });
    this.table = page.getByRole('table', { name: 'Scans' });
    this.rows = page.getByTestId('scan-row');
    this.loading = page.getByText('Loading scans…');
    this.empty = page.getByText('No scans yet.');
    this.alert = page.getByRole('alert').filter({ hasNot: page.locator('dialog') });
    this.retryButton = page.getByRole('button', { name: 'Retry' });
    this.range = page.getByTestId('scans-range');
    this.previousButton = page.getByRole('button', { name: 'Previous' });
    this.nextButton = page.getByRole('button', { name: 'Next' });
    this.newScanDialog = new NewScanDialog(page);
    this.deleteDialog = new DeleteConfirmationDialog(page);
  }

  async goto(query = ''): Promise<void> {
    await this.page.goto(`/scans${query}`);
    await expect(this.heading).toBeVisible();
  }

  row(scanId: string): Locator {
    return this.page.locator(`[data-testid="scan-row"][data-scan-id="${scanId}"]`);
  }

  statusOf(scanId: string): Locator {
    return this.row(scanId).locator('.badge');
  }

  startedLink(scanId: string): Locator {
    return this.row(scanId).getByRole('link');
  }

  deleteButton(scanId: string): Locator {
    return this.row(scanId).getByRole('button', { name: /^Delete scan started/ });
  }

  /** Cells in column order: Started, Status, Accounts, Duration, Score, Actions. */
  cell(scanId: string, column: 'started' | 'status' | 'accounts' | 'duration' | 'score'): Locator {
    const index = { started: 0, status: 1, accounts: 2, duration: 3, score: 4 }[column];
    return this.row(scanId).locator('td').nth(index);
  }

  async openScan(scanId: string): Promise<void> {
    await this.startedLink(scanId).click();
    await expect(this.page).toHaveURL(new RegExp(`/scans/${scanId}`));
  }

  async startScan(...accountNames: string[]): Promise<void> {
    await this.newScanButton.click();
    await expect(this.newScanDialog.dialog).toBeVisible();
    await expect(this.newScanDialog.accountCheckboxes.first()).toBeVisible();
    if (accountNames.length) await this.newScanDialog.selectOnly(...accountNames);
    await this.newScanDialog.startButton.click();
    await expect(this.newScanDialog.dialog).toBeHidden();
  }
}
