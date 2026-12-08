import { Locator, Page } from '@playwright/test';

export type FindingField =
  | 'id' | 'scan_id' | 'check_id' | 'title' | 'provider' | 'account_id'
  | 'region' | 'resource_id' | 'status' | 'severity' | 'details' | 'resource_description'; // prettier-ignore

export class FindingDetailsDialog {
  readonly dialog: Locator;
  readonly closeButton: Locator;

  constructor(private readonly page: Page) {
    this.dialog = page.getByRole('dialog', { name: 'Finding details' });
    this.closeButton = this.dialog.getByRole('button', { name: 'Close' });
  }

  field(name: FindingField): Locator {
    return this.dialog.getByTestId(`finding-${name}`);
  }

  async closeWithEscape(): Promise<void> {
    await this.page.keyboard.press('Escape');
  }
}
