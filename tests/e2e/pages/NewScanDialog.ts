import { Locator, Page } from '@playwright/test';

export class NewScanDialog {
  readonly dialog: Locator;
  readonly accountCheckboxes: Locator;
  readonly startButton: Locator;
  readonly cancelButton: Locator;
  readonly alert: Locator;

  constructor(page: Page) {
    this.dialog = page.getByRole('dialog', { name: 'New scan' });
    this.accountCheckboxes = this.dialog.getByRole('checkbox');
    this.startButton = this.dialog.getByRole('button', { name: 'Start' });
    this.cancelButton = this.dialog.getByRole('button', { name: 'Cancel' });
    this.alert = this.dialog.getByRole('alert');
  }

  account(name: string): Locator {
    return this.dialog.getByRole('checkbox', { name: new RegExp(name) });
  }

  /** Leave exactly the given accounts selected. */
  async selectOnly(...names: string[]): Promise<void> {
    for (const box of await this.accountCheckboxes.all()) {
      await box.uncheck();
    }
    for (const name of names) {
      await this.account(name).check();
    }
  }
}
