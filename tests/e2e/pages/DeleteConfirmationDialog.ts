import { Locator, Page } from '@playwright/test';

export class DeleteConfirmationDialog {
  readonly dialog: Locator;
  readonly cancelButton: Locator;
  readonly confirmButton: Locator;
  readonly alert: Locator;

  constructor(page: Page) {
    this.dialog = page.getByRole('dialog', { name: 'Delete scan?' });
    this.cancelButton = this.dialog.getByRole('button', { name: 'Cancel' });
    this.confirmButton = this.dialog.getByRole('button', { name: 'Delete', exact: true });
    this.alert = this.dialog.getByRole('alert');
  }
}
