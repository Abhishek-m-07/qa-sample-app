import { Locator, Page, expect } from '@playwright/test';

/** Chrome shared by every authenticated page (top bar). */
export class AppShell {
  readonly brand: Locator;
  readonly signOutButton: Locator;
  readonly mainNav: Locator;

  constructor(private readonly page: Page) {
    this.brand = page.getByRole('link', { name: 'Mini Gauntlet' });
    this.signOutButton = page.getByRole('button', { name: 'Sign out' });
    this.mainNav = page.getByRole('navigation', { name: 'Main' });
  }

  async signOut(): Promise<void> {
    await this.signOutButton.click();
    await expect(this.page).toHaveURL(/\/signin/);
  }
}
