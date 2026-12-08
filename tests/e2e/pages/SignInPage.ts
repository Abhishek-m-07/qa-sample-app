import { Locator, Page, expect } from '@playwright/test';

import { candidateCodes } from '../support/totp';
import { Account } from '../support/env';

export class SignInPage {
  readonly heading: Locator;
  readonly apiKeyTab: Locator;
  readonly passwordTab: Locator;
  readonly apiKeyInput: Locator;
  readonly emailInput: Locator;
  readonly passwordInput: Locator;
  readonly mfaInput: Locator;
  readonly alert: Locator;
  readonly notice: Locator;

  constructor(readonly page: Page) {
    this.heading = page.getByRole('heading', { name: 'Sign in' });
    this.apiKeyTab = page.getByRole('tab', { name: 'API key' });
    this.passwordTab = page.getByRole('tab', { name: 'Email & MFA' });
    this.apiKeyInput = page.getByLabel('API key');
    this.emailInput = page.getByLabel('Email');
    this.passwordInput = page.getByLabel('Password');
    this.mfaInput = page.getByLabel('MFA code');
    this.alert = page.getByRole('alert');
    this.notice = page.getByRole('status');
  }

  async goto(): Promise<void> {
    await this.page.goto('/signin');
    await expect(this.heading).toBeVisible();
  }

  private submitApiKeyButton = (): Locator => this.page.getByRole('button', { name: 'Sign in' });

  async submitApiKey(key: string): Promise<void> {
    await this.apiKeyInput.fill(key);
    await this.submitApiKeyButton().click();
  }

  async page_submitEmpty(): Promise<void> {
    await this.submitApiKeyButton().click();
  }

  async signInWithApiKey(account: Account): Promise<void> {
    await this.submitApiKey(account.key);
    await expect(this.page).toHaveURL(/\/scans/);
  }

  async submitCredentials(email: string, password: string): Promise<void> {
    await this.passwordTab.click();
    await this.emailInput.fill(email);
    await this.passwordInput.fill(password);
    await this.page.getByRole('button', { name: 'Continue' }).click();
  }

  async submitMfa(code: string): Promise<void> {
    await this.mfaInput.fill(code);
    await this.page.getByRole('button', { name: 'Verify & sign in' }).click();
  }

  /**
   * Full e-mail + password + MFA journey. Tries the current, previous and next TOTP step in turn: the server
   * accepts all three but must reject a code it has already seen, so a spent code is not treated as a failure
   * of the journey itself (at most two extra wrong attempts, well below the 5-per-minute lock-out).
   */
  async signInWithPasswordAndMfa(account: Account): Promise<void> {
    await this.submitCredentials(account.email, account.password);
    await expect(this.mfaInput).toBeVisible();
    for (const code of candidateCodes(account.totpSecret)) {
      await this.submitMfa(code);
      const outcome = await Promise.race([
        this.page.waitForURL(/\/scans/).then(() => 'signed-in' as const),
        this.alert.waitFor({ state: 'visible' }).then(() => 'rejected' as const),
      ]);
      if (outcome === 'signed-in') return;
    }
    throw new Error(`MFA rejected every candidate code for ${account.email}`);
  }
}
