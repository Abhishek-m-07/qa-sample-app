import { Page, test as base } from '@playwright/test';

import { AppShell } from '../pages/AppShell';
import { ScanDetailsPage } from '../pages/ScanDetailsPage';
import { ScansPage } from '../pages/ScansPage';
import { SignInPage } from '../pages/SignInPage';
import { ApiHelper, ScanDto } from '../support/api';
import { Account, SESSION_STORAGE_KEY, Who, accounts } from '../support/env';

export { expect } from '@playwright/test';

/**
 * Pre-seed the app's session as if the user had already signed in (API-key mode), so tests that are not about
 * signing in do not pay for - or depend on - the login UI. The init script only seeds once per tab, so a later
 * reload after "sign out" does NOT silently sign the user back in.
 */
export async function seedSession(page: Page, who: Account): Promise<void> {
  const session = {
    cred: { mode: 'apikey', token: who.key },
    profile: { org_id: who.orgId, org_name: who.orgName, role: who.role, email: who.email },
  };
  await page.addInitScript(
    ([storageKey, value]) => {
      if (!sessionStorage.getItem('__qa_seeded')) {
        sessionStorage.setItem(storageKey, value);
        sessionStorage.setItem('__qa_seeded', '1');
      }
    },
    [SESSION_STORAGE_KEY, JSON.stringify(session)],
  );
}

interface TestFixtures {
  signInPage: SignInPage;
  scansPage: ScansPage;
  scanDetails: ScanDetailsPage;
  shell: AppShell;
  /** Seed an authenticated session for the given account before the first navigation. */
  loginAs: (who: Who) => Promise<Account>;
  /** Admin API helpers; scans created through them are removed in teardown. */
  acmeApi: ApiHelper;
  globexApi: ApiHelper;
  /** Reads the persisted session straight from sessionStorage. */
  storedSession: () => Promise<unknown>;
}

interface WorkerFixtures {
  /** One completed full Acme scan shared (read-only) by the scan-details tests. */
  acmeScan: ScanDto;
}

export const test = base.extend<TestFixtures, WorkerFixtures>({
  signInPage: async ({ page }, use) => use(new SignInPage(page)),
  scansPage: async ({ page }, use) => use(new ScansPage(page)),
  scanDetails: async ({ page }, use) => use(new ScanDetailsPage(page)),
  shell: async ({ page }, use) => use(new AppShell(page)),

  loginAs: async ({ page }, use) => {
    await use(async (who) => {
      const account = accounts()[who];
      await seedSession(page, account);
      return account;
    });
  },

  acmeApi: async ({}, use) => {
    const api = await ApiHelper.create(accounts().acmeAdmin);
    await use(api);
    await api.dispose();
  },
  globexApi: async ({}, use) => {
    const api = await ApiHelper.create(accounts().globexAdmin);
    await use(api);
    await api.dispose();
  },

  storedSession: async ({ page }, use) => {
    await use(() => page.evaluate((key) => sessionStorage.getItem(key), SESSION_STORAGE_KEY));
  },

  acmeScan: [
    async ({}, use) => {
      const api = await ApiHelper.create(accounts().acmeAdmin);
      const scan = await api.createCompletedScan();
      await use(scan);
      await api.dispose();
    },
    { scope: 'worker' },
  ],
});

/**
 * Marks the current test as an expected failure caused by a confirmed defect (Playwright's equivalent of
 * pytest's strict xfail: if the bug gets fixed the test "unexpectedly passes" and the run goes red until the
 * marker is removed). Set RUNXFAIL=1 to run these tests as normal and see the real failure.
 */
export function knownBug(bugId: string, description: string): void {
  test.fail(!process.env.RUNXFAIL, `${bugId}: ${description}`);
}
