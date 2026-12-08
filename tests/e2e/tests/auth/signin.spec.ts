import { expect, test } from '../../fixtures';
import { accounts } from '../../support/env';

test.describe('sign in: API key', () => {
  test('a valid API key signs in and lands on the scans page with the right identity', async ({
    signInPage,
    scansPage,
    page,
  }) => {
    const alice = accounts().acmeAdmin;
    await signInPage.goto();
    await signInPage.signInWithApiKey(alice);
    await expect(scansPage.heading).toBeVisible();
    await expect(scansPage.orgInfo).toContainText('Org Acme');
    await expect(scansPage.orgInfo).toContainText('Role: admin');
    await expect(page).toHaveURL(/\/scans$/);
  });

  test('an invalid key shows a role=alert error and keeps the user on /signin', async ({
    signInPage,
    page,
    storedSession,
  }) => {
    await signInPage.goto();
    await signInPage.submitApiKey('not-a-real-key');
    await expect(signInPage.alert).toHaveText('Invalid API key');
    await expect(page).toHaveURL(/\/signin/);
    expect(await storedSession()).toBeNull();
  });

  test('submitting an empty key is rejected client-side with an alert', async ({ signInPage }) => {
    await signInPage.goto();
    await signInPage.page_submitEmpty();
    await expect(signInPage.alert).toHaveText('Enter your API key');
  });

  test('the whole form works from the keyboard (type key, press Enter)', async ({ signInPage, page }) => {
    await signInPage.goto();
    await signInPage.apiKeyInput.focus();
    await page.keyboard.type(accounts().acmeViewer.key);
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/\/scans/);
  });

  test('every field has an accessible label and the tabs expose their selected state', async ({ signInPage }) => {
    await signInPage.goto();
    await expect(signInPage.apiKeyTab).toHaveAttribute('aria-selected', 'true');
    await expect(signInPage.apiKeyInput).toBeVisible();
    await signInPage.passwordTab.click();
    await expect(signInPage.passwordTab).toHaveAttribute('aria-selected', 'true');
    await expect(signInPage.emailInput).toBeVisible();
    await expect(signInPage.passwordInput).toBeVisible();
  });
});

test.describe('sign in: email, password and MFA', () => {
  test('admin completes the full password + TOTP journey', async ({ signInPage, scansPage, storedSession }) => {
    await signInPage.goto();
    await signInPage.signInWithPasswordAndMfa(accounts().acmeAdmin);
    await expect(scansPage.orgInfo).toContainText('Role: admin');
    const session = JSON.parse((await storedSession()) as string);
    expect(session.cred.mode).toBe('bearer');
    expect(session.profile.email).toBe(accounts().acmeAdmin.email);
  });

  test('viewer completes the journey and gets a restricted UI', async ({ signInPage, scansPage }) => {
    await signInPage.goto();
    await signInPage.signInWithPasswordAndMfa(accounts().acmeViewer);
    await expect(scansPage.orgInfo).toContainText('Role: viewer');
    await expect(scansPage.newScanButton).toBeDisabled();
  });

  test('a wrong password is reported in an alert and the MFA step is never reached', async ({ signInPage }) => {
    await signInPage.goto();
    await signInPage.submitCredentials(accounts().acmeAdmin.email, 'wrong-password');
    await expect(signInPage.alert).toHaveText('Invalid email or password');
    await expect(signInPage.mfaInput).toBeHidden();
  });

  test('a wrong MFA code is reported and the user can retry on the same step', async ({ signInPage, page }) => {
    const carol = accounts().globexAdmin;
    await signInPage.goto();
    await signInPage.submitCredentials(carol.email, carol.password);
    await expect(signInPage.mfaInput).toBeVisible();
    await signInPage.submitMfa('000000');
    await expect(signInPage.alert).toHaveText('Invalid MFA code');
    await expect(page).toHaveURL(/\/signin/);
    await expect(signInPage.mfaInput).toBeVisible();
  });

  test('an empty MFA code is rejected client-side', async ({ signInPage, page }) => {
    const bob = accounts().acmeViewer;
    await signInPage.goto();
    await signInPage.submitCredentials(bob.email, bob.password);
    await expect(signInPage.mfaInput).toBeVisible();
    await page.getByRole('button', { name: 'Verify & sign in' }).click();
    await expect(signInPage.alert).toHaveText('Enter the 6-digit MFA code');
  });
});

test.describe('sign in: API trouble', () => {
  test('API unreachable -> role=alert with the friendly message', async ({ signInPage, page }) => {
    await page.route('**/api/auth/me', (route) => route.abort('connectionrefused'));
    await signInPage.goto();
    await signInPage.submitApiKey(accounts().acmeAdmin.key);
    await expect(signInPage.alert).toContainText("Can't reach the Mini Gauntlet API");
    await expect(page).toHaveURL(/\/signin/);
  });

  test('gateway error (502) is shown as "unreachable"', async ({ signInPage, page }) => {
    await page.route('**/api/auth/me', (route) => route.fulfill({ status: 502, body: 'Bad Gateway' }));
    await signInPage.goto();
    await signInPage.submitApiKey(accounts().acmeAdmin.key);
    await expect(signInPage.alert).toContainText("Can't reach the Mini Gauntlet API");
  });

  test('a 500 from the API is surfaced, not swallowed', async ({ signInPage, page }) => {
    await page.route('**/api/auth/me', (route) =>
      route.fulfill({ status: 500, contentType: 'application/json', body: JSON.stringify({ detail: 'boom' }) }),
    );
    await signInPage.goto();
    await signInPage.submitApiKey(accounts().acmeAdmin.key);
    await expect(signInPage.alert).toHaveText('boom');
  });

  test('login endpoint unreachable on the password tab -> alert', async ({ signInPage, page }) => {
    await page.route('**/api/auth/login', (route) => route.abort('connectionrefused'));
    await signInPage.goto();
    await signInPage.submitCredentials(accounts().acmeAdmin.email, accounts().acmeAdmin.password);
    await expect(signInPage.alert).toContainText("Can't reach the Mini Gauntlet API");
  });
});

test.describe('session handling', () => {
  test('sign-out returns to /signin, clears the stored session and blocks protected routes', async ({
    loginAs,
    scansPage,
    shell,
    page,
    storedSession,
  }) => {
    await loginAs('acmeAdmin');
    await scansPage.goto();
    expect(await storedSession()).not.toBeNull();
    await shell.signOut();
    expect(await storedSession()).toBeNull();
    await page.goto('/scans');
    await expect(page).toHaveURL(/\/signin/);
  });

  test('the session survives a reload (sessionStorage persistence)', async ({ signInPage, scansPage, page }) => {
    await signInPage.goto();
    await signInPage.signInWithApiKey(accounts().acmeAdmin);
    await page.reload();
    await expect(scansPage.heading).toBeVisible();
    await expect(page).toHaveURL(/\/scans/);
  });

  test('a new tab does not inherit the session (sessionStorage is per tab)', async ({ signInPage, context }) => {
    await signInPage.goto();
    await signInPage.signInWithApiKey(accounts().acmeAdmin);
    const other = await context.newPage();
    await other.goto('/scans');
    await expect(other).toHaveURL(/\/signin/);
  });

  test('an unauthenticated deep link redirects to /signin and returns there after sign-in', async ({ signInPage, page }) => {
    await page.goto('/scans/scn_deadbeef0000');
    await expect(page).toHaveURL(/\/signin/);
    await signInPage.submitApiKey(accounts().acmeAdmin.key);
    await expect(page).toHaveURL(/\/scans\/scn_deadbeef0000/);
  });

  test('an already signed-in user visiting /signin is sent to /scans', async ({ loginAs, page }) => {
    await loginAs('acmeAdmin');
    await page.goto('/signin');
    await expect(page).toHaveURL(/\/scans/);
  });

  test('the root path redirects to /scans', async ({ loginAs, page }) => {
    await loginAs('acmeAdmin');
    await page.goto('/');
    await expect(page).toHaveURL(/\/scans$/);
  });

  test('an expired/rejected session (401 from the API) signs the user out with an explanation', async ({
    loginAs,
    page,
    signInPage,
    storedSession,
  }) => {
    await loginAs('acmeAdmin');
    await page.route('**/api/scans?*', (route) =>
      route.fulfill({ status: 401, contentType: 'application/json', body: JSON.stringify({ detail: 'Token expired' }) }),
    );
    await page.goto('/scans');
    await expect(page).toHaveURL(/\/signin/);
    await expect(signInPage.notice).toHaveText('Your session expired or credentials were rejected. Please sign in again.');
    expect(await storedSession()).toBeNull();
  });

  test('browser Back after sign-out does not reveal protected pages', async ({ loginAs, scansPage, shell, page }) => {
    await loginAs('acmeAdmin');
    await scansPage.goto();
    await page.goto('/scans/scn_000000000000'); // history: /scans -> /scans/<id>
    await shell.signOut(); // replaces the current entry with /signin
    await page.goBack(); // back to /scans, which is protected again
    await expect(page).toHaveURL(/\/signin/);
  });
});
