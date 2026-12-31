// Scenario Q (Kratos only): passkeys in a browser without a platform
// authenticator, through Kratos's own `webauthn.js`.
//
// Kratos asks for a platform authenticator when a passkey is created and for
// any authenticator at sign-in, so sign-in works from a phone or a USB key and
// the create buttons are disabled with a note.
import { test, expect, type Page } from '@playwright/test';
import { isNative, markEmailVerified } from '../../helpers/identity';
import { logout, registerUser, uniqueEmail } from '../../helpers/register';
import {
  addPasskeyAuthenticator,
  addRoamingPasskeyAuthenticator,
  credentialCount,
  moveCredentials,
  platformAvailable,
  scriptReady,
  signInWithPasskey,
} from '../../helpers/webauthn';

test.skip(isNative, 'covers the ceremonies Kratos serves');

// `localhost`, or the browser context leaves the session cookie out.
const WHOAMI = 'http://localhost:4433/sessions/whoami';

/** Method names of the session in the page's cookie jar. */
async function sessionMethods(page: Page): Promise<string[]> {
  const whoami = await page.request.get(WHOAMI);
  expect(whoami.ok(), `whoami returned ${whoami.status()}`).toBeTruthy();
  const session = (await whoami.json()) as { authentication_methods: Array<{ method: string }> };
  return session.authentication_methods.map((m) => m.method);
}

/** The create button is disabled and the note next to it says why. */
async function expectCreateDisabled(page: Page): Promise<void> {
  const trigger = page.locator('button[name="passkey_register_trigger"]');
  await expect(trigger).toBeVisible({ timeout: 15_000 });
  expect(await platformAvailable(page)).toBe(false);
  await expect(trigger).toBeDisabled();
  await expect(
    page.getByText('Creating a passkey here needs a device with a built-in authenticator'),
  ).toBeVisible();
}

test('signs in with a passkey on a roaming authenticator', async ({ page }) => {
  const user = await registerUser(page, 'playwright-ory-roaming');
  await markEmailVerified(page.request, user.email);

  const platform = await addPasskeyAuthenticator(page);
  await page.goto('/settings/2fa');
  await scriptReady(page, 'oryPasskeySettingsRegistration');
  const saved = page.waitForResponse(
    (r) => r.request().method() === 'POST' && r.url().includes('/self-service/settings'),
  );
  await page.locator('button[name="passkey_register_trigger"]').click();
  await saved;
  await page.waitForLoadState();
  await page.goto('/settings/2fa');
  await expect(page.locator('button[name="passkey_remove"]')).toHaveCount(1, { timeout: 15_000 });

  const roaming = await addRoamingPasskeyAuthenticator(page);
  await moveCredentials(platform, roaming);
  expect(await credentialCount(roaming)).toBe(1);

  await logout(page);
  await signInWithPasskey(page, false);
  expect(await sessionMethods(page)).toEqual(['passkey']);
});

test('create buttons are disabled with a note', async ({ page }) => {
  await addRoamingPasskeyAuthenticator(page);
  await page.goto('/registration');
  await page.locator('input[name="traits.email"]').fill(uniqueEmail('playwright-ory-create'));
  await page.locator('input[name="traits.name.first"]').fill('Pass');
  await page.locator('input[name="traits.name.last"]').fill('Key');
  await page.locator('button[name="method"][value="profile"]').click();
  await expectCreateDisabled(page);

  await registerUser(page, 'playwright-ory-create');
  await page.goto('/settings/2fa');
  await expectCreateDisabled(page);
  await expect(page.locator('button[name="webauthn_register_trigger"]')).toBeEnabled();
});

test('a cancelled passkey sign-in shows the error banner', async ({ page }) => {
  await addRoamingPasskeyAuthenticator(page);
  await page.addInitScript(() => {
    if (!navigator.credentials) return;
    // Kratos starts a conditional request after a failure; it stays open.
    navigator.credentials.get = (options) =>
      options?.mediation === 'conditional'
        ? new Promise(() => {})
        : Promise.reject(new DOMException('cancelled', 'NotAllowedError'));
  });
  await page.goto('/login');
  const trigger = page.locator('button[name="passkey_login_trigger"]');
  await expect(trigger).toBeVisible();
  await scriptReady(page, 'oryPasskeyLogin');
  expect(await platformAvailable(page)).toBe(false);
  await expect(trigger).toBeEnabled();
  await trigger.click();
  await expect(page.getByRole('alert').filter({ hasText: 'cancelled, timed out' })).toBeVisible();
});
