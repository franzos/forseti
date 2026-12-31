// Chromium virtual authenticators through CDP, for the WebAuthn specs.
// WebAuthn needs a secure context whose host is the RP ID, so these specs run
// against `localhost:3000`, not `host.containers.internal`.
import { expect, type CDPSession, type Page } from '@playwright/test';

/** A virtual authenticator attached to one page's CDP session. */
export interface VirtualAuthenticator {
  cdp: CDPSession;
  authenticatorId: string;
}

// One CDP session per page: the virtual authenticators live as long as it does.
const sessions = new WeakMap<Page, Promise<CDPSession>>();

function session(page: Page): Promise<CDPSession> {
  let cdp = sessions.get(page);
  if (!cdp) {
    cdp = page
      .context()
      .newCDPSession(page)
      .then(async (s) => {
        await s.send('WebAuthn.enable');
        return s;
      });
    sessions.set(page, cdp);
  }
  return cdp;
}

async function attach(
  page: Page,
  options: {
    transport: 'internal' | 'usb';
    hasResidentKey: boolean;
    hasUserVerification: boolean;
  },
): Promise<VirtualAuthenticator> {
  const cdp = await session(page);
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      ...options,
      isUserVerified: options.hasUserVerification,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, authenticatorId };
}

/** A platform authenticator holding discoverable, user-verified credentials. */
export function addPasskeyAuthenticator(page: Page): Promise<VirtualAuthenticator> {
  return attach(page, { transport: 'internal', hasResidentKey: true, hasUserVerification: true });
}

/** A roaming authenticator holding passkeys: stands in for a phone or a USB key. */
export function addRoamingPasskeyAuthenticator(page: Page): Promise<VirtualAuthenticator> {
  return attach(page, { transport: 'usb', hasResidentKey: true, hasUserVerification: true });
}

/** A roaming USB key: no resident keys, presence only. */
export function addSecurityKeyAuthenticator(page: Page): Promise<VirtualAuthenticator> {
  return attach(page, { transport: 'usb', hasResidentKey: false, hasUserVerification: false });
}

/** Detach `authenticator`, so the next ceremony goes to another one. */
export async function removeAuthenticator(authenticator: VirtualAuthenticator): Promise<void> {
  await authenticator.cdp.send('WebAuthn.removeVirtualAuthenticator', {
    authenticatorId: authenticator.authenticatorId,
  });
}

/** How many credentials `authenticator` holds. */
export async function credentialCount(authenticator: VirtualAuthenticator): Promise<number> {
  const { credentials } = await authenticator.cdp.send('WebAuthn.getCredentials', {
    authenticatorId: authenticator.authenticatorId,
  });
  return credentials.length;
}

/** Move every credential of `from` to `to` and detach `from`. */
export async function moveCredentials(
  from: VirtualAuthenticator,
  to: VirtualAuthenticator,
): Promise<void> {
  const { credentials } = await from.cdp.send('WebAuthn.getCredentials', {
    authenticatorId: from.authenticatorId,
  });
  await removeAuthenticator(from);
  for (const credential of credentials) {
    await to.cdp.send('WebAuthn.addCredential', {
      authenticatorId: to.authenticatorId,
      credential,
    });
  }
}

/** Waits for `load`, so the button gate has run or asked first, then returns the browser's answer. */
export async function platformAvailable(page: Page): Promise<boolean> {
  await page.waitForLoadState('load');
  return page.evaluate(() =>
    PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(),
  );
}

/** Wait until the page's WebAuthn script defines the trigger function `fn`. */
export async function scriptReady(page: Page, fn: string): Promise<void> {
  await page.waitForFunction((name) => typeof (window as any)[name] === 'function', fn);
}

/** Sign in from a fresh login page through the passkey button. */
export async function signInWithPasskey(page: Page, platform = true): Promise<void> {
  await page.goto('/login');
  const trigger = page.locator('button[name="passkey_login_trigger"]');
  await expect(trigger).toBeVisible();
  await scriptReady(page, 'oryPasskeyLogin');
  expect(await platformAvailable(page)).toBe(platform);
  await expect(trigger).toBeEnabled();
  await trigger.click();
  await page.waitForURL((u) => !u.pathname.startsWith('/login'), { timeout: 15_000 });
}
