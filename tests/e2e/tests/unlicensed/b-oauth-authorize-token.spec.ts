// Scenario B: full OAuth authorize → consent → callback → token exchange.
//
// The Rust suite covers refresh-token rotation but doesn't exercise the
// browser dance across portal and authorization server. On Hydra that is
// cross-origin (portal at :3000, Hydra at :4444) and the CSRF cookie only
// scopes on the issuer hostname `host.containers.internal:4444`, never
// `localhost:4444` (see `.claude/skills/e2e-review/SKILL.md`, "Known traps").
//
// Skips when admin env vars aren't set (need an admin session to create
// the OAuth client).
import { test, expect } from '@playwright/test';
import { adminCredsFromEnv, signInAdminAal2 } from '../../helpers/admin';
import { logout, registerUser } from '../../helpers/register';
import { identityIdByEmail, markEmailVerified } from '../../helpers/identity';
import { createOAuthClient } from '../../helpers/clients';
import {
  AUTHORIZE_URL,
  TOKEN_URL,
  decodeJwtClaims,
  generatePkcePair,
} from '../../helpers/oauth';

// Unreachable callback — Playwright reads the code off `page.url()`
// before the redirect can actually load.
const REDIRECT_URI = 'http://localhost:9876/cb';

test('OAuth authorize → consent → token exchange end-to-end', async ({ page, request }) => {
  const adminCreds = adminCredsFromEnv();
  test.skip(
    !adminCreds,
    'Set FORSETI_ADMIN_TEST_{EMAIL,PASSWORD,TOTP_SECRET} to run the admin-gated OAuth scenario',
  );

  // 1. Admin signs in (AAL2) and creates a fresh confidential client with
  //    consent enabled.
  await signInAdminAal2(page, adminCreds!);
  const { clientId, clientSecret } = await createOAuthClient(page, {
    name: `playwright-oauth-${Date.now()}`,
    redirectUri: REDIRECT_URI,
  });

  // 2. Log the admin out and register a fresh end-user; they're the one
  //    who'll grant consent. (We could re-use the admin session, but
  //    keeping the personas distinct mirrors a realistic flow.)
  await logout(page);

  const endUser = await registerUser(page, 'playwright-oauth-user');
  await markEmailVerified(page.request, endUser.email);

  // 3. Drive the authorize URL. The server prompts login (we already
  //    have a session, so it is accepted), then consent (we click Allow), then
  //    redirects to the unreachable callback with `?code=…`.
  const pkce = generatePkcePair();
  const state = `e2e-state-${Date.now()}`;
  const authUrl = new URL(AUTHORIZE_URL);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', clientId);
  authUrl.searchParams.set('redirect_uri', REDIRECT_URI);
  authUrl.searchParams.set('scope', 'openid email profile offline_access');
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('code_challenge', pkce.challenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');

  await page.goto(authUrl.toString());

  // The page may flow through portal /oauth/login (auto-grant when a
  // session exists), then land on /oauth/consent. Wait for either the
  // consent page or the callback redirect.
  await page.waitForURL((u) => u.pathname === '/oauth/consent' || u.host.startsWith('localhost:9876'));

  if (page.url().includes('/oauth/consent')) {
    // Click Allow. The Allow button is the submit with `decision=accept`.
    // We don't `waitForURL` inside Promise.all because the callback host
    // is unreachable — Playwright surfaces ERR_CONNECTION_REFUSED before
    // `waitForURL` resolves. Instead, listen for the *navigation* and
    // capture the URL there.
    const navPromise = page.waitForRequest((req) => req.url().startsWith(REDIRECT_URI));
    await page
      .locator('form[action="/oauth/consent"] button[name="decision"][value="accept"]')
      .click();
    const req = await navPromise;
    const callbackUrl = new URL(req.url());
    expect(callbackUrl.searchParams.get('state')).toBe(state);
    const code = callbackUrl.searchParams.get('code');
    expect(code).toBeTruthy();

    // 4. Exchange the code for tokens at the token endpoint.
    const tokenRes = await request.post(TOKEN_URL, {
      form: {
        grant_type: 'authorization_code',
        code: code!,
        redirect_uri: REDIRECT_URI,
        client_id: clientId,
        client_secret: clientSecret,
        code_verifier: pkce.verifier,
      },
    });
    expect(tokenRes.ok()).toBeTruthy();
    const tokens = (await tokenRes.json()) as {
      access_token: string;
      id_token: string;
      refresh_token?: string;
    };
    expect(tokens.access_token).toBeTruthy();
    expect(tokens.id_token).toBeTruthy();

    // 5. Decode the id_token and confirm `sub` is the registered user's
    //    identity id (the identity UUID directly).
    const claims = decodeJwtClaims(tokens.id_token);
    const sub = claims.sub as string;
    expect(sub).toMatch(/^[0-9a-f-]{36}$/);

    // Cross-check sub against the identity backend's lookup by email.
    expect(await identityIdByEmail(request, endUser.email)).toBe(sub);
  } else {
    throw new Error(
      `expected /oauth/consent after authorize; landed on ${page.url()} — consent may have been auto-granted (skip_consent=true)`,
    );
  }
});
