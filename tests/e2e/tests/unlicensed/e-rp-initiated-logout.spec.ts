// Scenario E: OIDC RP-initiated logout end-to-end.
//
// The issuer's `/oauth2/sessions/logout?id_token_hint=...` lands on the
// portal's `/oauth/logout` confirm page. Submitting the form tears down
// the identity session AND accepts the logout, which redirects to the
// registered `post_logout_redirect_uri`. The Rust suite verifies the
// server-side handshake; what's browser-specific is the confirm-page
// render + the cookie clear + the post-logout redirect actually landing,
// and on native OAuth the front-channel logout iframe.
//
// Skips when admin env vars aren't set (needs admin to create the OAuth
// client).
import { test, expect } from '@playwright/test';
import { adminCredsFromEnv, signInAdminAal2 } from '../../helpers/admin';
import { logout, registerUser } from '../../helpers/register';
import { markEmailVerified, sessionIsActive } from '../../helpers/identity';
import { createOAuthClient } from '../../helpers/clients';
import {
  AUTHORIZE_URL,
  ISSUER,
  LOGOUT_URL,
  TOKEN_URL,
  generatePkcePair,
  isNativeOAuth,
} from '../../helpers/oauth';

const REDIRECT_URI = 'http://localhost:9876/cb';
const POST_LOGOUT_URI = 'http://localhost:9876/post-logout';
// Must share its origin with a redirect URI.
const FRONTCHANNEL_URI = 'http://localhost:9876/fcl?tenant=a';

test('RP-initiated logout clears the session and redirects to post_logout_redirect_uri', async ({
  page,
  request,
}) => {
  const adminCreds = adminCredsFromEnv();
  test.skip(
    !adminCreds,
    'Set FORSETI_ADMIN_TEST_{EMAIL,PASSWORD,TOTP_SECRET} to run the RP-initiated logout scenario',
  );

  // 1. Admin signs in (AAL2) and creates an OAuth client with a
  //    post_logout_redirect_uri so the server can redirect after accept.
  await signInAdminAal2(page, adminCreds!);
  const { clientId, clientSecret } = await createOAuthClient(page, {
    name: `playwright-rp-logout-${Date.now()}`,
    redirectUri: REDIRECT_URI,
    postLogoutRedirectUris: [POST_LOGOUT_URI],
    frontchannelLogoutUri: isNativeOAuth ? FRONTCHANNEL_URI : undefined,
  });

  // 2. Log the admin out, register a fresh end-user, drive the OAuth
  //    authorize → consent → token exchange so we have an `id_token` to
  //    use as the `id_token_hint`.
  await logout(page);
  const rpUser = await registerUser(page, 'playwright-rp-logout-user');
  await markEmailVerified(page.request, rpUser.email);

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
  await page.waitForURL(
    (u) => u.pathname === '/oauth/consent' || u.host.startsWith('localhost:9876'),
  );

  // Capture the authorization code off the unreachable callback (same
  // pattern as Scenario B — don't waitForURL on the callback host).
  const navPromise = page.waitForRequest((req) => req.url().startsWith(REDIRECT_URI));
  await page
    .locator('form[action="/oauth/consent"] button[name="decision"][value="accept"]')
    .click();
  const cbReq = await navPromise;
  const code = new URL(cbReq.url()).searchParams.get('code');
  expect(code).toBeTruthy();

  // 3. Exchange the code for tokens; we need `id_token` as the hint.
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
  const tokens = (await tokenRes.json()) as { id_token: string };
  expect(tokens.id_token).toBeTruthy();

  // 4. Drive RP-initiated logout. The server 303s to the portal's
  //    `/oauth/logout` confirm page.
  const logoutState = `plw-logout-${Date.now()}`;
  const logoutUrl = new URL(LOGOUT_URL);
  logoutUrl.searchParams.set('id_token_hint', tokens.id_token);
  logoutUrl.searchParams.set('post_logout_redirect_uri', POST_LOGOUT_URI);
  logoutUrl.searchParams.set('state', logoutState);

  await page.goto(logoutUrl.toString());

  // 5. Assert: confirm page rendered. Match the submit button rather
  //    than the heading copy so a small h1 rewrite doesn't flake the test.
  await expect(
    page.locator('form[action="/oauth/logout"] button[type="submit"]'),
  ).toBeVisible();
  expect(page.url()).toMatch(/\/oauth\/logout/);
  // Declining returns to the app, without `state`.
  await expect(page.locator('form[action="/oauth/logout"] a')).toHaveAttribute(
    'href',
    POST_LOGOUT_URI,
  );

  // 6. Click "Sign out". The portal tears down the identity session,
  //    accepts the logout and sends the browser to the
  //    post_logout_redirect_uri. On native OAuth the page in between loads
  //    one front-channel iframe per client and redirects after a 3 s meta
  //    refresh.
  const frontchannelReq = isNativeOAuth
    ? page.waitForRequest((req) => req.url().startsWith(FRONTCHANNEL_URI))
    : undefined;
  const postLogoutNav = page.waitForRequest((req) => req.url().startsWith(POST_LOGOUT_URI), {
    timeout: 15_000,
  });
  await page.locator('form[action="/oauth/logout"] button[type="submit"]').click();
  if (frontchannelReq) {
    const fcReq = await frontchannelReq;
    expect(fcReq.frame()).not.toBe(page.mainFrame());
    const fcUrl = new URL(fcReq.url());
    expect(fcUrl.searchParams.get('iss')).toBe(ISSUER);
    expect(fcUrl.searchParams.get('sid')).toBeTruthy();
  }
  const postLogoutReq = await postLogoutNav;
  const postLogoutUrl = new URL(postLogoutReq.url());
  expect(postLogoutUrl.searchParams.get('state')).toBe(logoutState);

  // 7. Assert: the identity session is actually gone when probed with
  //    the browser's cookies (Kratos whoami 401, or native /settings
  //    bouncing to /login). We pull cookies
  //    out of the page's context and pass them through a fresh
  //    `request.get` so the assertion isn't fooled by Playwright's
  //    request-context isolation.
  const cookies = await page.context().cookies();
  const cookieHeader = cookies
    .map((c) => `${c.name}=${c.value}`)
    .join('; ');
  expect(await sessionIsActive(request, cookieHeader)).toBe(false);
});
