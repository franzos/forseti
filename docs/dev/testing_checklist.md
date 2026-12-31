# Manual Testing Checklist

End-to-end manual QA pass for the forseti stack. Covers every user- and admin-facing surface plus the recent licensing/orgs/authorized-apps additions. The `/e2e-review` skill is the interactive driver — this list is the master spec it works against. Run sections roughly in order; later sections assume the earlier ones left the stack in a known state.

> **Browser-driven steps use the Chrome MCP (`claude-in-chrome`).** Every box in §§2–9 (and any other "click X / submit Y / page renders Z" item) is exercised by driving Chrome via the `mcp__claude-in-chrome__*` tools — navigate, find, form_input, javascript_tool, read_page, gif_creator for multi-step recordings, etc. Load each tool with `ToolSearch` before the first call (the tools are deferred). Don't `curl` flows that the UI is supposed to test — the point of the manual pass is to exercise what real users hit. Out-of-band `curl` / `sqlite3` / `hydra` calls are fine for verification (audit rows, Hydra state, Kratos identity probe), not for driving the flow itself.

## 0.5 UX rubric (apply to every flow in §§2–9)

For each section you exercise, don't just check that the page renders and the audit row lands — also answer these. Note findings in the report at the bottom.

- [ ] **Next step obvious?** Without reading docs, would a first-time user know what to click? Any dead-end pages?
- [ ] **Error messages actionable?** Does each error say *what to do next*, not just *what went wrong*?
- [ ] **Success feedback?** After a destructive or save action, is there a flash / toast / badge / redirect that confirms the action completed?
- [ ] **Empty states useful?** Empty lists and zero-state pages should explain what would populate them, ideally with a CTA — not just blank space.
- [ ] **Keyboard-only path works?** Can the flow be completed without the mouse? Are focus rings visible? Tab order sensible?
- [ ] **Screen-reader sanity?** Form labels present, buttons have text (icon-only buttons need `aria-label`), flash messages in an `aria-live` region.
- [ ] **Narrow viewport sane?** At ~400px width, sidebar collapses cleanly, dialogs reachable, no horizontal scroll on form pages.
- [ ] **Destructive POSTs guarded?** Double-click doesn't double-submit; pending state visible; confirm pages can be backed out of.
- [ ] **Copy reads naturally?** No unexplained jargon (`AAL2`, `CIMD`, `SET`, `consent grant`) on user-facing pages; admin pages may use it but should still be self-explanatory in context.
- [ ] **Console clean?** No JS errors, no 4xx/5xx for static assets in DevTools network tab.

## 0. Pre-flight (automated sanity)

Run these first. If any of them fail, stop and triage before touching the browser — manual testing on a broken build wastes the wipe.

- [ ] `cargo test` — unit + integration tests pass (playground must be up)
- [ ] `tests/README.md` — re-read if any integration test failed, the runner has prereqs

## 1. Stack bring-up

- [ ] Wipe: `podman-compose -f infra/docker-compose.yml down -v && rm -f forseti.db`
- [ ] Boot: `podman-compose -f infra/docker-compose.yml up -d`
- [ ] Kratos ready: `curl http://127.0.0.1:4433/health/ready` → 200
- [ ] Hydra ready: `curl http://127.0.0.1:4445/health/ready` → 200
- [ ] Mailcrab UI reachable: `http://127.0.0.1:4436`
- [ ] Forseti up: `setsid nohup ./target/debug/forseti </dev/null >/tmp/forseti.log 2>&1 &`
- [ ] `curl http://127.0.0.1:3000/healthz` → `ok`
- [ ] `curl http://127.0.0.1:3000/readyz` → `ready` (proves the webhook worker ticked)
- [ ] Embedded migrations ran (check `tracing` log line, no errors)
- [ ] License starts `Unlicensed` (no license row in `forseti_license`)

## 2. Admin bootstrapping (TOTP-enabled operator)

- [ ] Register `mail@gofranz.com` via `/registration` (in the admin allowlist)
- [ ] Lands on dashboard, "Recent Activity" sidebar renders, "Account health" tile renders
- [ ] `/settings/2fa` — enroll TOTP, save secret to `/tmp/totp_secret.txt`
- [ ] Page shows "Enabled" after submit
- [ ] Audit row: `mfa.totp.enrolled`
- [ ] Logout → log back in with password only → navigate to any protected page (e.g. `/admin/webhooks`, or just the dashboard) → bounced to the TOTP step-up. Under the reference config (`session.whoami.required_aal: highest_available`) this now fires for an enrolled user on *any* protected page via the whoami-403 path, not just `/admin/*`. Admin pages also have their own in-code AAL2 check. → submit TOTP → land on the page
- [ ] Default-org auto-join landed (`mail@gofranz.com` is `owner` of Default — see `/settings/organization/members`)

## 3. Authentication flows (user-facing)

### 3.1 Registration

- [ ] Password registration (throwaway user, distinct email)
- [ ] Validation errors (short password, taken email) render inline
- [ ] "Unverified email" banner shows on dashboard
- [ ] Audit row: `identity.created` (fired from Kratos webhook → `/internal/audit/kratos`)
- [ ] Browser without a platform authenticator: "Sign in with passkey" works with a phone or USB passkey; on the Kratos build both create buttons (registration step 2 and `/settings/2fa`) are disabled with a note; a cancelled sign-in shows the error banner
- [ ] Native build, `[self].url` on `https` or `http://localhost`: registration step 2 → "Sign up with passkey" creates the account without a password, signs the browser in and shows the verification screen; audit row `identity.created` with `method: passkey`
- [ ] Native build: after verifying, sign out → "Sign in with passkey" on `/login` signs in without typing an address; audit row `auth.login` with `method: passkey`; before verifying, the same sign-in is refused with "Account not active yet"
- [ ] Native build: account with a security key → password sign-in lands on the step-up, "Sign in with a hardware key" completes it; the step-up also takes a backup code
- [ ] Native build, `[self].url` with an IP host or plain `http` on another host: no passkey or security-key controls anywhere
- [ ] Expired flow (>10m) → graceful restart redirect

### 3.2 Login

- [ ] Password login (throwaway user)
- [ ] Wrong password → inline error, same flow
- [ ] Already-logged-in user navigating to `/login` → short-circuits to `return_to` or `/`
- [ ] `?aal=aal2` carve-out works when the query param IS present (no infinite loop with `/oauth/login`). Forseti's `RequireSession` extractor adds `aal=aal2` to the bounce when Kratos 403s an AAL1 session for an enrolled identity (via `aal2_step_up_url`, `src/auth/mod.rs:33`); the admin gate does likewise. Either way the carve-out must not loop.
- [ ] `?refresh=true` carve-out works (no livelock on privileged-session re-auth)
- [ ] Audit row: `auth.login` (lands on session-AAL settle, i.e. AAL2 completion for TOTP-enrolled users — intermediate AAL1 password submit does not emit a separate row)

### 3.3 Recovery (forgot password)

- [ ] **AAL1 user (no second factor):** `/recovery` → submit email → mail in Mailcrab → click link → land on `/settings/password` in focused/handoff mode
- [ ] Privileged-deadline countdown renders
- [ ] New password sticks; redirected to `/` after success
- [ ] Audit row: `password.recovered`
- [ ] **2FA user (TOTP enrolled):** recovery does NOT bypass 2FA. The recovered session is AAL1; under `settings.required_aal: highest_available` it can't reset the password until it steps up. Expect: `/recovery` → AAL1 session → bounced to `/login?aal=aal2` → submit TOTP or a recovery code → land back on the focused password page (the `?flow=` is preserved across the step-up) → new password sticks
- [ ] **Lockout-by-design:** a user with no device, no recovery codes, and a forgotten password cannot self-recover. Escape hatch is an admin-minted recovery link via `/admin/identities/{id}`
- [ ] **Info-leak guard:** submit a non-existent email → identical response body and visible timing to a real submission; no audit row, no Mailcrab message, no `Set-Cookie` differences

### 3.4 Verification

- [ ] `/verification` flow for an unverified registrant
- [ ] Code from Mailcrab → submitted → Kratos admin shows `verifiable_addresses[*].verified=true`
- [ ] Audit row: `verification.completed`

### 3.5 Logout

- [ ] `POST /logout` from the user menu → session cleared, lands on `/login`
- [ ] CSRF mismatch → rejected
- [ ] Audit row: `auth.logout`

### 3.6 Error landing

- [ ] Trigger a CSRF violation on a Kratos form → `/error?id=...` renders a friendly page (not a stack trace)

## 4. Settings hub

- [ ] `/settings` hub redirects to the right sub-page when followed with `?flow=<id>`
- [ ] Sidebar highlights the active section in every sub-page

### 4.1 Profile (`/settings/profile`)

- [ ] Change first / last name → save → success message
- [ ] Re-auth round-trip when session is older than 15m (privileged-session)
- [ ] Audit row: `profile.updated`
- [ ] **Extended profile** (only when `[profiles].enabled = true`): bio, website, avatar URL, pronouns, links — save → row in `profiles` (or equivalent) → values stick after reload
- [ ] Bad URL in `website` / `avatar_url` (not http/https) → inline error, no DB write
- [ ] **Public profile page** `/users/{identity_id}` renders the extended fields; unset fields hide cleanly (no "null" leakage)
- [ ] Public profile for an identity that doesn't exist → 404, not panic
- [ ] Extended-fields form hidden when `[profiles].enabled = false`

### 4.2 Password (`/settings/password`)

- [ ] Change password → success message
- [ ] Privileged-session re-auth triggers when stale
- [ ] Mismatched / weak passwords → inline error
- [ ] Audit row: `password.changed`

### 4.3 Two-factor (`/settings/2fa`)

- [ ] TOTP enroll (covered in §2)
- [ ] TOTP disable → re-enroll path works
- [ ] Backup recovery codes — two-step generate-pending → confirm → Reveal once
- [ ] Reveal page renders the codes exactly once; reload shows empty state
- [ ] Audit row: `mfa.lookup.regenerated`
- [ ] WebAuthn / passkey enroll button renders; passkey method gated by browser support
- [ ] Native build: "Add security key" with a name → key listed with its Remove button, session now AAL2, backup codes offered; audit row `mfa.webauthn.added` with `kind: webauthn`
- [ ] Native build: "Add passkey" → listed as "Passkey"; audit row `mfa.webauthn.added` with `kind: passkey`
- [ ] Native build: after the privileged window (15 min by default), adding or removing a key sends the browser to re-authentication; a passkey-only account sees the passkey button and no password field there
- [ ] Native build: removing the last security key (no TOTP) removes the backup codes; the last way to sign in (only passkey, no password, no provider link) has no Remove button
- [ ] TOTP form: confirm submission works (real users tab into `totp_code` and Enter; HTML5 `required` trap documented in e2e-review)

### 4.4 Sessions (`/settings/sessions`)

- [ ] Active session list renders with humanised user-agent + last-seen
- [ ] Revoke a non-current session → row disappears
- [ ] "Revoke all others" button works → current session preserved
- [ ] Audit row: `session.revoked` (per revoke)
- [ ] CSRF rejected on direct POST without token

### 4.5 Linked providers (`/settings/linked-providers`)

- [ ] Page renders empty state when no OIDC providers configured (the playground enables `playground` through `infra/kratos/kratos.idp-test.yml`, so this needs that overlay dropped)
- [ ] (If a provider is enabled in `kratos.yml`) link/unlink round-trip
- [ ] Native build: sign in with the `playground` provider (mock on `:8092`, claims `{"email": "<address of a password account>", "email_verified": true}`) → `/login` shows "<address> already has an account. Sign in to it below to link Playground..." with the address filled in, still after a wrong password; the password sign-in lands on `return_to`, the provider shows as linked here and Mailcrab has "A sign-in provider was linked to your account"

### 4.6 Authorized apps (`/settings/authorized-apps`) — NEW

- [ ] List shows every OAuth2 client the user has consented to and not revoked, one whose grants ended through "Revoke all others" or an admin disable included (without scopes)
- [ ] Each row: client name, optional logo (never for a CIMD or DCR client), scopes as chips with descriptions, "granted Nd ago" + tooltip with absolute timestamp
- [ ] Verified vs unverified badge renders correctly
- [ ] CIMD grant: the client_id host is the title with "Calls itself “<client_name>”" under it; the badge shows once an operator verifies the client
- [ ] Revoke per-client → consent grant gone from Hydra (`hydra list oauth2-consent ...`)
- [ ] Audit row: `oauth.consent.revoked` (or equivalent — verify in `/admin/audit`)
- [ ] Empty state when no grants

### 4.6.5 Resource accounts (`/settings/resource-claims`)

Needs a row with self-service set up against the playground `mock-oidc` issuer (§7.3), `[oauth.cimd].allow_private_targets = true`, and `host.containers.internal` resolving to `127.0.0.1` for both Forseti and the browser. The mock's login page takes any username and makes it the ID token's `sub`.

- [ ] "Resource accounts" link in the Connections group of the settings nav; no visible rows → "No resources offer account linking."
- [ ] Row shows display name, claim chip, resource and "Not linked"; with template `u:{sub}:{uuid}` a **Value** input with the template as placeholder, with template `{sub}` no input
- [ ] Response `Content-Security-Policy` `form-action` includes `http://host.containers.internal:8092`
- [ ] Malformed value (`u:42:not-a-uuid`, or an uppercase UUID) → "That value doesn't have the expected format.", no redirect to the issuer
- [ ] **Link account** with `u:42:<lowercase uuid>` → lands on the mock login page; sign in as `42` → back on the page with "Account linked…" and "Linked"; identity's `metadata_admin` carries the claim with exactly that value, sibling keys untouched (`curl http://127.0.0.1:4434/admin/identities/<id>`)
- [ ] Same start, sign in as `43` → "The account you signed in with doesn't match the value you entered.", nothing written
- [ ] **Link again** with a new UUID → value replaced
- [ ] **Link account** with a sign-in older than the privileged window → sign-in page, then back on `/settings/resource-claims`
- [ ] **Remove** → "Link removed…", key gone from `metadata_admin`, row back to "Not linked"; a second remove in another tab → "There was no linked value to remove."
- [ ] Start, then wait over 10 minutes (or delete the `forseti_claim_link` cookie) before signing in → "The link request expired or doesn't belong to this session. Please start again."
- [ ] Start, sign out of Forseti in another tab, finish at the mock → no bounce through login with the code in the URL, nothing written, `resource.claim.link_failed` with `reason` `no_session`
- [ ] Named-org row hidden from a non-member; a crafted start POST for its id → "That resource isn't available for linking."
- [ ] After a link, a fresh consent for the resource puts the value in the access token (under `ext`, top level only when Hydra lists the claim)
- [ ] Audit rows: `resource.claim.linked` (critical, with `upstream_sub`), `resource.claim.link_failed` with `reason` (`invalid_value`, `value_mismatch`, `state_mismatch`, ...), `resource.claim.removed` (critical)

### 4.7 Account / danger zone (`/settings/account` + `/settings/account/delete`)

- [ ] Landing page renders without privileged-session check: an "Export your data" card above the "Delete account" card
- [ ] **Export:** click "Download my data" → the browser follows the Kratos settings-flow init and saves `forseti-export-YYYY-MM-DD.json` (`Content-Disposition: attachment`, `Cache-Control: no-store`)
- [ ] Export parses as JSON with `format: "gofranz-account-export"`, `format_version: 1`, `product: "forseti"`, and the top-level keys `exported_at`, `account`, `identities`, `sessions`, `billing` (null), `audit`, `data`
- [ ] `data` carries `hydra_consents`, `hydra_local`, `app_authorizations`, `orgs`, `profile`, `username_history`, `oidc_links`, `saml_links`, `posix`, `offline_secret`; no password hash, TOTP secret, token or client secret anywhere in the file (`grep -i 'hashed_password\|totp_url\|secret'`)
- [ ] Audit row: `account.exported`
- [ ] Anonymous `GET /settings/account/export` → redirected to `/login`
- [ ] Delete card text lists what goes: login, sessions, 2FA and recovery codes, profile, linked providers, SSH keys, POSIX account, offline passphrase, org and team memberships, invites to the email, apps told to delete their copy
- [ ] Confirm page lists `notified_apps` — every client with a deletion URL that the user authorized and hasn't revoked — with the note that apps are notified but can't be forced to delete
- [ ] User without any such client → "No third-party apps have copies of your data"
- [ ] Confirm page shows the "What we keep" card: audit entries for `[audit].audit_retention_days` days, created organizations/teams/hosts/domains stay with the name removed, the username and earlier ones stay reserved, apps keep what they hold until they act
- [ ] Self-delete, then register again with the same address → the old username and an earlier one are refused as not available; an account that never verified an address and went through `unverified-prune` or `/claim-email` frees its username
- [ ] Authorize an app with a deletion URL, disable and enable the identity, delete it → the app still gets one notice; revoke the app first → it gets none
- [ ] Privileged-session refresh enforced before delete proceeds
- [ ] Self-delete → Kratos identity gone, `webhook_outbox` rows inserted in `PENDING`, worker drains to `CONFIRMED` with `attempts=1` + `delivered_at` set
- [ ] Self-delete leaves no rows for the identity in `member_profiles`, `oidc_links`, `offline_secrets`, `device_sessions`, `posix_accounts`, `organization_members`, `org_team_members`, `app_authorizations`, and no pending `organization_invites` to its email or sent by it; `created_by`/`added_by`/`invited_by` columns that pointed at it are NULL
- [ ] Audit row: `account.self_deleted` (critical) with `webhook_targets: N` matching the number of apps on the confirm page, `event_id`, `orphan_count`
- [ ] Lands on `/login` with the Kratos session cookie cleared (`ory_kratos_session`, or `__Host-ory_kratos_session` where the Kratos config sets it; DevTools → Application → Cookies)

## 5. OAuth2 / OIDC bridge

### 5.1 Authorize → consent → token (happy path)

- [ ] Register a test client with `hydra create client ...`
- [ ] Visit authorize URL using `http://localhost:4444/oauth2/auth?...` (**NOT** `127.0.0.1`)
- [ ] `/oauth/login` → Forseti shows the Kratos login form
- [ ] After login, `/oauth/consent` renders with client name + scope chips + verified-badge (or caution banner if unverified)
- [ ] Required scopes (`openid`) are checked-and-disabled with a hidden duplicate
- [ ] The consent screen says where the user is sent back to: the origin of the `redirect_uri`, "an app on this device" for a loopback URI, the scheme for a private-use scheme
- [ ] Allow → redirected to client `redirect_uri` with `code`
- [ ] Token exchange returns valid `access_token` + `id_token`; decoded `id_token.sub` matches the Kratos identity UUID
- [ ] Audit rows: `oauth.consent.granted`

### 5.2 Refresh token rotation

- [ ] `POST /oauth2/token` with `grant_type=refresh_token` → new tokens
- [ ] Old refresh token rejected (`invalid_grant`)
- [ ] New access token has fresh `iat` / `exp`

### 5.3 AAL2 step-up via `acr_values`

- [ ] Authorize URL with `acr_values=...` requesting AAL2 → step-up triggers cleanly
- [ ] Doesn't loop between `/oauth/login` and `/login`

### 5.4 Logout (`/oauth/logout`)

- [ ] RP-initiated logout flow from Hydra → Forseti confirm page → session cleared, redirected back to client
- [ ] The same from a browser that is signed in but hasn't done its second factor → signed out, back at the client, and the browser's other apps get their back-channel logout
- [ ] Built-in server: `/oauth2/sessions/logout?client_id=<id>&post_logout_redirect_uri=<registered>&state=x` without a hint → confirm page → back at the client with `state`; an unregistered URI, an unknown client or no `client_id` → error page; without a Forseti sign-in → `/signed-out`
- [ ] Hydra build: a `post_logout_redirect_uri` without `id_token_hint` → error page
- [ ] `/signed-out` while signed in → `/`
- [ ] Audit row: `auth.logout`
- [ ] Saving a client with an `http` post-logout redirect URI on a host other than `localhost`, `127.0.0.1` or `[::1]` is refused

### 5.4.5 Authorize/token negatives (high-impact)

These are the classic spec-violation bugs custom IdPs ship. Drive each via Chrome MCP for the consent-screen steps, then `curl` the token endpoint with the captured `code`.

- [ ] **Authorization code reuse:** exchange the same `code` twice → second call → `invalid_grant`
- [ ] **`redirect_uri` mismatch on token exchange:** authorize with URI A, send URI B on `/oauth2/token` → `invalid_grant`
- [ ] **PKCE negatives:** start a flow with `code_challenge` + `S256`, then exchange (a) without `code_verifier` and (b) with a wrong verifier → both → `invalid_grant`
- [ ] **Consent "Deny":** repeat §5.1 happy path but click Deny → RP receives `error=access_denied`; no consent grant in `hydra list oauth2-consent`; no `oauth.consent.granted` audit row
- [ ] **Expired request:** leave the consent page open for over 30 minutes, then Allow → the error page says the sign-in request has expired and to start again from the app; the RP gets nothing

### 5.5 CIMD shim (`/oauth2/authorize`) + augmented discovery

- [ ] `GET /.well-known/oauth-authorization-server/hydra` and `/.well-known/openid-configuration/hydra` → Hydra's discovery doc with `client_id_metadata_document_supported: true`, `authorization_endpoint` pointing at `/oauth2/authorize`, **no** `registration_endpoint`, `Access-Control-Allow-Origin: *`, `issuer` byte-identical to Hydra's
- [ ] `GET /hydra/.well-known/openid-configuration` through the front proxy → same augmented doc, never Hydra's verbatim
- [ ] Shim with a non-URL `client_id` → 302 to `/hydra/oauth2/auth` with the query string byte-identical (pre-registered clients unaffected)
- [ ] Shim with a URL `client_id` (fixture doc, `allow_private_targets = true`) → Hydra client upserted, 302 into the flow; client lands in `oauth_client_metadata` as `source='cimd'`, `verification='unverified'`
- [ ] Document `client_id` mismatch → 400 (plain page, no redirect)
- [ ] Confidential doc (`token_endpoint_auth_method != "none"`) → 400
- [ ] `redirect_uri` not matching the document → 400; loopback `localhost:{ephemeral}` matches a port-less doc entry and the literal is upserted, but not an entry that names another port; a literal requested in the last 30 minutes isn't evicted by another client IP (past 5, only older ones go; one IP holds at most 8 live ports per client, its ninth evicts its own oldest; 32 in total); a `localhost` URI with a query the document entry doesn't carry, a fragment, userinfo or more than 512 bytes → 400; `127.0.0.1:{ephemeral}` and `[::1]:{ephemeral}` match too, also when the doc entry names a port (VS Code's `http://127.0.0.1:33418/`), nothing is stored, and Hydra still sends the browser to login
- [ ] A redirect URI removed from the document is gone from the Hydra row after the next cold upsert
- [ ] `client_id` colliding with an existing admin-created client → 400, Hydra row untouched
- [ ] URL-shaped client on Hydra without a metadata row → 400 saying an operator has to delete it; after the delete on `/admin/clients` the same request goes through
- [ ] Document with a `#` in a redirect URI → 400, no metadata row
- [ ] Warm path: second flow with unchanged doc + known redirect_uri (or another `127.0.0.1` port) makes no Hydra admin write
- [ ] Consent for a CIMD client always renders (no remembered-consent skip, no "remember my decision") and shows the client_id host as the primary identity; unverified → caution banner, after an operator's Verify → "Reviewed by your administrator" checkmark and no banner, host still primary
- [ ] CIMD client's self-written Hydra `audience` never grants (registry rows only)
- [ ] Rate limit: 11 requests naming distinct, unseen CIMD `client_id`s in a minute from one IP → 429 with a clean error body; repeated requests for a known client are not charged unless they're rejected (the 11th rejected one → 429, a clean sign-in still passes)
- [ ] Hydra build: pause a `localhost` sign-in at the login step, send six requests with other ports from another client IP, then finish the paused sign-in → it completes
- [ ] Audit rows: `oauth.client.cimd_seen` / `oauth.client.cimd_rejected`

### 5.5.5 Device grant (`/oauth/device`)

- [ ] A client with the device code grant (not the PAM one): device authorization, then the `verification_uri` (on the Hydra build Hydra's; a code typed at `/oauth/device` without its challenge → error page)
- [ ] A prefilled link shows the "Connect a device" confirm form and changes nothing on GET; Continue → sign-in → consent
- [ ] The consent screen shows the device notice, has no "Use a different account" control and no remember checkbox, and shows even for a `skip_consent` client or an earlier remembered consent
- [ ] Allow → "Sign-in approved", the device's poll returns tokens
- [ ] Deny → built-in server: "Sign-in cancelled", the poll answers `access_denied`; Hydra build: the code stays pending until it expires
- [ ] A wrong, expired or used code, or one over 32 bytes → "Sign-in not approved"
- [ ] Built-in server: the login link of a confirmed code opened in another browser → `/error`, the device keeps polling; the same code can be confirmed again until it is approved or denied
- [ ] A PAM code keeps the host panel and can only be approved by the named account

### 5.6 Upstream provider hint (`idp_hint`)

The playground's `playground` provider signs in at the mock on `:8092` (any username).

- [ ] Discovery lists `idp_hints_supported: [{"id": "playground", "name": "Playground"}]`, the same ids as the provider buttons on `/login`
- [ ] Signed out, `/oauth2/authorize?...&idp_hint=playground` → the mock's sign-in page; no Forseti sign-in page in between. Ory build: one "Continuing to Playground" page that submits itself first; native build: no Forseti page at all, and Back returns to the app
- [ ] Completing the mock sign-in returns to the app (consent first for an unvouched client)
- [ ] Ory build, same with JavaScript disabled: the page shows a "Sign in with Playground" button that does the same
- [ ] `prompt=create&idp_hint=playground` → the same from the sign-up flow
- [ ] "Use a different account" on the consent screen of an `idp_hint` request → the normal sign-in page, not the provider
- [ ] `idp_hint=nope` → normal sign-in page; the Forseti log has `idp_hint not in cached provider list` and `idp_hint not offered by this flow; showing sign-in`
- [ ] Signed in, `idp_hint=playground` → straight to consent or the app, the mock never loads
- [ ] `acr_values=aal2` or `prompt=login` with a session and `idp_hint=playground` → the usual step-up / re-auth page, no hand-off
- [ ] Ory build: a custom provider without `[security].extra_form_action` stays on the hand-off page (CSP `form-action` violation in the console)

## 6. Organizations (commercial-gated, OSS Default works)

### 6.1 OSS Default org

- [ ] `/settings/organization` overview — rename the Default org → success
- [ ] `/settings/organization/info` info panel renders the same data as the overview (read-only)
- [ ] `/settings/organization/branding` — logo URL + support email save and stick
- [ ] `/settings/organization/members` — list shows the admin + any auto-joined users
- [ ] Change a member's role owner ↔ member
- [ ] Remove a member (not the last owner — that should be blocked with a `409` + friendly error)
- [ ] Last-owner removal attempt: confirm the page comes back with a sensible message, member still listed
- [ ] Invite member: `POST /settings/organization/members/invite` → mail in Mailcrab → `/invite/accept?token=...` flow
- [ ] Invite redeems → new member joins as the role specified in the invite
- [ ] Invite the same address twice → only the second link works; accept it → no pending invite to that address is left
- [ ] Remove a member who has another pending invite to one of their verified addresses → that link is dead too
- [ ] `/invite/finalize` step renders for a redeeming user that isn't logged in yet (or however the flow chains login → finalize) — no infinite loop
- [ ] Invite accepted by a user that is already a member of the target org → friendly "already a member" message, no duplicate row
- [ ] Expired invite token (>7d) rejected
- [ ] Invalid / reused invite token rejected with a friendly error
- [ ] Audit rows: `org.member.added`, `org.member.role_changed`, `org.member.removed`, `org.invite.created`, `org.invite.accepted`

### 6.2 Default floor on first authenticated request

- [ ] Fresh registrant lands as `member` of Default (or `owner` if admin-allowlisted; no first-user-owner bootstrap any more)
- [ ] Floor add is idempotent (re-login doesn't insert a second row)
- [ ] DB unique-constraint race on simultaneous first-requests doesn't crash the request
- [ ] Joining any non-default org drops the Default membership (non-allowlisted); allowlisted operator keeps Default
- [ ] Leaving one's last non-default org re-adds Default; deleting an identity leaves no Default row

### 6.3 Multi-org (license-gated)

- [ ] Without a license: `/settings/organizations` → upsell page renders
- [ ] `/settings/organizations/create` POST blocked with upsell page
- [ ] Admin scope `?org=<slug>` for non-Default → upsell page if license is `Locked`
- [ ] Activate a paid license (see §8) → multi-org pages unlock
- [ ] Create new org → slug generated, owner = creator
- [ ] Rename org A's slug, then create or rename org B to the old one → `409`; A takes it back; delete A → its slugs stay refused
- [ ] Org names "Factory" and "Mallory Inc" pass, "Google Login" is refused; slug `default` is refused
- [ ] Switch active org via `/orgs/switch` POST → signed cookie set, dropdown reflects new active org
- [ ] Org branding shows on its own login/registration page (when accessed via per-org flow)
- [ ] Hard-delete an org (not Default) → all memberships, invites, clients cascaded
- [ ] Default org is non-deletable (the delete POST refuses)
- [ ] OIDC `orgs` claim appears in `id_token` for licensed deployments
- [ ] `groups` and `org` follow the org selected on the client: a user whose active org is their own, with a team "Admins" they are in, gets `groups: []` and no `org` from an operator client set to Default, with and without `organization_id=<own org>`
- [ ] Client set to "All organizations" → `groups` holds `org-slug/team-slug`, the same whatever org is active; `org` follows the active org

### 6.4 Org-scoped admin

- [ ] Org owner (non-Forseti-admin) can access `/admin/?org=<slug>` and sees only their org's clients / identities / sessions / audit / webhooks
- [ ] **Cross-org isolation:** create two orgs A and B with distinct clients + identities; owner-of-A loading `/admin/clients?org=B` (and `/identities`, `/sessions`, `/audit`, `/webhooks`) → 403 or empty list, never B's data
- [ ] Non-owner gets a clean 403
- [ ] Forseti admin without `?org=` still sees the global view
- [ ] **Pagination** on `/admin/identities`, `/admin/sessions`, `/admin/audit`, `/admin/webhooks` — first page, middle, last page, beyond-last-page (renders empty, doesn't crash)
- [ ] Pagination `?org=<slug>` preserves the scope across page links

### 6.5 Enterprise SAML SSO (license-gated; needs `make stack-up-saml` + `[saml]` in config)

- [ ] Without a `saml`-featured license: `/sso/<slug>` → neutral "SSO unavailable" page; `/admin/saml` → upsell
- [ ] `/admin/saml/new` → create a connection for Default against mock-saml: fetch `http://127.0.0.1:4480/api/saml/metadata` and paste the XML (Forseti fetches the URL field itself and refuses plain-HTTP and private hosts unless `[oauth.cimd].allow_private_targets` is on) → row appears with SP values card (ACS URL + entity id) + `/sso/<slug>` URL
- [ ] **Happy path:** logged-out browser → `/sso/default` → mock-saml login (any email + ACS pre-filled) → lands on the dashboard with a session cookie of its own (`ory_kratos_session` or `__Host-ory_kratos_session` on the Ory build, `forseti_session` on the native build), NOT on `/settings/password`
- [ ] JIT identity created in Kratos with the asserted email pre-verified; member row added to the org
- [ ] Second login with the same email reuses the linked identity (no duplicate)
- [ ] **Blocked unverified:** register an identity, leave it unverified, SSO with that email → blocked page, no session
- [ ] **Kill switch:** toggle the connection disabled → `/sso/default` renders the neutral unavailable page immediately; re-enable → flow works again
- [ ] **Delete:** delete the connection → confirm page → gone from Jackson and the list; `/sso/default` → neutral page
- [ ] SSO session is AAL1 — `/admin/*` still demands the second factor
- [ ] Audit rows: `saml.login.succeeded`, `saml.login.blocked_unverified`, `saml.identity.jit_created`, `saml.identity.linked`, `admin.saml.connection_created` / `_toggled` / `_deleted`

## 7. Admin surface (`/admin/*`)

All admin pages require AAL2 + Forseti-admin allowlist or org ownership.

### 7.1 Status (`/admin/status`)

- [ ] Renders Forseti version, DB backend, license status, webhook worker last-tick
- [ ] SQLite-in-production warning visible if applicable
- [ ] License state row reflects `Unlicensed` / `Active` / `Grace` / `Expired`

### 7.2 Clients (`/admin/clients`)

- [ ] List renders with verification badge + preset chip + created-at
- [ ] Create wizard: pick preset (Web app / Native / MCP / M2M / Custom) → form pre-filled with sensible defaults
- [ ] Create with webhook URL `https://httpbin.org/anything` succeeds (loopback URLs rejected)
- [ ] Client secret reveal once on creation (SecretReveal flash) — reload doesn't show it again
- [ ] Show page renders metadata + scope chips + verification state
- [ ] Edit (rename / change scopes / change redirect URIs) → audit row
- [ ] **Back-channel + front-channel logout URIs** can be set on create and edit; values persist; `hydra get client ...` reflects them
- [ ] Rotate OAuth secret → secret revealed once → old secret rejected by Hydra
- [ ] Verify / Unverify toggle → consent screen badge flips
- [ ] Verify / Unverify of a CIMD client with `?org=default` → admin error page "Only a Forseti operator can verify or unverify a CIMD client", verification unchanged; without `?org` it goes through
- [ ] Delete with confirm → row gone, `oauth_client_metadata` cascade clean
- [ ] CSRF on all destructive POSTs
- [ ] A client with `groups` or `org` in scope and no selected organization shows "Organization not confirmed" in the list; an edit that leaves the select alone keeps the mark
- [ ] Select an organization and save → mark gone, an old refresh token answers `invalid_grant`, the next sign-in has the new claims; saving it again unchanged ends nothing
- [ ] As an org owner with `?org=<slug>`: no organization select, and a crafted `claim_org` in the POST is refused
- [ ] Templates pre-fill Stackpit (audience `stackpit-web`, post-logout and deletion URL), Sortello (deletion URL), Grafana (post-logout URI), Immich (back-channel URI), Nextcloud and Mattermost (`client_secret_post`)
- [ ] Audit rows: `oauth.client.created`, `.updated`, `.deleted`, `.secret_rotated`, `.verified`, `.unverified`, `.claim_org_changed`, `.grants_ended`

### 7.3 Resource registry (`/admin/resources`)

- [ ] List renders rows with corroboration badge, enabled state, org, created-by
- [ ] Create with a URI resource → canonicalised, appears in list; consent binds it as `aud` end-to-end
- [ ] Create with a non-URI identifier (e.g. `stackpit-web`) → stored verbatim, re-check button hidden
- [ ] Duplicate resource → inline "already registered" error, input echoed back
- [ ] Corroboration on create + **Re-check**: `corroborated` when the RFC 9728 doc matches resource + issuer, `mismatch` when it disagrees, `unreachable` on fetch failure — never blocks creation
- [ ] Disable toggle → next consent requesting that resource gets no `aud`; re-enable restores it
- [ ] Delete with confirm → row gone, consent denies the audience
- [ ] Org-scoped admin (`?org=`): sees only own-org rows; create on a non-verified domain → fail-closed error; sibling-org row id → "Not found" (no existence leak)
- [ ] Access-token claims: set on create and via **Edit** → shown in the list; a reserved name (`sub`) or an invalid one → inline error, input echoed back
- [ ] With `forgejo_aud` on a row and in an identity's `metadata_admin`: a consent granting that resource puts the claim in the access token (top level when Hydra lists it in `allowed_top_level_claims`), a consent for another resource does not, and the refresh grant keeps it
- [ ] Org-scoped admin: no claims field on create, no **Edit** link, `/admin/resources/{id}/claims` → "Not found", a crafted create POST with claims → error
- [ ] Self-service section on the claims page: claim `<one of the row's claims>`, issuer `http://host.containers.internal:8092/default`, any client ID, template `u:{sub}:{uuid}` → saved, **Self-service** badge in the list, fields read back on **Edit**
- [ ] Self-service refusals, each inline with all fields echoed: claim not in the row's claims, `http://` issuer with `allow_private_targets` off, issuer with a query, client ID with a space, template without `{sub}` or with two `{uuid}`, an ID token algorithm outside RS256/384/512, PS256/384/512, ES256, ES384 (e.g. `HS256`), only some of the four required fields filled (an ID token algorithm alone counts)
- [ ] Global claim rule: another row listing the self-service claim (on **Edit** or on create) → `claim "<name>" is already used by another resource`, and the create leaves no row behind; making a claim self-service that another row already lists → same error
- [ ] Clearing all five fields turns self-service off: badge gone, row gone from `/settings/resource-claims`, an already linked value still in `metadata_admin`
- [ ] Audit: `admin.resource.claims_updated` (critical) carries `self_service_*` and `previous_self_service_*`, the ID token algorithm as `self_service_alg` / `previous_self_service_alg`
- [ ] Scopes on create + **Re-check**: a corroborated RFC 9728 document's `scopes_supported` is stored on the row (invalid entries and `*` skipped); a change writes `resource.scopes_changed` with added/removed; `mismatch`/`unreachable` keep the stored list
- [ ] Scope discovery: a CIMD request with `resource=<row>` and a scope the MCP server just added to `scopes_supported` gets it onto the client ceiling on the first request; a second new scope within 60 s stays off; without `resource=` the scope is dropped
- [ ] Org row scopes count only while the row's host is a verified domain of its org; disabling the row cuts its scopes off every consent
- [ ] Consent downscoping: with one CIMD client, a registry scope granted with `resource=A` is in the token; the same scope requested with `resource=B` (B doesn't list it) or no `resource=` is missing from the consent screen and from the token
- [ ] CSRF on toggle / re-check / claims / delete POSTs
- [ ] Audit rows: `admin.resource.created`, `admin.resource.toggled`, `admin.resource.claims_updated` (critical), `admin.resource.deleted` (critical), `resource.scopes_changed`

### 7.4 Identities (`/admin/identities`)

- [ ] List paginates, search/filter by email works
- [ ] Detail page renders traits, verifiable addresses, sessions, MFA enrolment
- [ ] Recovery: trigger admin recovery → one-shot link revealed once
- [ ] Disable identity → user can't log in (session whoami fails)
- [ ] **Live session bounce on disable:** log the target user in via a second browser, then disable from `/admin/identities` → their next request to any protected route → bounced to `/login`, not silently served from a cached session
- [ ] Enable identity → user can log in again
- [ ] Disable an identity with a POSIX account → the flash says its Linux account is disabled too, `/admin/posix` lists it as disabled, its keys no longer resolve, an open SSH session stays open; enable the identity → the flash says the Linux account stays disabled
- [ ] Delete identity (throwaway user, NOT admin): the confirm page spells out what is removed (credentials, sessions, 2FA and recovery codes, profile and username, linked providers, SSH keys, POSIX account, offline passphrase, org and team memberships, invites to its email), that apps holding a copy are told to delete it, and what stays (audit entries for the retention period; created organizations, teams, hosts and domains with the name removed)
- [ ] Delete identity → cascaded out of Hydra grants + webhook outbox row(s); same row cleanup as the self-delete in §4.7; sole owner of an organization → refused with an error page, not deleted
- [ ] Confirm pages render and reject without `confirm=yes`
- [ ] Native build: disabling an identity revokes its sessions (`/admin/sessions` no longer lists them as active), and enabling it again brings none back
- [ ] "Reset 2FA" shows only for an identity with TOTP or a security key → confirm → TOTP, security keys and backup codes are gone, passkeys stay, the user signs in with the password alone; audit row `admin.identity.second_factors_reset` (critical). Native build: AAL2 sessions stay and a session waiting at the step-up is signed out. Kratos build: every session of the identity is signed out
- [ ] "Remove password" shows only for an identity with a password (not for one that only signs in by provider) → confirm → the password is gone, every session of the identity is signed out, its apps get a back-channel logout and their grants are revoked, passkeys and provider links stay; audit row `admin.identity.password_removed` (critical). Native build: an account with only a password is accepted, the user gets the password-changed mail, and recovery sets a new password. Kratos build: an account with only a password shows Kratos's refusal, is still signed out, and its password still works
- [ ] Audit rows: `identity.recovered`, `.disabled`, `.enabled`, `.deleted`

### 7.5 Sessions (`/admin/sessions`)

- [ ] List shows active sessions across the deployment
- [ ] Revoke a session → user gets bounced to `/login` on next request
- [ ] Audit row: `session.revoked`

### 7.6 Audit (`/admin/audit`)

- [ ] List paginates, newest first
- [ ] Filters: by email, action prefix, severity, since
- [ ] Detail page (`/admin/audit/{id}`) renders sectioned data — actor, target (resolved to human label), metadata pretty-printed
- [ ] Unknown actor / target IDs render gracefully (no panic)
- [ ] `/admin/audit?org=<slug>` as an org owner → the org's rows, an operator's client edit without a name, no email field in the filter, no IP hash / user agent / request id on the detail page

### 7.7 Webhooks (`/admin/webhooks`) — dead-letter queue

- [ ] Page lists `DEAD` rows from the account-deletion fan-out
- [ ] Detail page renders payload, signature, last error, attempts curve
- [ ] Requeue → `attempts` reset, `Created` set to now, next worker tick re-attempts
- [ ] Discard → row marked `DISCARDED`
- [ ] Audit rows: `webhook.requeued`, `webhook.discarded`

### 7.8 Webhook outbox lifecycle (end-to-end)

- [ ] Create a 2nd OAuth client with webhook URL pointing at `https://this-host-does-not-resolve.invalid/...`
- [ ] OAuth-grant the throwaway user to that client
- [ ] Delete the throwaway user
- [ ] Watch `webhook_outbox`: `attempts` grows on the `60s × 2^attempt` schedule
- [ ] Force `state=DEAD` via SQL once attempts maxed out → row surfaces on `/admin/webhooks`
- [ ] Worker `seconds_since_last_tick` stays under the staleness threshold (4x `[webhook].tick_seconds`, floor 20s) → `/readyz` returns plain `ready`
- [ ] Kill the worker (or simulate stale) → `/readyz` still returns 200 but the body reads `ready (degraded: webhook worker stale, ...)`

## 8. Commercial / licensing

### 8.1 `/admin/license`

- [ ] OSS (no license) → page renders "Unlicensed" state + purchase link
- [ ] Activate a valid signed blob → state flips to `Active`, customer + tier + features render, banner clears
- [ ] Activate an expired blob → `Grace` state if within `grace_days`, else `Expired`
- [ ] Activate a malformed / wrong-signature blob → friendly error, no row written
- [ ] Deactivate → row deleted, state back to `Unlicensed`
- [ ] Audit rows: `license.activated`, `license.deactivated`
- [ ] **Replay older blob:** activate an `active` blob → deactivate → re-activate an earlier-issued `active` blob (different `iat`, same pubkey) → succeeds (offline-friendly by design), but rendered tier + features reflect the re-activated blob, not the previous one (no ArcSwap staleness)

### 8.2 Feature gating

- [ ] OSS (Unlicensed) → multi-org pages render upsell; Default org pages work
- [ ] `Active` + `Orgs` feature → multi-org unlocked
- [ ] `Grace` + `Orgs` → multi-org read-only? (verify the design intent — `FeatureStatus::GraceReadOnly`)
- [ ] `Locked` (e.g. `Saml`, `Scim`, `SiemStreaming`, `BulkAdmin`) → upsell page when the surface exists
- [ ] Unknown feature in license blob → silently dropped (forward-compat)

### 8.3 Dashboard banner

- [ ] License in `Grace` → banner with deep-link to `/admin/license`
- [ ] License `Expired` → red banner, links to `/admin/license`
- [ ] License `Active` → no banner

## 9. Identity claim-email (squatting recovery)

- [ ] Register `user@example.com`, leave unverified
- [ ] Try to register `user@example.com` again → fails (Kratos rejects)
- [ ] `/claim-email` → submit email + new password → generic "if exists..." response (no info leak)
- [ ] Mailcrab shows an 8-character code
- [ ] `/claim-email/confirm?token=...` → submit code → old unverified identity deleted → redirected to registration with email pre-filled
- [ ] Expired / wrong code → friendly error
- [ ] Claiming an already-verified email → refused (no delete)
- [ ] Audit row: `identity.deleted` with reason `claim_email`

## 9.5 Discovery + JWKS endpoints

These are all anonymous GETs — fine to drive with `curl`, this section is verification, not flow-exercise.

- [ ] `GET /.well-known/forseti-configuration` → 200 JSON; required fields present (issuer, version, capabilities, etc. — compare against `src/discovery.rs`)
- [ ] Content-Type is `application/json`; pretty-printing or compact, both fine
- [ ] `GET /.well-known/webhook-jwks.json` → 200 JSON; the signing key first: with the default `[webhook].signing_alg` one key with `kty=OKP`, `crv=Ed25519`, `use=sig`, `alg=EdDSA`, `kid` set; with `signing_alg = "ES384"` `kty=EC`, `crv=P-384`, `alg=ES384`. Any keys from `verification_jwks_path` follow it
- [ ] Trigger an account-deletion event (re-use the §7.8 setup) → captured webhook payload is a compact JWS; header has `typ=secevent+jwt`, `alg` equal to the signing key's (`EdDSA` or `ES384`), `kid` matches the first JWKS key
- [ ] Decoded payload is a RFC 8417 SET: `iss` equal to the `issuer` of `/.well-known/forseti-configuration` (no trailing slash), `aud`, `iat`, `jti`, `events` with the RISC `account-purged` URI mapped to `{}`, `sub_id` with `format=iss_sub`, `iss` equal to the OIDC issuer's discovery `issuer` byte for byte, `sub` matching the deleted identity id
- [ ] The request carries `Content-Type: application/secevent+jwt`, `Accept: application/json` and `X-Forseti-Event: <jti>`; a receiver that answers `400` with `{"err": "invalid_key"}` until the row is dead-lettered shows `HTTP 400 Bad Request: invalid_key` on `/admin/webhooks`
- [ ] Signature verifies against the JWKS key (use `jose`, `step crypto jwt verify`, or equivalent)
- [ ] OIDC `.well-known/openid-configuration` (served by Hydra at `:4444`) reachable; `issuer` matches the value Forseti advertises in `id_token`

## 10. CSRF + cookie hygiene

- [ ] `forseti_csrf` cookie set on every page that renders a form
- [ ] Cookie is `HttpOnly` + `Secure` (when `[self_].url` is https) + `SameSite=Lax`
- [ ] Replay a POST with a swapped CSRF token → 403
- [ ] Replay a POST with no cookie → 403
- [ ] Kratos forms don't carry Forseti CSRF token (Kratos owns its own)
- [ ] `active_org` signed cookie verifies properly + rejects tampered values
- [ ] **Stale CSRF token:** open a form (e.g. `/settings/profile`), then clear the `forseti_csrf` cookie in DevTools (simulating cookie rotation), submit → friendly 403/error page, not 500, no panic
- [ ] **Cross-user token swap:** log in as A in one browser, copy A's `forseti_csrf` cookie; log in as B in a second browser, replace B's `forseti_csrf` with A's value, submit a Forseti-owned POST → rejected (proves the token is session-bound, not just present)

## 10.5 Cross-cutting flow disruption

What happens when normal assumptions (single tab, stable session, no back button) break. These only surface under real interaction — drive each via Chrome MCP, ideally with `gif_creator` capturing the multi-tab cases.

- [ ] **Session timeout mid-edit:** open `/settings/profile`, edit a field but don't submit; from a second browser logged in as admin, revoke that session via `/admin/sessions`; submit the original form → redirected to `/login?return_to=…`, no 500, no silent drop, no half-applied write
- [ ] **Logout tab A, action tab B:** open the dashboard in two tabs as the same identity; logout in tab A; click any destructive POST in tab B (revoke session, delete authorized app, etc.) → bounced cleanly to `/login`, no half-applied state, no panic
- [ ] **Back button after destructive POST:** delete a client at `/admin/clients` (or revoke a session) → hit Back → prior page is NOT re-submitted; ideally lands on a redirected post-action page; if the form re-shows, a second submit produces a friendly conflict, not a duplicate action / 500

## 11. Internal listener (`[internal].bind`, default `127.0.0.1:8081`)

- [ ] Public listener (`:3000`) refuses `/internal/audit/kratos` (404)
- [ ] Internal listener accepts `POST /internal/audit/kratos` with the configured bearer token
- [ ] Missing / wrong bearer → 401
- [ ] No CSRF cookie set on internal responses (no form rendering on this listener)

## 12. Observability + ops

- [ ] `tracing` JSON logs render structured events with `error =` fields when something fails
- [ ] No panics under any normal flow
- [ ] Graceful shutdown: `SIGTERM` to Forseti → both listeners stop, in-flight requests finish, exit clean; a connection left open holds the exit for 30 s at most
- [ ] Worker shuts down cleanly with the rest of the process

## 13. Docs sanity

After any flow change, walk `docs/dev/flows.md` and re-check the relevant section's mermaid diagram + handler `file:line` references. The doc is the source of truth — keep it honest.

- [ ] `docs/dev/flows.md` — diagrams still match handler behaviour
- [ ] `docs/operator-guide.md` — config snippets reflect current `config.example.toml`
- [ ] `docs/integration-guide.md` — OIDC discovery URLs + claims still accurate

---

## Reporting

For each section, capture:

* What worked
* What broke (file:line of the suspect handler)
* Audit rows that did / didn't land (`sqlite3 forseti.db "SELECT action, actor_email, target_kind, target_id FROM audit_events ORDER BY rowid DESC LIMIT 10;"`)
* Any side-findings (copy issues, missing pretty-fields, console errors)

Don't auto-fix anything in a single review pass — record findings, hand back to the operator.
