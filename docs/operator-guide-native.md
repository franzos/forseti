# Native identity backend

For operators running the native build (`identity-native`), which needs no Kratos. It covers what differs from the Kratos build: building it, its required settings, sessions, WebAuthn, throttles, mail, upstream providers and SAML. Everything both builds share is in the [operator guide](./operator-guide.md); the Kratos build has its own guide, [Kratos identity backend](./operator-guide-kratos.md).

The native build keeps identities, credentials, sessions and the self-service flows (login, registration, verification, recovery, settings, logout) in Forseti's own database. OAuth2 and OIDC come from Hydra or from Forseti's built-in server, whichever the build names; with Hydra they work the same as on the Kratos build, and the built-in server has its own guide, [Built-in OAuth server](./operator-guide-native-oauth.md). The choice is made at compile time with cargo features, and a binary carries exactly one identity backend and one OAuth backend.

## Getting it

The Forseti standalone release artifacts carry the native identity backend together with the built-in OAuth server; the [Standalone quickstart](./standalone.md) installs one and takes it to a first sign-in. Native identity with Hydra is built from source:

```bash
cargo build --release --locked --no-default-features --features identity-native,oauth-ory
make check-native    # clippy with the native feature
make run-native      # debug run against config.toml
```

For the standalone build from source, use `--features identity-native,oauth-native` and `make run-native-oauth`. `--all-features` does not build: the two identity features exclude each other, as do the two OAuth features. `static/styles.css` is committed, so `make css` is only needed after a template change.

## What it replaces and what it leaves out

There is no Kratos container, no Kratos config file, no Kratos courier and no audit webhook. Forseti serves `/self-service/*` itself, sends verification and recovery codes and [notice mail](#notice-mail) through `[email]`, and writes the flow audit rows (`identity.created`, `auth.login`, `password.changed`, `password.recovered`, `verification.completed`, `profile.updated`, `mfa.*`, `identity.oidc.linked`, `identity.oidc.unlinked`) directly, with the request's IP and user agent. A password change revokes the identity's other sessions and ends the OP sessions and grants of its other browsers in-process, as the `password.changed` webhook does on the Ory build. A grant whose login session had already ended, for example by signing out, stays until the user revokes the app at `/settings/authorized-apps` or its refresh tokens expire.

Upstream sign-in runs against the providers listed in `[[identity.oidc_providers]]` (see [Upstream sign-in providers](#upstream-sign-in-providers)), and Enterprise SAML SSO works as on the Ory build (see [SAML SSO](#saml-sso)).

Not available on the native build:

- Apple sign-in and any other provider that is neither OpenID Connect nor GitHub.
- Sign-in, registration and a second factor by emailed code (Kratos's `code` method with `passwordless_enabled` or `mfa_enabled`). Passwordless sign-in is by passkey (see [Passkeys and security keys](#passkeys-and-security-keys)).
- `forseti-config`: there are no Kratos or Hydra files to lint or edit. `forseti-config check` lints `config.toml` on its own.
- Moving existing Kratos identities over. The native build is for fresh installs.
- API-client flows (`/self-service/*/api`) and session tokens: the flows are browser flows, and a session is its cookie.
- Claims from UserInfo (Kratos's `claims_source: userinfo`): an `oidc` provider's claims come from its ID token.
- Identifier-first login (`selfservice.flows.login.style: identifier_first`) and registration login hints (`selfservice.flows.registration.login_hints`).
- Recovery and verification by link (Kratos's `link` method): the mail carries a code, and its link only fills the code in.
- `notify_unknown_recipients`: a recovery or verification request for an address without an account mails nothing.
- A session cookie that ends with the browser (`session.cookie.persistent: false`): the cookie always carries `Max-Age`.
- A choice of `required_aal`: an identity with TOTP or a security key always needs AAL2, as under Kratos's `highest_available`.
- Kratos's public session API (`/sessions/whoami`, `/sessions` and `tokenize_as`): apps learn about the user through OAuth.
- Kratos's admin HTTP API (identities, sessions, courier messages, schemas): accounts are managed on `/admin` and with the `forseti` CLI.
- Custom identity schemas and traits: an account has an email address, a first and last name and a language.
- More than one address per account, phone numbers and SMS: one email address receives the codes and the notices. NIST SP 800-63B-4 asks for at least two recovery addresses (4.2.1.2) and two notification addresses (4.6).
- Provider options beyond the keys under [`[identity]` configuration](#identity-configuration), such as Kratos's Jsonnet mappers (`mapper_url`), `pkce`, `subject_source`, `requested_claims`, `additional_id_token_audiences`, `microsoft_tenant`, `auth_url` and `token_url`, `label` and `account_linking_mode`.
- Operator-defined flow hooks (`selfservice.flows.*.before` and `after`, such as `web_hook`, `require_verified_address` and `revoke_active_sessions`): what each flow does on completion is fixed.
- Kratos's HTTP mail delivery (`courier.delivery_strategy: http`, a request to any URL with a Jsonnet body) and template overrides (`courier.templates`, `template_override_path`): mail goes through the `[email]` provider, as fixed English plain text.
- A `return_to` on logout: signing out always lands on `/login`.

### Differs from the Kratos build

- Backup codes are shown once, when they are generated, and only an account with TOTP or a security key gets them. A set is ten codes of 24 characters; Kratos's is 12 codes of 8 (see [Sessions](#sessions)).
- Mailed verification, recovery and address-change codes are 8 characters of Crockford base32; Kratos's are 6 digits.
- From the 10th consecutive failure of a password, TOTP, backup code set or WebAuthn key each attempt waits, and at the 100th the authenticator is disabled, together with the password when the second factor's session used it (see [Consecutive failures](#consecutive-failures)). Kratos keeps no such count.
- A TOTP code is accepted once: a code for the same or an earlier 30-second step than the last accepted one is refused (RFC 6238 section 5.2).
- Stepping up to the second factor and re-authenticating move the session to a new token; the session id stays. On the Kratos build the token stays.
- An AAL2 session ends `session_lifespan_hours` after it reached AAL2: a re-authentication with one factor (password, passkey or provider) or enrolling a new second factor on it doesn't extend it (see [Sessions](#sessions)). Kratos renews the session. NIST SP 800-63B-4 lets a session cookie stand in for authentication only for reauthentication at AAL2 within the time limit (5.1, 2.2.3), so a single factor doesn't buy a new AAL2 lifetime.
- An email address change stays pending until the code mailed to the new address is entered; until then the account keeps its address and its verified mark (see [Addresses that were never verified](#addresses-that-were-never-verified)). Kratos changes the address at once and marks it unverified.
- A provider sign-up stores the address verified when the provider asserts it verified, for every configured provider (see [Upstream sign-in providers](#upstream-sign-in-providers)). On the Kratos build only Apple's mapper, and Google's for Gmail and Workspace addresses, carry verification over.
- A provider sign-in from a provider account that isn't linked yet is refused for an address on `[admin].allowed_emails`: it creates no account and offers no sign-in to link. An admin links the provider under Settings, Linked providers.
- Passkeys are created with user verification required and any authenticator; Kratos asks for a platform authenticator with user verification preferred.
- `return_to` is kept only when it is same-origin, and dropped otherwise; Kratos checks it against `selfservice.allowed_return_urls`.
- Password length counts characters after NFC normalisation, from `[identity].password_min_length` (default 15) to 256; Kratos counts bytes against `min_password_length` (default 8).
- A signed-in browser that submits a sign-in or sign-up form continues to the flow's `return_to`, or `/`; Kratos goes to its default return URL.
- Settings, recovery and verification flows expire after 15 minutes; on the Kratos build they last Kratos's default of an hour. Login and registration flows last 10 minutes on both.
- A password change asks for the current password (see [Sessions](#sessions)).
- A mailed recovery or verification code that proves an address someone else registered and never verified gives the address a new account with a new id and deletes the old one (see [Addresses that were never verified](#addresses-that-were-never-verified)). On the Kratos build the account keeps its id; claim-email is the way there to take an address back.
- Entering a mailed recovery code ends every session of the identity. On the Kratos build the other sessions end when the new password is set, through the `password.changed` webhook.
- A TOTP, backup code set or security key disabled after 100 consecutive failures stays disabled through a mailed recovery, which enables a password disabled with it; without another working second factor, the way back is an admin (see [Consecutive failures](#consecutive-failures)).
- An admin can remove an account's only sign-in method, its password; the user sets a new one through recovery (see [Removing a password](#removing-a-password)). Kratos refuses to remove the last first factor.

## Configuration

`[kratos]` and `[audit].webhook_token` are not read. Two settings are required, and Forseti refuses to boot without them:

- `[security].cookie_secret`, as key material (below).
- `[email]` with `enabled = true`. A disabled mailer would mark every code as sent while nothing leaves the host, so new accounts could never verify.

The native settings live under `[identity]`; see [`[identity]` configuration](#identity-configuration) below for the native keys and their defaults. `privileged_session_minutes` applies to both builds and is in the [operator guide](./operator-guide.md#identity-configuration).

### `[identity]` configuration

Keys only the native build reads. The Ory build parses and ignores them, as the native build does `[kratos]` and `[audit].webhook_token`; a value of the wrong type or an unknown key in an `[[identity.oidc_providers]]` table fails the load on either build. `unverified_ttl_days` and `privileged_session_minutes`, which both builds read, are in the [operator guide](./operator-guide.md#identity-configuration).

```toml
[identity]
session_lifespan_hours = 24
password_min_length = 15
password_breach_check = true
login_ip_rate_per_minute = 20
login_ip_rate_per_hour = 200
login_identifier_rate_per_15m = 10
registration_enabled = true

[[identity.oidc_providers]]
id = "google"
kind = "oidc"
issuer = "https://accounts.google.com"
client_id = "..."
client_secret_env = "FORSETI_GOOGLE_CLIENT_SECRET"
# scopes = ["openid", "email", "profile"]
```

- `session_lifespan_hours`: native build only. A sign-in session and its cookie end this many hours after the last sign-in, re-authentication or second-factor step, whether or not the session is in use; an AAL2 session ends this many hours after it reached AAL2, and nothing after that extends it. Default `24`; Forseti refuses to boot with `0` or with more than `8760` (one year).
- `password_min_length`: native build only. Shortest accepted password, in characters after NFC normalisation. Default `15`, the NIST SP 800-63B-4 3.1.1.2 minimum for a password used as the only factor; values down to `8` fit only where accounts have a second factor. An install without the key requires 15 characters for new passwords; the minimum applies at registration and password change, so stored passwords shorter than it still sign in. Forseti refuses to boot with a value below `8` or above `256`, the maximum password length. Passwords are normalised to Unicode NFC (NIST SP 800-63B-4 3.1.1.2) before the length check, the breach lookup, hashing and verification, so a composed `é` and an `e` followed by a combining accent are the same password.
- `password_breach_check`: native build only. When `true`, a new password is checked against the HaveIBeenPwned range API: Forseti sends the first five hex characters of the password's SHA-1 (with the `Add-Padding` header) and rejects the password if the rest of the hash is in the answer. The lookup times out after 2 s and a failed lookup lets the password through. Default `true`; set `false` for an install that must not reach `api.pwnedpasswords.com`.
- `login_ip_rate_per_minute`, `login_ip_rate_per_hour`: native build only. Sign-in form submits per client IP (resolved through `[proxy]`); past either bucket the answer is a plain `429` with `Retry-After`. Defaults `20` and `200`, clamped to `1000` and `10000`; `0` turns a bucket off.
- `login_identifier_rate_per_15m`: native build only. Password attempts per email address in 15 minutes, counted before the account is looked up, so unknown and known addresses throttle alike; past the limit the sign-in form says to try again later. Default `10`, clamped to `1000`; `0` turns it off. Someone who knows an address can use up its attempts and block password sign-in for that address for 15 minutes. TOTP, backup-code and security-key attempts are capped at 10 per account in 15 minutes, and passkey attempts at another 10. The counters live in each Forseti process, so several instances each allow their own share.
- `registration_enabled`: native build only. Self-registration: password and passkey sign-up at `/registration`, and a provider sign-up for an address without an account. Default `true`. With `false`, accounts come only from SAML just-in-time sign-in; see [Closing self-registration](#closing-self-registration). The Kratos build reads `selfservice.flows.registration.enabled` in Kratos's config instead.
- `oidc_providers`: native build only. Upstream sign-in providers, one `[[identity.oidc_providers]]` table each, at most 16; none by default. Forseti checks them at boot without contacting the providers and refuses to start on an invalid entry. What they do, the redirect URI to register and the email rules are under [Upstream sign-in providers](#upstream-sign-in-providers).
  - `id`: 1 to 64 characters of `A-Z`, `a-z`, `0-9`, `.`, `_`, `-`, unique ignoring case. It is the last segment of the redirect URI `<[self].url>/self-service/methods/oidc/callback/<id>` and the value of `idp_hint`.
  - `kind`: `"oidc"` (OpenID Connect, discovery from `issuer`) or `"github"`.
  - `issuer`: `oidc` only, required; `github` takes none. An `https://` URL without query or fragment, compared verbatim with the discovery document's `issuer`. `http://` and private or loopback hosts pass only with `[oauth.cimd].allow_private_targets`.
  - `client_id`: required, non-empty.
  - `client_secret` or `client_secret_env`: exactly one. `client_secret_env` is the name of an environment variable holding the secret; the resolved secret must be non-empty.
  - `scopes`: list of scope tokens. Default `["openid", "email", "profile"]` for `oidc`, which must include `openid`; `["read:user", "user:email"]` for `github`.
  - `id_token_signed_response_alg`: `oidc` only, optional. The one ID token signing algorithm accepted from this provider, one of `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`; Forseti refuses to boot with any other value. Unset accepts all of them except `ES256`, which is accepted only when pinned here.

Passwords are hashed with Argon2id, version 19, 19456 KiB of memory, 2 iterations, parallelism 1, a 32-byte output and a 16-byte random salt. No key changes them.

## `cookie_secret` is key material

On the native build every identity key is derived from `[security].cookie_secret`: the AES-256-GCM key that encrypts stored TOTP secrets, pending enrolment secrets, pending WebAuthn challenges and queued mail payloads, and the HMAC keys for verification and recovery codes, MAC-stored backup codes and logout links. Losing the secret, or replacing it without the rotation below, means:

- every enrolled authenticator stops working (the stored TOTP secrets no longer decrypt), so every TOTP user needs an admin recovery code and a fresh enrolment;
- outstanding verification and recovery codes, MAC-stored backup codes and logout links stop matching;
- queued mail no longer decrypts and is abandoned unsent.

Passwords, sessions, passkeys, security keys and hashed backup codes survive: password hashes are Argon2id PHC strings, session tokens are stored as plain SHA-256 hashes, a WebAuthn key is stored as its public key, and a backup code set is stored as SHA-256 hashes over the identity id and each code. Back the secret up with the database, and treat losing it like losing the database. With the built-in OAuth server the token signing key is sealed under the same secret, and a secret it no longer opens under stops Forseti at boot; see [`cookie_secret` and the signing key](./operator-guide-native-oauth.md#cookie_secret-and-the-signing-key).

### Rotating the secret

`cookie_secret` takes a list. The first entry seals, signs and MACs; every entry opens and verifies. To replace `old` with `new` on every instance:

1. Set `cookie_secret = ["<old>", "<new>"]` on every instance and restart it. Nothing is made under `new` yet, but every instance can now verify it.
2. Set `cookie_secret = ["<new>", "<old>"]` on every instance and restart it. Every instance now seals, signs and MACs under `new`.
3. Run `forseti reseal` with the same config. It rewrites the stored TOTP secrets and the payloads of queued mail under `new`, and with the built-in OAuth server the sealed signing keys.
4. Ask users with MAC-stored backup codes to regenerate them in their settings.
5. Set `cookie_secret = ["<new>"]` on every instance and restart it.

`forseti reseal` prints one line per store, `reseal: <store>: <n> resealed, <n> unchanged, <n> unreadable, <n> changed concurrently`, and exits 0. A row already sealed under the first entry is not written, so running it again is safe. A row that opens under no entry is counted as unreadable and left as it is; the verb walks every store, then exits 1. Each row is written only if it still holds the value that was read; a row a running instance rewrote in between (a TOTP sign-in during the run, for example) is counted as changed concurrently and may still be sealed under `old`, and the verb exits 1. Run it again until it exits 0 before step 5. Run it after every instance has restarted in step 2: an instance still on `["<old>", "<new>"]` keeps sealing under `old`.

What step 5 ends:

- Backup codes come in two stored formats. Forseti generates 24-character codes stored as SHA-256 hashes, which survive the rotation. Sets of 12-character codes generated before that format are stored as MACs, which can't be rewritten: their codes verify while `old` is in the list and stop working when it is dropped, hence step 4. Such a set keeps working until its codes are used up or the user regenerates it. `identity_credentials.config` of kind `lookup_secret` shows the format: hashed entries start with `sha256:`.
- Verification and recovery codes made before step 2 stop matching, and so does the logout link of a page rendered before it. Codes are short-lived, and every page renders its logout link again.
- Signed cookies are not signed again when they are read, so a cookie signed under `old` and not set since stops verifying: the browser forgets its remembered accounts (`forseti_known_accounts`) and its active organization, and a form opened before step 2 fails its CSRF check once. The session cookie is not signed, so sessions survive.
- Pending flow state (enrolment secrets, WebAuthn challenges, upstream sign-in state) is not resealed; it expires with its flow.

The upstream sign-in PKCE verifier and the resource-claim link PKCE pair are derived from the first entry each time, not stored, so a provider sign-in or a claim link in flight at step 2 fails once and the user starts it again.

## Mail and the first admin

Mail is a hard requirement, and it shapes the bootstrap. There is no admin seeding verb on the native build: the first admin registers through `/registration` like anyone else, with an address listed in `[admin].allowed_emails`. Registration signs the new account in and shows the verification screen, but the admin surface requires a verified address and AAL2, and a later password sign-in with an unverified address is refused. So the first admin must receive the verification mail, verify, then enrol TOTP or a security key at `/settings/2fa` before `/admin` opens. Check that `[email]` delivers before handing out the URL. The first admin needs `[identity].registration_enabled` on, its default, to register.

### Closing self-registration

`[identity].registration_enabled = false` closes self-registration. Turn it off after the first admin has registered: there is no other way to create a password or passkey account on the native build. With it off:

- Starting or submitting a registration flow ends on the error page with Kratos's error `self_service_flow_disabled`, "Registration is not allowed because it was disabled.", for a signed-in browser too. A flow that was open when the switch went off can't finish: its password, passkey, provider button and email-needed submits get the same error.
- A provider sign-in for an address without an account, or without an address, creates nothing and ends on the same error, and so does a sign-up code entered on a provider sign-up's verification page. An address on `[admin].allowed_emails`, or one held by an inactive or never-verified account, ends there too. Each writes a failed `auth.login_failed` row; the reason is `registration_disabled` where the address has no account.
- Sign-in through a linked provider keeps working, and so does [signing in to link](#upstream-sign-in-providers) a provider whose verified address belongs to an active, verified account.
- New accounts come only through SAML just-in-time sign-in, which the switch doesn't reach.
- An invite doesn't open registration: it works for someone who already has an account.
- The login page drops its "Create account" link. An org's public landing page, the join page and the invite page offer only sign-in; the landing page for an unknown or disabled org links plain `/login`. `/claim-email` redirects to `/login`.

The Kratos build ignores this key; Kratos closes registration with `selfservice.flows.registration.enabled` in its own config. With the key set to `false`, the Kratos build logs a warning at boot that names that setting.

### Notice mail

Besides codes, the native build mails a plain-text notice with no code and no sign-in link when an account changes: a password change, a TOTP, security key or backup code set added or removed (including an admin [second-factor reset](#second-factor-reset)), a passkey added or removed, a sign-in provider linked or unlinked at `/settings/linked-providers` or linked by [signing in to link](#upstream-sign-in-providers), a completed recovery (mailed or admin code), and an address change. The notice goes to the account's address at the time of the change; for an address change it goes to the old address, once the new one is confirmed. The text is English and names the change, `[brand].name`, the time in UTC and `<[self].url>/recovery` for an owner who did not make the change, followed by `[brand].support_email` when it is set. The address-change notice, which goes to the old address while recovery mails the new one, names `[brand].support_email` instead, or the administrator of `[brand].name` when that is not set.

| Change | Subject |
|---|---|
| Password | Your password was changed |
| TOTP, security key or backup codes added | A second factor was added to your account |
| TOTP, security key or backup codes removed | A second factor was removed from your account |
| Passkey added | A passkey was added to your account |
| Passkey removed | A passkey was removed from your account |
| Provider linked | A sign-in provider was linked to your account |
| Provider unlinked | A sign-in provider was unlinked from your account |
| Recovery completed | Your account was recovered |
| Address changed | Your email address was changed |

A new backup code set that replaces an earlier one sends one "added" notice. Removing the last TOTP or security key also deletes the backup codes and sends one "removed" notice. The provider notices do not name the provider. No notice goes to an address that is not verified, and none for a never-verified account reset by recovery, or an account deletion. A password set on the recovery handoff page sends no second notice after the recovery one. A notice is queued after the change is stored; when queueing fails, the change stands and the failure is logged at `warn`. Notices go through the same outbox and retries as codes but do not expire.

## Sessions

| Property | Value |
|---|---|
| Cookie | `forseti_session`, or `__Host-forseti_session` when `[self].url` is https; `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` on https, no `Domain` |
| Lifespan | `[identity].session_lifespan_hours` (default 24), absolute, not extended by use. An AAL1 session counts it from the last sign-in or re-authentication; an AAL2 session from the step-up that raised it to AAL2, and nothing after that (re-authentication, enrolling a second factor) moves its end. The cookie's `Max-Age` is what's left of it |
| Privileged window | `[identity].privileged_session_minutes` (default 15). Changing the email address, password, TOTP or backup codes, adding or removing a passkey or security key, or linking or unlinking a provider, after it lapses sends the browser to a re-authentication first, with the password, a passkey or a linked `oidc` provider; a name change does not need it. A re-authentication reopens the window; on an AAL2 session it leaves the session's end where it was (NIST SP 800-63B-4 2.2.3) |
| Current password | A password change on an account that has a password also asks for the current password (ASVS 5.0 6.2.3), inside the privileged window. A missing or wrong one answers as a wrong password at re-authentication does (message `4000006`, on the field) and counts against the same per-address limit and [consecutive-failure](#consecutive-failures) count; the audit row is `password.changed`, marked failed, with the reason. An account without a password sets its first one without it, and so does the recovery handoff page until a password is saved on it. The Ory build does not ask for it |
| Second factor | An identity with TOTP or a security key gets AAL2 only after a TOTP code, a security key or a backup code; until then pages that need a session send it to the step-up. A passkey sign-in is AAL1 and does not replace it. Stepping up, and a re-authentication, move the session to a new token; the session id stays. A backup code set is ten single-use codes of 24 characters (120 bits), shown as six groups of four; case, spaces and dashes are ignored when one is entered |

The session token is 32 random bytes; the database keeps its SHA-256 hash. Each session records its AAL, the methods used with their times, and the client IP (resolved through `[proxy]`) and user agent seen at sign-in. Revoking a session at `/settings/sessions` or `/admin/sessions` takes effect on the next request. Disabling an identity at `/admin/identities/{id}` revokes its sessions in the same step, and enabling it again restores none of them.

Three changes revoke sessions in the same database transaction as the change itself:

- A password change revokes every other session of the identity; the browser that made the change stays signed in.
- Entering a mailed recovery code revokes every session of the identity before the recovering browser gets its own. A recovery code an admin minted revokes none of them.
- Removing the last second factor (TOTP or the last security key at `/settings/2fa`, or a [second-factor reset](#second-factor-reset)) revokes the identity's AAL1 sessions, the ones waiting at the step-up. AAL2 sessions, including the one that removed the factor, stay. Removing a passkey, or a factor while another one remains, revokes nothing.

A recovery, by mailed or admin code, also ends the session the recovering browser held, whichever identity it belonged to, before the browser gets the new one (ASVS 5.0 7.2.4).

A password sign-in that checked the password before a password change or a mailed recovery code committed gets no session; it answers like a wrong password, with audit reason `stale`. A mailed recovery does not change the password: the old one keeps working, on a new sign-in attempt, until a new password is set.

## Passkeys and security keys

The native build verifies WebAuthn itself (with the `webauthn-rs` library) and serves the browser script from `/static/webauthn.js`. There are two kinds of key, with Kratos's semantics:

| | Passkey | Security key |
|---|---|---|
| Role | first factor: signs in without a password or an address | second factor, next to TOTP |
| Session | AAL1, method `passkey` | raises the session to AAL2, method `webauthn` |
| Credential | discoverable, user verification required | not discoverable, user verification not required |
| Where | sign-in page, registration step 2 (instead of a password), re-authentication, `/settings/2fa` | step-up page, `/settings/2fa` |

A passkey sign-in does not satisfy AAL2: an account with TOTP or a security key is still asked for it. Backup codes are offered with either second factor, and removing the last one deletes them. The last way to sign in (password, passkey or a link to a configured provider) cannot be removed.

**No settings.** The relying party comes from `[self].url`: its host is the RP ID, the URL is the only allowed origin, and `[brand].name` ("Forseti" when empty) is the name the authenticator shows. Browsers only offer WebAuthn in a secure context, so Forseti shows the passkey and security-key controls only when `[self].url` is `https`, or `http` on host `localhost`. With an IP address as host or plain `http` elsewhere, the controls are absent and `/settings/2fa` says the method is not enabled.

**Moving to another host invalidates every key.** A key is bound to the RP ID it was created for. After `[self].url` changes host, no passkey or security key works: passkey-only users recover by mailed code and set a password, and users whose second factor was a security key need backup codes or a [second-factor reset](#second-factor-reset). A change of scheme or port alone keeps the RP ID and the keys.

**Adding and removing** happens at `/settings/2fa`, inside the privileged window, for accounts whose address was verified once. A security key gets the name typed next to it (up to 256 characters); a passkey is listed as "Passkey" with its date. Adding the first second factor raises the current session to AAL2. A credential id registers once per install, whichever account holds it.

**Passkey sign-up.** Registration step 2 offers "Sign up with passkey" next to the password field. The account is created without a password; the registering browser gets its session straight away, and every later sign-in needs the verified address, as with a password sign-up. Such an account can add a password later through recovery.

**Limits.**

- Attestation is not checked (`none`), and there is no allow-list of authenticator models.
- Forseti asks for a discoverable credential when a passkey is created but cannot check that the authenticator made one. A passkey that is not discoverable works for re-authentication, not for sign-in.
- The passkey buttons are disabled in a browser that reports no platform authenticator, on both builds.
- There is no cap on the number of keys per account; changes are limited to 10 per 15 minutes.
- A signature counter that does not advance is refused as a replay or a cloned key (`auth.login_failed`, reason `counter`). Authenticators that keep no counter (most synced passkeys) always report 0 and are accepted.

**Audit.** `mfa.webauthn.added` and `mfa.webauthn.removed` carry `kind` (`passkey` or `webauthn`). A passkey sign-in writes `auth.login` with method `passkey`; a refused one writes `auth.login_failed` with method `passkey` or `webauthn` and a reason (`invalid_credentials`, `throttled`, `disabled`, `counter`, `address_not_verified`). No row carries key material.

## Throttles

Per-IP limits answer with a plain `429` and `Retry-After`; per-address and per-account limits answer on the form with "Too many sign-in attempts right now" (message `9000001`), except the code-guess limit, which answers like a wrong code. All counters live in the Forseti process, so several instances each allow their own share.

| What | Limit |
|---|---|
| Sign-in submits per client IP | `login_ip_rate_per_minute` / `login_ip_rate_per_hour` (20 / 200) |
| Password attempts per email address | `login_identifier_rate_per_15m` (10 per 15 minutes), counted before the account is looked up |
| TOTP, backup-code and security-key attempts per account | 10 per 15 minutes, shared |
| Passkey attempts per account, sign-in and re-authentication together | 10 per 15 minutes; a sign-in counts only once its signature verifies |
| Registration init and submits per client IP, and globally | the `[auth].registration_*` values; a provider sign-up with a provider-verified address spends the submit buckets |
| Flow starts (`/self-service/{login,recovery,verification,settings}/browser`) and verification mail links (`GET /self-service/verification`) per client IP, shared | 60 per minute, 600 per hour |
| Provider callbacks (`/self-service/methods/oidc/callback/<id>`) per client IP | 60 per minute, 600 per hour, a bucket of its own |
| Verification and recovery submits per client IP, shared | 5 per minute, 30 per hour |
| Codes mailed per address, verification and recovery together | 5 per hour |
| Guesses per code | 5; a code lives 15 minutes |
| Code guesses per address, across every code mailed to it (verification, recovery, address change, provider sign-up) | 15 per hour; a refused guess gets the wrong-code answer |
| Settings submits per client IP | 30 per minute, 300 per hour |
| Email address, password, passkey and security-key changes per account | 10 per 15 minutes, shared |

The per-address password limit is the lockout trade-off: anyone who knows an address can spend its attempts and keep its owner out of password sign-in for 15 minutes, whether or not they know the password. Raising `login_identifier_rate_per_15m` loosens that and gives a password guesser more room; `0` turns it off and leaves only the per-IP buckets.

The per-address code-guess limit has the same property: anyone who can start a verification, recovery or provider sign-up flow for an address can spend its guesses, and the owner's mailed codes for that address fail until guesses fall out of the one-hour window. Someone who keeps spending them keeps the address locked; an admin recovery code is not counted against this limit and still works.

### Consecutive failures

The database also counts consecutive failed attempts per account and authenticator: password (sign-in, re-authentication and the current password at a password change), TOTP, backup codes, and WebAuthn (security keys and passkey re-authentication). These counts are shared by every instance.

- From the 10th failure in a row each further attempt waits: 1 minute, doubling to at most 1 hour. At the 100th the authenticator is disabled.
- When TOTP, backup codes or a security key reach the 100th failure on a session where the password was used (sign-in or re-authentication), the password is disabled in the same step (NIST SP 800-63B-4 3.2.2); its own count stays as it is. A session that used only a passkey, a provider or SAML leaves the password alone. A 100th attempt that turns out correct, or is taken back, enables the password again, unless it was already disabled on its own. A password attempt that was still being checked meanwhile leaves the password disabled. After that, a mailed recovery, an admin recovery code or an admin removing the password enables it again; a second-factor reset does not.
- An attempt is counted as it starts, so parallel attempts cannot get past a wait. A successful attempt resets the count, and one that never gets checked (hashing at capacity, an error) is taken back.
- An attempt refused while waiting or disabled is not counted, and refused even with the right password or code.
- An attempt with an authenticator the account does not have is not counted. Setting a password, enrolling or removing TOTP, generating or deleting backup codes, and adding or removing a passkey or security key start that authenticator's count afresh.
- A refused password attempt runs the same Argon2 verify as a wrong password and gets the same answer (message `4000006`), so it does not tell whether the account exists. A refused second factor or passkey re-authentication answers with message `9000001` while waiting and `9000003` ("This sign-in method is disabled after too many failed attempts...") once disabled.
- The audit row is `auth.login_failed`, or `password.changed` marked failed for the current password at a password change, with reason `throttled` (waiting) or `disabled`.
- Addresses without an account are not counted here, only by the per-address limit above. A passkey sign-in is not counted either: its assertion names an account only once the signature verifies.

A recovery by mailed code clears the password count only; that is the way back from a disabled password, also one disabled together with a second factor. A disabled TOTP, backup code set or WebAuthn count stays disabled through it (NIST SP 800-63B-4 3.2.2): the user signs in with another second factor of the account, or an admin issues an [admin recovery code](#admin-recovery-codes), which clears every count of the identity, or runs a [second-factor reset](#second-factor-reset), which clears the TOTP, backup-code and WebAuthn counts. Anyone who knows an address can run its password count to 100 and keep password sign-in disabled until the owner recovers; passkeys and provider sign-in keep working meanwhile.

## Background workers and `/readyz`

Two workers run next to the webhook worker and stop with it on shutdown:

- **Mail**: drains `identity_mail_outbox` every 5 seconds and right after a code is queued, up to 32 rows per pass. A failed send is retried after 10 seconds, doubling to at most 5 minutes; a row is abandoned after 10 attempts, or unsent once its code (15 minutes) has expired; a [notice](#notice-mail) has no code and does not expire. A sent or abandoned row keeps no payload. `/readyz` reports `ready (degraded: mail worker stale, ...)` when the worker has been silent for more than 20 seconds.
- **Maintenance**: a minute after boot and then hourly, deletes sessions revoked or expired more than 30 days ago, flows expired more than a day ago (their codes go with them), and sent or abandoned mail rows queued more than 30 days ago.

`/admin/status` shows the backend as "Identity (built in, alive)" and "Identity (built in, ready)" (ready runs a database query), the courier queue counts from the outbox (queued and abandoned rows), and no Kratos webhook cards. The build row labelled "Kratos" shows `native <version>`.

## Tables

The native backend owns nine tables in Forseti's database: `identities`, `identity_credentials` (password, TOTP and backup codes per identity), `identity_webauthn_keys` (passkeys and security keys: credential id, public key, signature counter, name and date), `identity_oidc_links` (provider links: provider id, provider subject and link date; no upstream tokens), `identity_auth_failures` ([consecutive failures](#consecutive-failures) per authenticator), `identity_sessions`, `identity_flows`, `identity_codes` and `identity_mail_outbox`. The migrations create them on both builds, so the schema does not depend on the build; they stay empty on the Ory build. Deleting an identity removes its credentials, WebAuthn keys, provider links, failure counts, sessions, codes, mail rows and the flows tied to it. Back them up with the rest of Forseti's database (see [Backups](./operator-guide.md#backups)).

## Admin recovery codes

On `/admin/identities/{id}`, an admin can mint a recovery code (`POST /admin/identities/{id}/recovery`). On the native build this creates a recovery flow that no browser holds yet and an 8-character code for it; nothing is mailed, and the identity's earlier recovery codes stop working. A disabled identity gets no code: enable it first. The admin hands over the link (`<self>/self-service/recovery?flow=<id>`) and the code out of band. Opening the link takes nothing, so a chat preview or mail scanner that fetches it leaves it usable, and the page shows no account data. The first browser to submit on the page takes the flow; any other browser gets the expired-flow page. Asking for a mailed code on that page replaces the admin code, and the recovery is then a mailed one. Entering the code (5 guesses, 15 minutes; the per-address code-guess limit does not apply) signs the user in at AAL1 and opens the password page within the privileged window. An identity with a second factor still steps up before settings open, with TOTP, a security key or a backup code, so a recovery code does not get a user past a lost authenticator without backup codes. That case needs a second-factor reset (below). Entering the code clears every [consecutive-failure](#consecutive-failures) count of the identity, so a second factor disabled after 100 failures works again; a mailed recovery code clears only the password count.

## Second-factor reset

A user who lost their authenticator and their backup codes cannot pass the step-up, and a recovery code does not help. On `/admin/identities/{id}`, "Reset 2FA" shows for an identity with TOTP or a security key. After a confirm page it deletes the identity's TOTP secret, security keys and backup codes, clears their [consecutive-failure](#consecutive-failures) counts and revokes the identity's AAL1 sessions; passkeys, the password and AAL2 sessions stay. A user whose second factor was disabled after 100 failures enrols a new one after the reset. The audit row is `admin.identity.second_factors_reset` (critical) with the kinds removed and the number of security keys; a reset that fails writes the same row marked failed, with the error. On the Kratos build the same button ends every session of the identity instead (see [Break-glass and recovery](./operator-guide-kratos.md#break-glass-and-recovery)).

A session that was waiting at the step-up is revoked rather than becoming a full session. Whoever knows the password can still sign in afterwards and enrol a factor of their own, so check who is asking before you reset. An admin can reset their own second factors; `/admin` stays open for that AAL2 session and needs a newly enrolled factor after the next sign-in.

## Removing a password

When a password is known or suspected to be compromised, "Remove password" on `/admin/identities/{id}` takes it away. It shows for an identity with a password. After a confirm page, one transaction deletes the password, clears its [consecutive-failure](#consecutive-failures) count and revokes every session of the identity, AAL2 ones included; a password sign-in that verified the old hash and hadn't finished yet gets no session. The identity's address gets the password-changed notice when it is verified. Passkeys, provider links and second factors stay. The password may be the account's only sign-in method: the user then sets a new one through mailed recovery, or an admin hands over a recovery code (see [Admin recovery codes](#admin-recovery-codes)). The audit row is `admin.identity.password_removed` (critical) with `removed: ["password"]`; a removal that fails writes the same row marked failed, with the error. An identity without a password gets a flash and no audit row. On the Kratos build Kratos refuses to remove the last sign-in method (see [Break-glass and recovery](./operator-guide-kratos.md#break-glass-and-recovery)).

## Upstream sign-in providers

Each `[[identity.oidc_providers]]` entry (keys under [`[identity]` configuration](#identity-configuration)) puts a provider button on the sign-in page and on both registration steps, and a Link button on `/settings/linked-providers`. The label and mark come from the id: `google`, `github`, `microsoft` and `apple` get their brand name and mark, `gitlab` and `facebook` their name, any other id is shown with its first letter capitalised. Every id is accepted as `idp_hint` and listed in discovery's `idp_hints_supported` (see the integration guide).

- `kind = "oidc"`: OpenID Connect against `<issuer>/.well-known/openid-configuration`. Authorization code flow with PKCE (S256) and a nonce; Forseti authenticates at the token endpoint with `client_secret_basic`, or `client_secret_post` when the discovery document lists methods without `client_secret_basic`. The document's `issuer` must equal the configured value byte for byte; its endpoints may sit on other hosts (Google's token and key endpoints do), each passing the same outbound checks as the issuer. When the document lists `code_challenge_methods_supported`, it must include `S256`. ID tokens must be signed RS256, RS384, RS512, PS256, PS384, PS512 or ES384 (P-384), or only with `id_token_signed_response_alg` when it is set; ES256 (P-256) needs `id_token_signed_response_alg = "ES256"`, and without it the sign-in fails with a log line saying the provider signs with ES256. The key's `kty`, `crv` and any `alg` must match the token's algorithm. Google, Microsoft Entra, Keycloak and another Forseti all fit.
- `kind = "github"`: GitHub's OAuth app flow. There is no ID token: Forseti reads `https://api.github.com/user` and `/user/emails` with the access token and drops the token afterwards. The account's subject is the numeric GitHub user id.

Register this redirect URI at the provider, with `[self].url` as the origin users reach Forseti on:

```
<[self].url>/self-service/methods/oidc/callback/<id>
```

It is the path Kratos uses, so an install moving from the Ory build re-registers only if the host changes. Give the client secret as `client_secret` or, to keep it out of the file, as `client_secret_env` naming an environment variable. Forseti stores no upstream tokens, only the provider id, the provider's subject for the account and the link date.

**GitHub OAuth app.** Under GitHub's Developer settings, OAuth Apps, set the Authorization callback URL to `<[self].url>/self-service/methods/oidc/callback/github` (the last segment is the configured `id`), then copy the client id and a generated client secret into the entry. The default scopes are `read:user user:email`; `user:email` is what lets Forseti read the address list. Forseti takes the address GitHub marks both primary and verified; an account whose primary address is unverified signs up through the email-needed path below. The name splits at the first space into first and last name.

**What an upstream address is worth.** When the provider asserts the address verified (an ID token with `email_verified: true` or the string `"true"`, or GitHub's primary verified address), a sign-up through that provider stores it verified and sends no mail. This holds for every configured provider, so configure only providers whose verification you trust. An ID token must name the provider's client ID as its only audience; one with more than one audience is refused, with or without `azp`. Microsoft Entra sends no `email_verified`, so its users always take the email-needed path. Without a verified address, the registration page asks for one: Forseti mails a code to it, and the account, its provider link and the session are created only when that code is entered in the browser that started the sign-up. An address that already has an account is refused with "An account with the same identifier (email, phone, username, ...) exists already." when it is typed, as password registration refuses it. An address on `[admin].allowed_emails` gets the same message when its code is entered, or right away when the provider asserted it verified; no account is created for it either way. Addresses over 254 characters, or ones a mail provider could read as another recipient, count as absent.

**Sign in to link.** A provider sign-in whose verified address belongs to an existing account does not sign in to that account. When the account is active and its address verified, the user lands on the sign-in page with the address filled in and "<address> already has an account. Sign in to it below to link <provider>, and you can use either to sign in from then on." (message `1010016`), shown until that sign-in ends. A first factor for that account (a password, a passkey, a linked provider, a mailed recovery code, a SAML sign-in, or a re-authentication) completed after the provider sign-in and within 15 minutes, plus the second factor where the account has one, links the provider account, sends the "provider linked" notice and writes `identity.oidc.linked`. Nothing is linked when the browser signs in to another account, keeps a session from before the provider sign-in (a second-factor step-up on that session alone does not count), or the account's address changed or became unverified in between; the user sees "Provider not linked" and a failed `identity.oidc.linked` row records the reason. An account disabled in between has no session left and is sent to sign in, and nothing is linked. A provider account already linked to another account, or an account that already links that provider under another provider account, gets its own message. The pending link is a signed `forseti_provider_link` cookie, named `__Host-forseti_provider_link` when `[self].url` is https (`Path=/`, 15 minutes), holding the provider, the provider's subject and the address. An inactive account, or one whose address is not verified, gets the registration page with the "account exists" message instead, and so does an address typed on the email-needed screen; that user signs in with what they have and links the provider under Settings, Linked providers. A provider sign-up never creates or links an account for an address on `[admin].allowed_emails`; an admin registers with a password and links the provider afterwards. A provider account links to one Forseti account at most, and an account links to each provider once.

**Linking and unlinking.** Both need the privileged window; past it the browser goes to the re-authentication page first. An account whose address was never verified cannot link a provider (see below). Unlink is offered, and accepted, only while the account keeps another way to sign in: a password, a passkey, or a link to another configured provider.

**A provider `id` is permanent for its issuer.** Links are stored by `(id, subject)`. Pointing an existing `id` at another issuer or switching its `kind` hands every existing link to whichever account of the new provider carries the same subject. Add a new entry with a new `id` instead. Removing an entry leaves its links in the database: nobody can sign in through them, they show on the linked-providers page without an Unlink button, and they no longer count as a way to sign in when another provider is unlinked.

**Sessions and re-authentication.** A provider sign-in issues an AAL1 session (method `oidc`, with the provider id); an account with TOTP or a security key still steps up with its second factor. The re-authentication page (`/login?refresh=true`) offers the password, a passkey of the account and every configured `oidc` provider linked to the account. Those providers are sent `max_age=0` and must return an `auth_time` claim no earlier than the moment the user was sent to the provider and no later than the callback, each with 60 seconds of clock skew, or the attempt is refused. GitHub is not accepted for re-authentication: it has no way to ask for a fresh login and reports no login time. A GitHub-only account signs out and in again to reopen the privileged window, and should set a password to pass an OAuth client's `prompt=login`.

**CSP.** `form-action` carries each configured provider's issuer origin (`https://github.com` for `github`) on the pages that show its button, so no `[security].extra_form_action` entry is needed. A provider whose authorization endpoint is on another host than its `issuer` does need one, with that endpoint's origin.

**When a provider is down.** Forseti fetches the discovery document on first use and keeps it for an hour, and the key set for 10 minutes; an ID token signed with an unknown key triggers one early key refresh, at most once a minute. A failed refresh keeps serving the last copy and tries again after 60 seconds. Each request to a provider times out after 5 seconds. With nothing cached and the provider unreachable, the button leaves the user on the page with "Signing in with the provider did not work. Please try again." (message `9000002`); the same message covers a provider error, a refused code exchange and an invalid ID token on the way back, each with an `auth.login_failed` audit row.

**Audit.** `identity.created` and `auth.login` carry `method: oidc` and the provider id; `identity.oidc.linked` and `identity.oidc.unlinked` record settings changes. The provider callback has its own per-IP limit (60 per minute, 600 per hour). A sign-up through a provider with a provider-verified address also spends the `[auth].registration_*` per-IP and global buckets of `POST /self-service/registration`; over them nothing is created and the browser gets the plain `429`. A sign-in to an existing account is not counted there, and the email-needed path is counted when its address is submitted.

## Addresses that were never verified

An account counts as never verified until a code mailed to its address has been entered once (verification, recovery or an address change), unless it was created verified (a provider sign-up with a provider-verified address, a SAML just-in-time account). An address change does not reset that state. Four rules hang off it, so that someone who registered an address they do not own keeps nothing once the owner proves it:

- **Recovery by mailed code gives the address a new account.** Before the recovering user gets a session, Forseti revokes the account's sessions, deletes its password, TOTP, backup codes, passkeys, security keys, provider links and offline passphrase, and drops its outstanding codes and pending address changes. In the same transaction the old account goes inactive without an address and a new, verified account with a new id takes the address, so ID tokens carry a new `sub` (OIDC Core 5.7: a `sub` is never reassigned to another End-User). The new account starts without names, language or metadata. The old account is then deleted as an account deletion deletes it: its organization and team memberships, profile, POSIX rows and resource claims go, its OAuth sessions and grants end, at Hydra or in the built-in OAuth server, and clients that registered an account-deletion webhook are told. That deletion skips the sole-owner check, as claim-email does, so an organization only the old account owned is left without an owner; refusing the reset instead would let whoever registered the address block its owner by creating an organization. The user is signed in to the new account and sets a password on the recovery handoff page. The `password.recovered` audit row is the new account's and carries `unverified_reset: true`, `previous_identity_id` and the counts of what went; the deletion writes an `identity.reclaimed` row with `unverified_reset: true` and `replacement_identity_id`. If the deletion fails, the old account's OAuth sessions and grants still end and it stays as an inactive account without address, credentials or sessions until `unverified-prune` removes it; when it is the only owner of an organization with other members the prune refuses it, and `forseti delete-identity <id> --force` removes it. A recovery code an admin minted proves no mailbox and resets nothing.
- **A verification code entered without the account's session resets it the same way.** The browser that registered and is still signed in only gets the address verified. Any other browser (signed out, or signed in to another account) that enters the code triggers the reset above, so the address is verified on the new account, but gets no session: any browser may finish a verification flow, so signing it in would let someone mail a link that signs the clicker in to their own account. A signed-out browser lands on `/recovery`, where the owner asks for a recovery code and sets a password; a browser signed in to another account is sent on from there to its own home page. The verification's `return_to` is not followed and the `verification.completed` row is the new account's and carries `unverified_reset: true` and `previous_identity_id`. An OAuth authorization started in the registering browser is therefore not completed when the code is entered on another device, and the client asks the user to authorize again.
- **No second factor, WebAuthn key, provider link or resource claim before verification.** Enrolling TOTP, generating backup codes, adding a passkey or security key, linking a provider and linking a resource claim (start and callback, on both builds) are refused with "Account not active yet. Did you forget to verify your email address?" (message `4000010`). A password or passkey sign-in to an unverified address gets the same message, and the sign-in page links to `/verification` with the same `return_to`. That browser holds no session for the account, so entering the mailed code there verifies the address and resets the account, without following the `return_to`; the password is then set through recovery.
- **An email change stays pending until proven.** The account keeps its current address, verified mark and sign-in until the code mailed to the new address is entered, from a browser signed in to that account: a signed-out browser is sent to sign in first, an account with TOTP or a security key to its second factor, then back to the code page. A newer change request replaces the pending one. The audit rows are `profile.updated` with `address_change: requested`, then `verification.completed` with `address_change: applied`.

## SAML SSO

With `[saml]` configured and a license with the `saml` feature, `/sso/*` and `/admin/saml` work as on the Ory build; see [Enterprise SAML SSO](./commercial/saml.md). The session is issued directly: an AAL1 session with method `saml` and no `amr` claim in ID tokens, with no Kratos recovery link involved, so none of the Kratos `link` method setup applies. A disabled account, or one whose address was never verified, gets no session. `[saml].identity_schema_id` is not read. When the assertion names an existing account, the confirm step goes through the re-authentication page, with the account's password, a passkey or a linked `oidc` provider.
