# Native identity backend

For operators running the native build (`identity-native`), which needs no Kratos. It covers what differs from the Kratos build: building it, its required settings, sessions, WebAuthn, emailed codes, throttles, mail, flow hooks, upstream providers and SAML. Everything both builds share is in the [operator guide](./operator-guide.md); the Kratos build has its own guide, [Kratos identity backend](./operator-guide-kratos.md).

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

There is no Kratos container, no Kratos config file, no Kratos courier and no audit webhook. Forseti serves `/self-service/*` itself, sends verification, recovery and sign-in codes and [notice mail](#notice-mail) through `[email]`, and writes the flow audit rows (`identity.created`, `auth.login`, `password.changed`, `password.recovered`, `verification.completed`, `profile.updated`, `mfa.*`, `identity.oidc.linked`, `identity.oidc.unlinked`) directly, with the request's IP and user agent. A password change revokes the identity's other sessions and ends the OP sessions and grants of its other browsers in-process, as the `password.changed` webhook does on the Ory build. A grant whose login session had already ended, for example by signing out, stays through a password change until the user revokes the app at `/settings/authorized-apps` or its refresh tokens expire. A mailed recovery code ends every session, OP session and grant of the identity, that one included.

Upstream sign-in runs against the providers listed in `[[identity.oidc_providers]]` (see [Upstream sign-in providers](#upstream-sign-in-providers)), and Enterprise SAML SSO works as on the Ory build (see [SAML SSO](#saml-sso)).

Not available on the native build:

- Apple sign-in and any other provider that is neither OpenID Connect nor GitHub.
- Registration by emailed code (Kratos's `code` method on the registration flow), and an emailed code as the second factor (Kratos's `code.mfa_enabled`). Sign-in by emailed code is under [Emailed codes](#emailed-codes).
- `forseti-config`: there are no Kratos or Hydra files to lint or edit. `init --standalone` writes `config.toml` and `check --standalone` lints it.
- Moving existing Kratos identities over. The native build is for fresh installs.
- API-client flows (`/self-service/*/api`) and session tokens: the flows are browser flows, and a session is its cookie.
- Claims from UserInfo (Kratos's `claims_source: userinfo`): an `oidc` provider's claims come from its ID token.
- Identifier-first login (`selfservice.flows.login.style: identifier_first`) and registration login hints (`selfservice.flows.registration.login_hints`).
- Recovery and verification by link (Kratos's `link` method): the mail carries a code, and its link only fills the code in.
- `notify_unknown_recipients`: a recovery or verification request for an address without an account mails nothing.
- A session cookie that ends with the browser (`session.cookie.persistent: false`): the cookie always carries `Max-Age`.
- A choice of `required_aal`: an identity with a second factor always needs AAL2, as under Kratos's `highest_available`. TOTP and security keys count; a verified address does not (see [Emailed codes](#emailed-codes)).
- Kratos's public session API (`/sessions/whoami`, `/sessions` and `tokenize_as`): apps learn about the user through OAuth.
- Kratos's admin HTTP API (identities, sessions, courier messages, schemas): accounts are managed on `/admin` and with the `forseti` CLI.
- Custom identity schemas and traits: an account has an email address, a first and last name and a language.
- More than one address per account, phone numbers and SMS: one email address receives the codes and the notices. NIST SP 800-63B-4 asks for at least two recovery addresses (4.2.1.2) and two notification addresses (4.6).
- Provider options beyond the keys under [`[identity]` configuration](#identity-configuration), such as Kratos's Jsonnet mappers (`mapper_url`), `pkce`, `subject_source`, `requested_claims`, `additional_id_token_audiences`, `microsoft_tenant`, `auth_url` and `token_url`, `label` and `account_linking_mode`.
- The `require_verified_address` and `revoke_active_sessions` flow hooks: every sign-in already needs a verified address, and a password change or a mailed recovery code revokes sessions on its own. `web_hook` is available as [flow hooks](#flow-hooks).
- `response.parse` on a flow hook, and Kratos's `webhook_response_directives`: the fixed schema has no traits for a hook to rewrite, and Forseti refuses the key at boot.
- Kratos's HTTP mail delivery (`courier.delivery_strategy: http`, a request to any URL with a Jsonnet body): mail goes through the `[email]` provider. Template overrides are under [Mail templates](#mail-templates).
- A `return_to` on logout: signing out always lands on `/login`.

### Differs from the Kratos build

- Backup codes are shown once, when they are generated, and only an account with TOTP or a security key gets them. A set is ten codes of 24 characters; Kratos's is 12 codes of 8 (see [Sessions](#sessions)).
- Mailed verification, recovery, address-change and sign-in codes are 8 characters of Crockford base32; Kratos's are 6 digits.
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
- Entering a mailed recovery code ends every session of the identity, and its OAuth sessions and grants. On the Kratos build they end when the new password is set, through the `password.changed` webhook.
- A session signed in through SAML alone can't set a first password, change the email address, add a passkey or link a provider (see [SAML SSO](#saml-sso)). Kratos's settings allow all four.
- A TOTP, backup code set or security key disabled after 100 consecutive failures stays disabled through a mailed recovery, which enables a password disabled with it; without another working second factor, the way back is an admin (see [Consecutive failures](#consecutive-failures)).
- An admin can remove an account's only sign-in method, its password; the user sets a new one through recovery (see [Removing a password](#removing-a-password)). Kratos refuses to remove the last first factor.

## Configuration

`[kratos]` and `[audit].webhook_token` are not read. Two settings are required, and Forseti refuses to boot without them:

- `[security].cookie_secret`, as key material (below).
- `[email]` with `enabled = true`. A disabled mailer would mark every code as sent while nothing leaves the host, so new accounts could never verify.

`[brand].brand_primary`, when set, must be a hex colour (`#rgb`, `#rgba`, `#rrggbb` or `#rrggbbaa`, such as `#3057e1`) on the native build, which puts it into HTML mail; Forseti refuses to boot with any other value, where the Ory build ignores an invalid one. Unset, mail uses the theme preset's primary colour.

The native settings live under `[identity]`; see [`[identity]` configuration](#identity-configuration) below for the native keys and their defaults. `privileged_session_minutes` applies to both builds and is in the [operator guide](./operator-guide.md#identity-configuration).

### `[identity]` configuration

Keys only the native build reads. The Ory build parses and ignores them, and logs `[identity].<key> has no effect on this build` at boot for each one that differs from its default; the native build ignores `[kratos]` and `[audit].webhook_token` without a warning. A value of the wrong type, or an unknown key or value in an `[[identity.oidc_providers]]` or `[[identity.hooks]]` table, fails the load on either build. `unverified_ttl_days` and `privileged_session_minutes`, which both builds read, are in the [operator guide](./operator-guide.md#identity-configuration).

```toml
[identity]
session_lifespan_hours = 24
password_min_length = 15
password_breach_check = true
login_ip_rate_per_minute = 20
login_ip_rate_per_hour = 200
login_identifier_rate_per_15m = 10
registration_enabled = true
code_passwordless_enabled = false
# mail_template_dir = "/etc/forseti/mail"
# hook_header_allowlist = ["accept-language", "user-agent"]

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
- `code_passwordless_enabled`: native build only. Sign-in by a code mailed to a verified address, Kratos's `selfservice.methods.code.passwordless_enabled`. Default `false`. See [Emailed codes](#emailed-codes).
- `mail_template_dir`: native build only. A directory of mail template overrides; unset sends the built-in templates. See [Mail templates](#mail-templates).
- `hook_header_allowlist`: native build only. Request headers a [flow hook](#flow-hooks) gets in `ctx.request_headers`, matched ignoring case. Default Kratos's list: `accept`, `accept-encoding`, `accept-language`, `content-length`, `content-type`, `origin`, `priority`, `referer`, `sec-ch-ua`, `sec-ch-ua-mobile`, `sec-ch-ua-platform`, `sec-fetch-dest`, `sec-fetch-mode`, `sec-fetch-site`, `sec-fetch-user`, `true-client-ip`, `user-agent`. Adding `cookie` or `authorization` hands the browser's session cookie or credentials to the receiver.
- `hooks`: native build only. Flow webhooks, one `[[identity.hooks]]` table each; none by default. See [Flow hooks](#flow-hooks).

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

Besides codes, the native build mails a notice with no code and no sign-in link when an account changes: a password change, a TOTP, security key or backup code set added or removed (including an admin [second-factor reset](#second-factor-reset)), a passkey added or removed, a sign-in provider linked or unlinked at `/settings/linked-providers` or linked by [signing in to link](#upstream-sign-in-providers), a completed recovery (mailed or admin code), an address change, and a password disabled after 100 [consecutive failures](#consecutive-failures). The notice goes to the account's address at the time of the change; for an address change it goes to the old address, once the new one is confirmed. It goes out in the mail's language (see [Mail templates](#mail-templates)) and names the change, `[brand].name`, the time in UTC and `<[self].url>/recovery` for an owner who did not make the change, followed by `[brand].support_email` when it is set. The address-change notice, which goes to the old address while recovery mails the new one, names `[brand].support_email` instead, or the administrator of `[brand].name` when that is not set.

| Change | Subject in English |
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
| Password disabled after 100 failures | Your password was disabled |

A new backup code set that replaces an earlier one sends one "added" notice. Removing the last TOTP or security key also deletes the backup codes and sends one "removed" notice. The provider notices do not name the provider. Setting or clearing the [offline passphrase](./operator-guide-linux.md#offline-authentication) for Linux hosts sends no notice; it only writes the audit rows `posix.offline.secret_set` and `posix.offline.secret_cleared`. No notice goes to an address that is not verified, and none for a never-verified account reset by recovery, or an account deletion. A password set on the recovery handoff page sends no second notice after the recovery one. A notice is queued after the change is stored; when queueing fails, the change stands and the failure is logged at `warn`. Notices go through the same outbox as codes and are retried for 24 hours after they were queued, however many attempts that takes. A notice is abandoned after one try when the SMTP server answers `550`, `551` or `553` with an enhanced status for an unknown, moved or disabled mailbox: `5.1.1`, `5.1.2`, `5.1.3`, `5.1.6`, `5.1.10` or `5.2.1`. Everything else is retried: a refusal without one of these, such as a relay that denies the sender, a failed SMTP login, a full mailbox, a sending quota, and any error from an HTTP provider.

### Mail templates

Code and notice mail goes out as HTML plus text, in the identity's `preferred_language`, else the language of the page that queued it (a provider sign-up's address check, or an account without a language), else English. Mail an admin action queues (a second-factor reset, a removed password) uses the identity's language or English. The languages are the UI's ten: `en`, `de`, `fr`, `es`, `it`, `pt`, `ru`, `th`, `ar`, `zh`; any other renders in English. The built-in templates take their strings from `locales/<lang>/mail.ftl`. The HTML part carries `dir="rtl"` for Arabic, `<bdi>` around codes and links, and the brand name or `[brand].logo_url`, in `[brand].brand_primary` (see [Configuration](#configuration) for the hex rule). The built-in text parts put the code alone on the first line.

`[identity].mail_template_dir` overrides them, in Kratos's per-template layout but with [minijinja](https://docs.rs/minijinja) (Jinja syntax) instead of Go templates:

```
<mail_template_dir>/
  login_code/
    email.subject.j2
    email.body.txt.j2
    email.body.html.j2
    de/
      email.subject.j2
      email.body.txt.j2
```

For each kind and language, Forseti uses `<kind>/<lang>/` if it holds templates, else `<kind>/`, else the built-in. A level needs `email.subject.j2` and `email.body.txt.j2`; `email.body.html.j2` is optional, and a level without it sends text only, even when a lower level has HTML. In the example, German sign-in codes go out as text only and every other language as the `login_code/` HTML and text.

The kinds are `verification_code`, `recovery_code`, `login_code` and one per [notice](#notice-mail): `password_changed`, `second_factor_added`, `second_factor_removed`, `passkey_added`, `passkey_removed`, `recovery_completed`, `address_changed`, `provider_linked`, `provider_unlinked`, `password_disabled`.

| Kind | Variables |
|---|---|
| every kind | `lang` (the language code), `dir` (`ltr` or `rtl`), `site_name` (`[brand].name`, "Forseti" when empty), `support_email` and `logo_url` (from `[brand]`, unset when not configured), `brand_primary` |
| `verification_code` | `code`, `link` (the verification page with the code filled in) |
| `recovery_code`, `login_code` | `code` |
| notices | `changed_at` (`YYYY-MM-DD HH:MM`, UTC), `recovery_url` (`<[self].url>/recovery`) |

`t(key, name=value, ...)` returns the `mail.ftl` string `key` in the mail's language with its arguments; in an HTML template the arguments are escaped. HTML templates escape every value; text templates don't. The subject is trimmed and control characters in it become spaces. Overrides can extend `builtin/layout.html.j2` and include `builtin/notice_closing.txt.j2` or `builtin/notice_closing.html.j2`, as the built-in templates do.

Everything is compiled at boot, and every kind is rendered once in every language, with and without `support_email` and `logo_url`. Forseti refuses to boot with `config error: [identity].mail_template_dir: ...` when the directory or a file can't be read, a subdirectory is not a kind or a kind's subdirectory not one of the ten languages, a level holds any of the three files but not both subject and text, a template doesn't parse, or one fails to render: an unknown variable (undefined values are errors) or a `t` key missing from a language's `mail.ftl`.

## Sessions

| Property | Value |
|---|---|
| Cookie | `forseti_session`, or `__Host-forseti_session` when `[self].url` is https; `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` on https, no `Domain` |
| Lifespan | `[identity].session_lifespan_hours` (default 24), absolute, not extended by use. An AAL1 session counts it from the last sign-in or re-authentication; an AAL2 session from the step-up that raised it to AAL2, and nothing after that (re-authentication, enrolling a second factor) moves its end. The cookie's `Max-Age` is what's left of it |
| Privileged window | `[identity].privileged_session_minutes` (default 15). Changing the email address, password, TOTP or backup codes, adding or removing a passkey or security key, or linking or unlinking a provider, after it lapses sends the browser to a re-authentication first, with the password, a passkey or a linked `oidc` provider; a name change does not need it. A re-authentication reopens the window; on an AAL2 session it leaves the session's end where it was (NIST SP 800-63B-4 2.2.3) |
| Current password | A password change on an account that has a password also asks for the current password (ASVS 5.0 6.2.3), inside the privileged window. A missing or wrong one answers as a wrong password at re-authentication does (message `4000006`, on the field) and counts against the same per-address limit and [consecutive-failure](#consecutive-failures) count; the audit row is `password.changed`, marked failed, with the reason. An account without a password sets its first one without it, and so does the recovery handoff page until a password is saved on it. The Ory build does not ask for it |
| Second factor | An identity with TOTP or a security key gets AAL2 only after a TOTP code, a security key or a backup code; a mailed code never counts (see [Emailed codes](#emailed-codes)). Until then pages that need a session send it to the step-up. A passkey sign-in is AAL1 and does not replace it. Stepping up, and a re-authentication, move the session to a new token; the session id stays. A backup code set is ten single-use codes of 24 characters (120 bits), shown as six groups of four; case, spaces and dashes are ignored when one is entered |

The session token is 32 random bytes; the database keeps its SHA-256 hash. Each session records its AAL, the methods used with their times, and the client IP (resolved through `[proxy]`) and user agent seen at sign-in. Revoking a session at `/settings/sessions` or `/admin/sessions` takes effect on the next request. Disabling an identity at `/admin/identities/{id}` revokes its sessions in the same step, and enabling it again restores none of them.

Three changes revoke sessions in the same database transaction as the change itself:

- A password change revokes every other session of the identity; the browser that made the change stays signed in.
- Entering a mailed recovery code revokes every session of the identity before the recovering browser gets its own. The identity's OAuth sessions and all its grants end too, also those of apps signed out earlier and also when a flow hook then stops the recovery. A recovery that stops there, or gets no session, writes `password.recovered` marked failed. A recovery code an admin minted ends none of them.
- Removing the last second factor (TOTP or the last security key at `/settings/2fa`, or a [second-factor reset](#second-factor-reset)) revokes the identity's AAL1 sessions, the ones waiting at the step-up. AAL2 sessions, including the one that removed the factor, stay. Removing a passkey, or a factor while another one remains, revokes nothing.

A recovery, by mailed or admin code, also ends the session the recovering browser held, whichever identity it belonged to, before the browser gets the new one (ASVS 5.0 7.2.4). A SAML sign-in ends the session the browser held once the new one exists.

A password sign-in that checked the password before a password change or a mailed recovery code committed gets no session; it answers like a wrong password, with audit reason `stale`. A mailed recovery does not change the password: the old one keeps working, on a new sign-in attempt, until a new password is set. A mailed recovery and a password change also drop the identity's unused recovery and sign-in codes, on every flow; its verification codes stay.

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
- Passkeys work on a phone or a USB key whether or not the computer has a built-in authenticator. The buttons are disabled only in a browser without WebAuthn support.
- There is no cap on the number of keys per account; changes are limited to 10 per 15 minutes.
- A signature counter that does not advance is refused as a replay or a cloned key (`auth.login_failed`, reason `counter`). Authenticators that keep no counter (most synced passkeys) always report 0 and are accepted.

**Audit.** `mfa.webauthn.added` and `mfa.webauthn.removed` carry `kind` (`passkey` or `webauthn`). A passkey sign-in writes `auth.login` with method `passkey`; a refused one writes `auth.login_failed` with method `passkey` or `webauthn` and a reason (`invalid_credentials`, `throttled`, `disabled`, `counter`, `address_not_verified`). No row carries key material.

## Emailed codes

`[identity].code_passwordless_enabled` turns on Kratos's `code` method for sign-in, off by default. Registration by code is not available.

The sign-in page gets a "Send sign in code" button under the password. Every address typed there gets the same answer, the code-entry page; a code is mailed only when the address belongs to an active identity whose address is verified. The `login_code` mail carries the code and no link, so a mail scanner that follows links can't sign anyone in. A matching code signs in at AAL1 with method `code`, and an identity with a second factor then steps up as after a password. An identity whose password was disabled after 100 failures can still sign in by code, as it can recover.

A mailed code is never a second factor. Kratos's `code.mfa_enabled` makes it one; the native build doesn't, because NIST SP 800-63B-4 §3.1.3.1 rules out email as an out-of-band authenticator. That section also rules out sign-in by emailed code; Forseti offers it anyway, as a deliberate deviation, when `code_passwordless_enabled` is on. A password sign-in of an identity without TOTP or a security key stays at AAL1 and is never sent to the step-up, and the step-up page offers no code and refuses `method=code` (message `4010002`). `[identity]` refuses unknown keys: a config that sets `code_mfa_enabled` fails at boot until the key is removed.

Codes are the 8-character codes verification and recovery use, with 5 guesses each. A code lives 15 minutes at most and never longer than the page it was requested on: a sign-in page expires 10 minutes after it was opened, so a sign-in code works for what is left of that. Requests count against the per-address mail limit (5 per hour, shared with verification and recovery) and the sign-in form's per-IP buckets; wrong codes count against the code's guesses and the per-address guess limit (15 per hour) only, not the second-factor limit or the [consecutive-failure](#consecutive-failures) count. A mailed recovery or a password change ends an unused sign-in code early. See [Throttles](#throttles).

`amr`: a sign-in code gives `otp`. On the Ory build, a code Kratos reports at AAL2 gives `otp` and `mfa`, so a `force_mfa` Linux host accepts it.

## Throttles

Per-IP limits answer with a plain `429` and `Retry-After`; per-address and per-account limits answer on the form with "Too many sign-in attempts right now" (message `9000001`), except the code-guess limit, which answers like a wrong code. All counters live in the Forseti process, so several instances each allow their own share.

Each per-address and per-account limit tracks at most 100,000 addresses or accounts; expired attempts are dropped once a minute. When a limit is full, a new address or account takes the place of one of the 8 earliest tracked that is still under its limit. One at its limit is never dropped, so when those 8 are all at their limit the new attempt is refused as throttled. A limit of 1 per window makes every tracked address or account unevictable, and a full limit then refuses every new one until attempts expire.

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
| Codes mailed per address, verification, recovery and sign-in together | 5 per hour |
| Guesses per code | 5; a code lives 15 minutes at most |
| Code guesses per address, across every code mailed to it (verification, recovery, address change, provider sign-up and sign-in) | 15 per hour; a refused guess gets the wrong-code answer |
| Settings submits per client IP | 30 per minute, 300 per hour |
| Email address, password, passkey and security-key changes per account | 10 per 15 minutes, shared |

The per-address password limit is the lockout trade-off: anyone who knows an address can spend its attempts and keep its owner out of password sign-in for 15 minutes, whether or not they know the password. Raising `login_identifier_rate_per_15m` loosens that and gives a password guesser more room; `0` turns it off and leaves only the per-IP buckets.

The per-address code-guess limit has the same property: anyone who can start a verification, recovery, provider sign-up or, with `code_passwordless_enabled`, sign-in-by-code flow for an address can spend its guesses, and the owner's mailed codes for that address fail until guesses fall out of the one-hour window. Someone who keeps spending them keeps the address locked; an admin recovery code is not counted against this limit and still works.

### Consecutive failures

The database also counts consecutive failed attempts per account and authenticator: password (sign-in, re-authentication and the current password at a password change), TOTP, backup codes, and WebAuthn (security keys and passkey re-authentication). These counts are shared by every instance.

- From the 10th failure in a row each further attempt waits: 1 minute, doubling to at most 1 hour. At the 100th the authenticator is disabled.
- When TOTP, backup codes or a security key reach the 100th failure on a session where the password was used (sign-in or re-authentication), the password is disabled in the same step (NIST SP 800-63B-4 3.2.2); its own count stays as it is. A session that used only a passkey, a provider or SAML leaves the password alone. A 100th attempt that turns out correct, or is taken back, enables the password again, unless it was already disabled on its own. A password attempt that was still being checked meanwhile leaves the password disabled. A wrong 100th attempt that disables the password, on its own or with a second factor, mails a `password_disabled` [notice](#notice-mail) that tells the owner to recover the account; a correct one, a disable of a second factor alone, and attempts refused after it send none. After that, a mailed recovery, an admin recovery code or an admin removing the password enables it again; a second-factor reset does not.
- An attempt is counted as it starts, so parallel attempts cannot get past a wait. A successful attempt resets the count, and one that never gets checked (hashing at capacity, an error) is taken back.
- An attempt refused while waiting or disabled is not counted, and refused even with the right password or code.
- An attempt with an authenticator the account does not have is not counted. Setting a password, enrolling or removing TOTP, generating or deleting backup codes, and adding or removing a passkey or security key start that authenticator's count afresh.
- A refused password attempt runs the same Argon2 verify as a wrong password and gets the same answer (message `4000006`), so it does not tell whether the account exists. A refused second factor or passkey re-authentication answers with message `9000001` while waiting and `9000003` ("This sign-in method is disabled after too many failed attempts...") once disabled.
- The audit row is `auth.login_failed`, or `password.changed` marked failed for the current password at a password change, with reason `throttled` (waiting) or `disabled`.
- Addresses without an account are not counted here, only by the per-address limit above. A passkey sign-in is not counted either: its assertion names an account only once the signature verifies.

A recovery by mailed code clears the password count only; that is the way back from a disabled password, also one disabled together with a second factor. A disabled TOTP, backup code set or WebAuthn count stays disabled through it (NIST SP 800-63B-4 3.2.2): the user signs in with another second factor of the account, or an admin issues an [admin recovery code](#admin-recovery-codes), which clears every count of the identity, or runs a [second-factor reset](#second-factor-reset), which clears the TOTP, backup-code and WebAuthn counts. Anyone who knows an address can run its password count to 100 and keep password sign-in disabled until the owner recovers; passkeys and provider sign-in keep working meanwhile.

## Flow hooks

`[[identity.hooks]]` is Kratos's `web_hook` hook: an HTTP call when a self-service flow completes (`after`) or is created (`before`), either queued and delivered later (async) or made while the request waits (blocking), in which case it can stop the flow. Every hook is checked at boot, and hooks run in config order. The Ory build parses the tables, ignores them and logs `[identity].hooks has no effect on this build`; Kratos's own hooks live in its config.

```toml
[[identity.hooks]]
flow = "registration"
methods = ["password", "passkey", "oidc"]
url = "https://crm.example.com/hooks/signup"
method = "POST"
headers = { "X-Source" = "forseti" }
body = "file:///etc/forseti/hooks/signup.jsonnet"
response = { ignore = true }
auth = { type = "api_key", config = { name = "X-Api-Key", value_env = "FORSETI_CRM_HOOK_KEY", in = "header" } }

[[identity.hooks]]
flow = "registration"
url = "http://10.0.0.5:8080/allow-signup"
method = "POST"
can_interrupt = true
auth = { type = "basic_auth", config = { user = "forseti", password_env = "FORSETI_SIGNUP_CHECK_PASSWORD" } }
```

`/etc/forseti/hooks/signup.jsonnet`:

```jsonnet
function(ctx)
  if std.endsWith(ctx.identity.traits.email, '@example.com') then error 'cancel'
  else {
    identity_id: ctx.identity.id,
    email: ctx.identity.traits.email,
    language: if std.objectHas(ctx.identity.traits, 'preferred_language')
      then ctx.identity.traits.preferred_language else null,
  }
```

| Key | Type and default | Meaning |
|---|---|---|
| `flow` | string, required | `registration`, `login`, `settings`, `recovery` or `verification` |
| `when` | `"after"` (default) or `"before"` | `after` fires on completion, `before` when the flow is created (see [`before` hooks](#before-hooks)) |
| `methods` | list of strings, default `[]` | `after` only. The methods the hook fires on, from the flow's list under [When hooks fire](#when-hooks-fire); empty fires on every method |
| `url` | string, required | `http` or `https` with a host. Private and loopback addresses are allowed: hook URLs are operator config |
| `method` | string, required | Any HTTP method, sent uppercase |
| `headers` | table of strings, default none | Static request headers |
| `body` | string, default none | A Jsonnet template as `file://<path>` or `base64://<standard base64>`, read at boot, so a changed file takes a restart. Without one, the ctx itself is sent as JSON |
| `auth` | table, default none | `{ type = "basic_auth", config = { user, password } }` sends `Authorization: Basic`; `{ type = "api_key", config = { name, value, in } }` sends `name: value` as a header (`in = "header"`) or `name=value` in the `Cookie` header (`in = "cookie"`). Give `password` or `value` inline, or as `password_env` or `value_env`, the name of an environment variable read once at boot. Auth headers are never stored and replace a static header of the same name; an API key cookie is appended to a static `Cookie` header |
| `response.ignore` | bool, default `false` | `true` makes the hook async |
| `response.parse` | bool | Refused at boot |
| `can_interrupt` | bool, default `false` | A blocking hook may stop the flow with messages |

Forseti refuses to boot with `config error: identity.hooks[<n>]: ...` for:

- `response.parse`; `can_interrupt` with `response.ignore`; a `before` hook with `methods` or `response.ignore`;
- a method in `methods` that is not one of the flow's;
- a `url` that isn't `http` or `https` with a host, or a `method` that isn't an HTTP method;
- a header name or value that isn't valid HTTP;
- an `auth` secret given both inline and as `_env`, or neither, an empty one, or an `_env` naming an unset or empty variable; a `basic_auth` user with a colon or control characters, or a password with control characters; an `api_key` name that isn't a valid header name, or a value that isn't a valid header value (`in = "header"`) or cookie value (`in = "cookie"`);
- a `body` that doesn't start with `file://` or `base64://`, can't be read, isn't valid base64 or UTF-8, is empty, or fails on a sample ctx (see [Jsonnet bodies](#jsonnet-bodies));
- a second hook with the same `flow`, `when`, `url`, `method` (ignoring case) and `methods` (in any order) as an earlier one. One endpoint can take a hook per `methods` filter.

A table with an unknown key, an unknown `flow`, `when`, `auth` type or `in` value, or no `flow`, `url` or `method`, fails the load on either build.

### The ctx

The body template gets `ctx`, shaped like Kratos's. An `after` login hook sees:

```json
{
  "flow": {
    "id": "6f1c...",
    "type": "browser",
    "issued_at": "2026-12-19T09:14:02.123456+00:00",
    "expires_at": "2026-12-19T09:24:02.123456+00:00",
    "request_url": "https://id.example.com/self-service/login/browser?return_to=..."
  },
  "request_headers": { "Accept-Language": ["de"], "User-Agent": ["Mozilla/5.0 ..."] },
  "request_method": "POST",
  "request_url": "https://id.example.com/self-service/login?flow=6f1c...",
  "identity": {
    "id": "0b7e...",
    "state": "active",
    "state_changed_at": "...",
    "traits": { "email": "ada@example.com", "name": { "first": "Ada", "last": "Lovelace" }, "preferred_language": "de" },
    "verifiable_addresses": [
      { "value": "ada@example.com", "verified": true, "via": "email", "status": "completed", "verified_at": "...", "created_at": "...", "updated_at": "..." }
    ],
    "metadata_public": null,
    "created_at": "...",
    "updated_at": "..."
  },
  "session": {
    "id": "9a2d...",
    "authenticator_assurance_level": "aal1",
    "authentication_methods": [{ "method": "password", "aal": "aal1", "completed_at": "..." }]
  }
}
```

- `request_url` is `[self].url` plus the path and query of the request that fired the hook; `flow.request_url` is the URL the flow was created from. Both lose any `code` query parameter. `request_headers` holds the headers on `hook_header_allowlist`, names in Go's canonical form, each with a list of values.
- `traits.name` and its keys, and `preferred_language`, are absent when not set. An `oidc` entry in `authentication_methods` carries `provider`.
- `session` is there for login and settings only. A login hook sees the session as it will be stored, at AAL2 with the new method for a step-up; a settings hook sees the session making the change.
- Registration: a `can_interrupt` hook runs before the account exists and sees `00000000-0000-0000-0000-000000000000` as `identity.id`, as in Kratos; the others see the stored identity.
- Settings: a profile save shows the new names and the current address; a requested address change isn't in it until it's verified.
- Recovery: after a never-verified account is reset, the identity is the new account.
- SAML: `flow.id` is the SSO round trip's state value, and both URLs are the callback URL.
- A `before` hook gets `flow`, `request_headers`, `request_method` and `request_url` only, for the flow about to be created.
- Never included: admin metadata, credentials, cookies (Kratos's `request_cookies`) and the `code` query parameter.

### When hooks fire

| `flow` | `methods` | Fires when | Can a blocking hook stop it? | What stands when one refuses or fails |
|---|---|---|---|---|
| `registration` | `password`, `passkey`, `oidc`, `saml` | A password or passkey sign-up, a provider sign-up (also from a sign-in page, and after the address check), a SAML just-in-time account | `can_interrupt` hooks run before the account is created and can stop it. The others run after the account and its verification mail, before the session | Before creation: nothing. After: the account and its mail; no session |
| `login` | `password`, `passkey`, `oidc`, `saml`, `code`; at the step-up `totp`, `lookup_secret`, `webauthn` | A credential check passes, before the session is stored or raised. A step-up fires again with the second factor | Yes | No session, or the session stays at AAL1. The credential stays spent (TOTP step, backup code, mailed code), and a correct password's failure count is cleared |
| `settings` | `profile`, `password`, `totp`, `lookup_secret`, `webauthn`, `passkey`, `oidc` | Saving names or requesting an address change, a password change, enrolling or removing TOTP, confirming or removing a backup code set, adding or removing a security key or passkey, linking or unlinking a provider | `can_interrupt` hooks run before the change and can veto it. The others run after the change and its notice | Vetoed: nothing. After: the change, its notice, audit row and any new cookie |
| `recovery` | `code` | A mailed or admin recovery code is accepted, before the session | Yes, the session | The spent code, the verified address, the revoked sessions and a never-verified reset. No session, no recovery notice |
| `verification` | `code` | A code verifies an address: after sign-up, an address change, or the reset of a never-verified account | No | The verified address; the hook replaces only the answer |

Hooks run after the credential or code check, so a hook isn't called for a wrong password. A settings hook runs before Forseti checks that a key or provider link to remove exists, so it can fire for a change that then stores nothing. A provider sign-in on a registration page fires login hooks, and a sign-in that links a provider fires the login hooks of the method used, not settings ones. SAML refusals show on the error page, as `before` refusals do (below); `/sso/callback` has no Forseti rate limit in front of its hooks.

Nothing fires for: re-authentication (`/login?refresh=true`) by any method; admin and CLI actions, including admin recovery codes being minted, second-factor resets and password removal; account deletion; showing a new backup code set before it's confirmed; requesting a code, including the dashboard's verify button (a code fires hooks when it's entered); opening the mailed verification link, which only fills the code in.

### Blocking hooks

A blocking hook (`response.ignore = false`, the default) is called while the request waits, with no database connection held:

- Up to 3 attempts of 30 seconds each (3 seconds to connect), with a wait of 1 second, then 2, in between. A 429 or 503 with `Retry-After` (seconds or an HTTP date) waits that long instead, capped at 30 seconds.
- Retried: connection errors and timeouts, 429, and every 5xx except 501. A 2xx passes, and its body is ignored. Redirects are not followed, so a 3xx is a failure. No proxy from the environment is used.
- Every request carries `Content-Type: application/json`, replacing a configured one, `Ory-Webhook-Trigger-Id` (the same on every attempt) and `Ory-Webhook-Request-Id` (new per attempt). The body goes out with every method but `TRACE`.
- Worst case, one hook call takes about 150 seconds (three 30-second attempts and two capped waits) plus up to 5 seconds waiting for an evaluation slot and evaluating the body template. The blocking `after` hooks of one point run one after another within 20 seconds in total; past that the request is answered as for a failed hook. Registration and a settings change run the `can_interrupt` hooks before the write and the others after it, with 10 seconds for each group. The `before` hooks of a flow share the 20 seconds, counted from the start of the request that creates it, so the hooks of a recovery and those of the settings flow it hands over to share them too. So do the hooks of a SAML sign-in; when it creates the account, the `can_interrupt` `registration` hooks get 10 seconds before the account is stored and the other hooks 10 seconds after it.

**Interrupts.** With `can_interrupt`, a final 4xx other than 429, or a 501, whose body carries Kratos's messages stops the flow:

```json
{
  "messages": [
    {
      "instance_ptr": "#/traits/email",
      "messages": [{ "id": 4000001, "text": "Sign-up is closed for this domain.", "type": "error" }]
    }
  ]
}
```

The flow page shows each message under the field `instance_ptr` names (`#/traits/email` on registration, `#/identifier` on sign-in), or at the top of the form for `#/`, an empty pointer or a field the page doesn't show. Texts are shown as sent, not translated; the `id` is dropped, and `type` `error` shows as an error, anything else as information. Up to 64 KiB of the body is read. A 4xx or 501 without messages, or one from a hook without `can_interrupt`, is a failure.

**Failures.** Any other final answer, retries running out, or a body template that fails, times out or gets no evaluation slot within 5 seconds, ends the request on the error page with `webhook_request_failed` ("A third-party upstream service responded improperly. Please try again later."); the reason is logged at `warn`. A template that raises `error "cancel"` skips the call and the flow goes on. The first hook that interrupts or fails stops the rest.

### Async hooks

An async hook (`response.ignore = true`) renders its body during the request and is queued in the webhook outbox, the table that carries account-deletion webhooks, once the flow's writes are stored. A completion a blocking hook stopped queues nothing. The webhook worker delivers it on the `[webhook]` schedule (see the [operator guide](./operator-guide-configuration.md#webhook)): 10 seconds per attempt, any non-2xx or error retried with exponential backoff up to `backoff_cap_seconds`, dead-lettered after `max_attempts` (12) or `max_age_hours` (72). It sends the same headers as a blocking call, with the static and auth headers looked up from the hook's current config at each send. Dead letters show on `/admin/webhooks` with Requeue and Discard, for admins without an org scope only; an org-scoped admin neither sees nor counts them.

- A queued row keeps the URL, method and body it was queued with. Changing a hook's `flow`, `when`, `url`, `method` or `methods`, or removing it, dead-letters its queued rows at their next attempt ("hook is no longer configured"); changed `auth` or `headers` apply to them, a changed body doesn't.
- A crash between the flow's commit and the enqueue loses the hook. A failed enqueue (a database error, a template error, no evaluation slot within 5 seconds) is logged at `warn` and the hook is lost; the flow carries on.

### `before` hooks

A `before` hook runs when a flow is created: a login flow (also for re-authentication and the step-up page), registration, recovery, verification and settings, plus the settings flow behind the recovery password page, the login flow of a sign-in to link, and the registration flow a provider sign-up opens to ask for an address. It doesn't run for verification flows Forseti opens itself (after a sign-up, an address change or a provider sign-up's address check), for admin recovery code flows, for a flow request that only redirects, for a provider sign-up started from the sign-in page (no registration flow is created there), or for SAML.

It's always blocking, takes no `methods`, and gets the `before` ctx: no identity, no session. A pass creates the flow. An interrupt (with `can_interrupt`) creates no flow and renders the error page with HTTP 403 and the messages' texts; a failure renders it with HTTP 502 and `webhook_request_failed`. On the recovery password page, a refusal keeps the recovery session and shows the refusal each time the page is opened.

A `before` hook runs on an unauthenticated page load: anyone who opens the sign-in page makes the call, and a slow receiver holds that page for up to 20 seconds. The per-IP flow-start limits bound it (60 per minute, 600 per hour; registration uses the `[auth].registration_*` values), see [Throttles](#throttles).

### Jsonnet bodies

- Each call parses and evaluates the template again, with `ctx` as the top-level argument (`function(ctx) ...`, how Kratos calls templates) and as `std.extVar("ctx")`. The result is sent as JSON.
- `error "cancel"`, exactly, skips the call. Any other error fails the hook.
- `import` and `importstr` are refused. `std.parseJson` parses JSON only, up to 128 levels deep.
- Limits: 200 stack frames, 256 KiB (262144 bytes) of output, 5 seconds of wall clock, 16 evaluations at once in the process. An evaluation past 5 seconds is abandoned but keeps running until it ends, holding its slot; with all 16 slots taken, a call waits for one, and waiting and evaluation share the 5 seconds.
- The frame limit counts function calls. A template that builds very deep nesting without function calls can exhaust the native stack and stop the server, so keep templates simple.
- At boot each template is evaluated against a sample ctx for its `flow` and `when`: reading `ctx.session` in a registration, recovery or verification hook, or `ctx.identity` in a `before` hook, fails the boot. The sample identity has every trait set, so read `name` and `preferred_language` through `std.objectHas`, or a user without them fails the hook.

### Porting from Kratos

The keys and the ctx follow Kratos v26.2.0. What differs:

- `response.parse` is refused; there are no `webhook_response_directives`, `require_verified_address` or `revoke_active_sessions` hooks.
- No hooks fire on re-authentication.
- `Retry-After` is capped at 30 seconds, every connection error is retried, redirects are not followed, and `Content-Type: application/json` replaces a configured one.
- The ctx has no `request_cookies`, and the `code` query parameter is stripped from both URLs.
- Interrupt message ids are dropped and the text shown as sent; an interrupt body without messages is a failure, where Kratos interrupts with nothing to show. A failure always shows `webhook_request_failed`.
- Async hooks are queued only after the flow's writes commit and are delivered on the webhook outbox's schedule. A registration hook without `can_interrupt` that fails leaves the account in place without a session.
- `before` hooks don't fire for a provider sign-up from the sign-in page or for SAML, and their refusals render the error page (403 or 502) instead of a redirect.
- Body templates are evaluated at boot against a sample ctx.

## Background workers and `/readyz`

Two workers run next to the webhook worker and stop with it on shutdown:

- **Mail**: drains `identity_mail_outbox` every 5 seconds and right after a code is queued, up to 32 rows per pass. A failed send is retried after 10 seconds, doubling to at most 5 minutes; a code's row is abandoned after 10 attempts, or unsent once the code (15 minutes) has expired; a [notice](#notice-mail) is abandoned when an attempt fails 24 hours or more after it was queued, or after one try when the server says the mailbox doesn't exist or is disabled. A sent or abandoned row keeps no payload. `/readyz` reports `ready (degraded: mail worker stale, ...)` when the worker has been silent for more than 20 seconds.
- **Maintenance**: a minute after boot and then hourly, deletes sessions that expired more than 30 days ago (a revoked one also goes by its expiry), flows expired more than a day ago (their codes go with them), and sent or abandoned mail rows queued more than 30 days ago.

`/admin/status` shows the backend as "Identity (built in, alive)" and "Identity (built in, ready)" (ready runs a database query), the courier queue counts from the outbox (queued and abandoned rows), and no Kratos webhook cards. The build row labelled "Kratos" shows `native <version>`.

## Tables

The native backend owns nine tables in Forseti's database: `identities`, `identity_credentials` (password, TOTP and backup codes per identity), `identity_webauthn_keys` (passkeys and security keys: credential id, public key, signature counter, name and date), `identity_oidc_links` (provider links: provider id, provider subject and link date; no upstream tokens), `identity_auth_failures` ([consecutive failures](#consecutive-failures) per authenticator), `identity_sessions`, `identity_flows`, `identity_codes` and `identity_mail_outbox`. The migrations create them on both builds, so the schema does not depend on the build; they stay empty on the Ory build. Deleting an identity removes its credentials, WebAuthn keys, provider links, failure counts, sessions, codes, mail rows and the flows tied to it. Back them up with the rest of Forseti's database (see [Backups](./operator-guide.md#backups)).

## Admin recovery codes

On `/admin/identities/{id}`, an admin can mint a recovery code (`POST /admin/identities/{id}/recovery`). On the native build this creates a recovery flow that no browser holds yet and an 8-character code for it; nothing is mailed, and the identity's earlier recovery codes stop working. A disabled identity gets no code: enable it first. The admin hands over the link (`<self>/self-service/recovery?flow=<id>`) and the code out of band. Opening the link takes nothing, so a chat preview or mail scanner that fetches it leaves it usable, and the page shows no account data. The first browser to submit on the page takes the flow; any other browser gets the expired-flow page. Asking for a mailed code on that page replaces the admin code, and the recovery is then a mailed one. Entering the code (5 guesses, 15 minutes; the per-address code-guess limit does not apply) signs the user in at AAL1 and opens the password page within the privileged window. An identity with a second factor still steps up before settings open, with TOTP, a security key or a backup code, so a recovery code does not get a user past a lost authenticator without backup codes. That case needs a second-factor reset (below). Entering the code clears every [consecutive-failure](#consecutive-failures) count of the identity, so a second factor disabled after 100 failures works again; a mailed recovery code clears only the password count.

## Second-factor reset

A user who lost their authenticator and their backup codes cannot pass the step-up, and a recovery code does not help. On `/admin/identities/{id}`, "Reset 2FA" shows for an identity with TOTP or a security key. After a confirm page it deletes the identity's TOTP secret, security keys and backup codes, clears their [consecutive-failure](#consecutive-failures) counts and revokes the identity's AAL1 sessions; passkeys, the password and AAL2 sessions stay. A user whose second factor was disabled after 100 failures enrols a new one after the reset. The audit row is `admin.identity.second_factors_reset` (critical) with the kinds removed and the number of security keys; a reset that fails writes the same row marked failed, with the error. On the Kratos build the same button ends every session of the identity instead (see [Break-glass and recovery](./operator-guide-kratos.md#break-glass-and-recovery)).

A session that was waiting at the step-up is revoked rather than becoming a full session. Whoever knows the password can still sign in afterwards and enrol a factor of their own, so check who is asking before you reset. An admin can reset their own second factors; `/admin` stays open for that AAL2 session and needs a newly enrolled factor after the next sign-in.

## Removing a password

When a password is known or suspected to be compromised, "Remove password" on `/admin/identities/{id}` takes it away. It shows for an identity with a password. After a confirm page, one transaction deletes the password, clears its [consecutive-failure](#consecutive-failures) count and revokes every session of the identity, AAL2 ones included; a password sign-in that verified the old hash and hadn't finished yet gets no session. Forseti then ends the identity's OAuth sessions, which sends the apps their back-channel logout, and revokes their grants. When some of those could not be ended the flash says so and the audit row carries `op_sessions_revoked: false`. The identity's address gets the password-changed notice when it is verified. Passkeys, provider links and second factors stay. The password may be the account's only sign-in method: the user then sets a new one through mailed recovery, or an admin hands over a recovery code (see [Admin recovery codes](#admin-recovery-codes)). The audit row is `admin.identity.password_removed` (critical) with `removed: ["password"]`; a removal that fails writes the same row marked failed, with the error. An identity without a password gets a flash and no audit row. On the Kratos build Kratos refuses to remove the last sign-in method (see [Break-glass and recovery](./operator-guide-kratos.md#break-glass-and-recovery)).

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

**Sign in to link.** A provider sign-in whose verified address belongs to an existing account does not sign in to that account. When the account is active and its address verified, the user lands on the sign-in page with the address filled in and "<address> already has an account. Sign in to it below to link <provider>, and you can use either to sign in from then on." (message `1010016`), shown until that sign-in ends. A first factor for that account (a password, a passkey, a linked provider, a mailed recovery code or a re-authentication; SAML alone doesn't count) completed after the provider sign-in and within 15 minutes, plus the second factor where the account has one, links the provider account, sends the "provider linked" notice and writes `identity.oidc.linked`. Nothing is linked when the browser signs in to another account, keeps a session from before the provider sign-in (a second-factor step-up on that session alone does not count), or the account's address changed or became unverified in between; the user sees "Provider not linked" and a failed `identity.oidc.linked` row records the reason. An account disabled in between has no session left and is sent to sign in, and nothing is linked. A provider account already linked to another account, or an account that already links that provider under another provider account, gets its own message. The pending link is a signed `forseti_provider_link` cookie, named `__Host-forseti_provider_link` when `[self].url` is https (`Path=/`, 15 minutes), holding the provider, the provider's subject and the address. An inactive account, or one whose address is not verified, gets the registration page with the "account exists" message instead, and so does an address typed on the email-needed screen; that user signs in with what they have and links the provider under Settings, Linked providers. A provider sign-up never creates or links an account for an address on `[admin].allowed_emails`; an admin registers with a password and links the provider afterwards. A provider account links to one Forseti account at most, and an account links to each provider once.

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

With `[saml]` configured and a license with the `saml` feature, `/sso/*` and `/admin/saml` work as on the Ory build; see [Enterprise SAML SSO](./commercial/saml.md). The session is issued directly: an AAL1 session with method `saml` and no `amr` claim in ID tokens, with no Kratos recovery link involved, so none of the Kratos `link` method setup applies. A disabled account, or one whose address was never verified, gets no session. `[saml].identity_schema_id` is not read. When the assertion names an existing account, the confirm step goes through the re-authentication page, with the account's password, a passkey or a linked `oidc` provider. A SAML sign-in fires the `login` [flow hooks](#flow-hooks) with method `saml`, and a just-in-time account the `registration` ones; a refusal shows the error page, and an account created before a refusal stays.

**What a SAML session can't change.** A session whose only first factor is SAML can't set a first password, change the email address, add a passkey or link a provider, at `/settings/linked-providers` or by [signing in to link](#upstream-sign-in-providers). Nor can it confirm a link to another organization's SAML connection: `/sso/confirm` sends it to the re-authentication page once, and shows the refusal when it comes back signed in over SSO again. Whoever runs the organization's identity provider can sign in as its members, and any of these would let them keep signing in after the connection is gone. The user gets "You signed in through your organization. Sign in again with your own password, passkey or provider, or sign out and recover your account first." (message `9000005`), and nothing is stored. The limit goes once the same session also signed in with a password, a passkey or a linked provider (`/login?refresh=true`), and a session from a recovery code never has it. Changing a password still works for someone who knows the current one. Names, TOTP, security keys, backup codes and removing or unlinking a sign-in method stay open. So does the [offline passphrase](./operator-guide-linux.md#offline-authentication), which signs in to a Linux host that can't reach Forseti and nowhere else.
