# Comparing the builds

For anyone choosing between Forseti (with Ory Kratos and Hydra) and Forseti standalone (native identity backend, built-in OAuth server), and for anyone checking what a build is still missing. Each table compares one backend axis, so it also covers the two mixed builds: native identity with Hydra uses the native column of the identity table and the Hydra column of the OAuth table, and Kratos with the built-in server the other way round. Setup is in the [Standalone quickstart](./standalone.md), [Kratos identity backend](./operator-guide-kratos.md), [Native identity backend](./operator-guide-native.md) and [Built-in OAuth server](./operator-guide-native-oauth.md).

The short version: standalone is one binary and one database, and it covers the browser flows, second factors, passkeys, OIDC and GitHub sign-in, SAML, and the OAuth flows most apps use. Stay on the build with Ory if you need registration by emailed code, Apple sign-in or another provider that's neither OpenID Connect nor GitHub, your own identity schema, Kratos's APIs, flow hooks other than `web_hook` or hooks that rewrite the identity, opaque access tokens, token hooks, Hydra's admin API, or you already have identities in Kratos or clients in Hydra.

Everything not listed here is the same on both builds: organizations and teams, invites, domain verification, the admin console, the audit log, outbound webhooks, CIMD for MCP clients, Linux host sign-in, branding, the ten UI languages, metrics and licensing.

This page lists the known differences. When a gap closes, its row changes in the same release.

## Running it

| | Forseti | Forseti standalone |
|---|---|---|
| Services to run | Forseti, Kratos, Hydra, each with its own database | Forseti, with SQLite or Postgres |
| Where state lives | Identities and sessions in Kratos; clients, consents and signing keys in Hydra | Forseti's database |
| `[security].cookie_secret` | Signs cookies | Also encrypts stored TOTP secrets and seals the OAuth signing keys; back it up with the database, rotate it with `forseti reseal` |
| Mail | Kratos's courier sends flow mail; Forseti's `[email]` sends invites and claim-email, and is optional | `[email]` sends everything and is required |
| Mail templates | Kratos's Go template overrides, and HTTP delivery | HTML plus text in the recipient's language; minijinja overrides per kind and locale in `[identity].mail_template_dir`; no HTTP delivery |
| Closing self-registration | Kratos's `selfservice.flows.registration.enabled`; `[identity].registration_enabled` has no effect | `[identity].registration_enabled = false`; org landing, join and invite pages offer sign-in only |
| Flow audit events | Kratos webhooks to the internal listener, with a health card on `/admin/status` | Written directly, with IP and user agent |
| `forseti-config` | Lints and edits `config.toml`, `kratos.yml` and `hydra.yml` | `init --standalone` and `check --standalone` for `config.toml` |
| CLI commands only on this build | none | `rotate-oauth-key`, `remove-oauth-key`, `reseal` |
| Moving to the other build | No import | No import |

## Identity: Kratos and native

| | Kratos | Native |
|---|---|---|
| Login, registration, verification, recovery, settings, logout | Yes | Yes |
| API flows (`/self-service/*/api`) and session tokens | Yes | No, browser flows only |
| Kratos's session API (`/sessions/whoami`) and admin API | Yes | No; `/admin` and the `forseti` CLI |
| Identity schema | Yours, with any traits | Fixed: one email address, first and last name, language |
| Several addresses, phone numbers, SMS | Yes | No |
| Password length | Bytes, `min_password_length` (default 8) | Characters after NFC normalisation, `[identity].password_min_length` (default 15) to 256 |
| Password change asks for the current password | No | Yes |
| TOTP | Yes | Yes; a code is accepted once (RFC 6238 section 5.2) |
| Backup codes | 12 codes of 8 characters, shown again on request | 10 codes of 24 characters, shown once, only with TOTP or a security key |
| WebAuthn security keys | Yes | Yes |
| Passkeys | Yes, platform authenticator, user verification preferred | Yes, any authenticator, user verification required |
| Sign-in by emailed code | Yes | Yes, with `[identity].code_passwordless_enabled`; 8-character codes |
| Second factor by emailed code | Yes | No, email is no out-of-band authenticator (NIST SP 800-63B-4 §3.1.3.1) |
| Registration by emailed code | Yes | No |
| Identifier-first login, registration login hints | Yes | No |
| Recovery and verification | By link or by 6-digit code | By 8-character code; the mailed link only fills the code in |
| Mail for unknown addresses (`notify_unknown_recipients`) | Yes | No |
| Repeated-failure throttle | No | Delay from the 10th consecutive failure, authenticator disabled at the 100th |
| Choice of `required_aal` | Yes | No, always as `highest_available` |
| AAL2 session lifetime | Renewed by re-authentication | Counted from when the session reached AAL2 |
| Session cookie that ends with the browser | Yes | No |
| Email address change | Applies at once, marked unverified | Pending until the new address is verified |
| Taking back an address someone registered and never verified | claim-email; a recovery code keeps the account and its id | claim-email; a recovery or verification code also does it, giving the address a new account and deleting the old one |
| Admin removes the only password | Refused | Allowed; the user sets a new one through recovery |
| Operator-defined flow hooks | `web_hook`, `require_verified_address`, `revoke_active_sessions` and the rest | `web_hook` in `[[identity.hooks]]`, `before` and `after`, async or blocking; no `response.parse`, no hooks on re-authentication, and other [differences](./operator-guide-native.md#porting-from-kratos) |
| `return_to` | Checked against `allowed_return_urls` | Same origin only; logout always lands on `/login` |
| Upstream sign-in providers | Every provider Kratos supports | OpenID Connect and GitHub; no Apple |
| Provider options | Jsonnet mappers, UserInfo claims, `pkce`, `subject_source` and the rest | The keys under `[[identity.oidc_providers]]`; claims from the ID token |
| Verified address from a provider | Apple, and Google for Gmail and Workspace | Any provider that asserts it verified |
| Unlinked provider sign-in for an admin address | Allowed | Refused until an admin links the provider |
| Enterprise SAML SSO | Yes | Yes |

## OAuth2 and OIDC: Hydra and the built-in server

| | Hydra | Built-in server |
|---|---|---|
| Issuer | Hydra's `urls.self.issuer`, e.g. `https://accounts.example.com/hydra` | `[self].url`, no path |
| Authorization code | Yes, PKCE as Hydra is configured | Yes, PKCE S256 only, required for public clients |
| `iss` in the authorization response (RFC 9207) | No | Yes, on success and on error |
| `state` | At least 8 characters | Any length, or none |
| Port of a loopback `redirect_uri` | Ignored on `127.0.0.1` and `[::1]`, not on `localhost` | Ignored on `localhost`, `127.0.0.1` and `[::1]` (RFC 8252 section 7.3), except for a CIMD `localhost` entry that names one |
| Implicit and hybrid flows, `response_mode=fragment` | Yes | No |
| Refresh tokens | Yes | Yes, rotated, with replay detection |
| Refresh token lifetime | `ttl.refresh_token` from each rotation, with no limit on the chain | `[oauth].refresh_token_ttl_secs` from each rotation, and every refresh token of a grant ends `[oauth].refresh_token_max_age_secs` (default 90 days) after consent |
| Device grant (RFC 8628), for any client with the device code grant and for Linux host sign-in | Yes | Yes |
| `audience` on a device authorization request | Yes | No; `audience` and `resource` are refused with `invalid_target` |
| Device verification page | The user enters through Hydra's `verification_uri`; a deny leaves the code pending until it expires | Open at `/oauth/device`; bound to the browser that confirmed the code; the first approve or deny settles the code |
| Client credentials | Yes | Yes |
| JWT bearer grant (RFC 7523) | Through Hydra's admin API; no admin page in Forseti | Yes, managed on `/admin/trusted-issuers` |
| Access tokens | JWT (`typ: JWT`) or opaque | JWT only (`typ: at+jwt`, RFC 9068) |
| Audiences a remembered consent covers | Those in any consent the user remembered for the client, and one the operator wrote on an admin-created client that isn't a registry resource | Those in the newest remembered consent only; an audience the operator wrote on the client is asked for once |
| `resource` (RFC 8707) on a token request | Ignored | Narrows the token's `aud`; a value outside the grant's audience, or the client's on a grant without a user, is `invalid_target` |
| Pairwise subjects | Yes | No |
| Signed UserInfo, `rat` claim, `/credentials` | Yes | No |
| `/userinfo` body | The ID token claims of the session, whatever the token's scope | `sub` and the consent-time ID token claims the token's scope releases, plus the `userinfo` claims of a granted `claims` request |
| `/userinfo` with a user's token that lacks the `openid` scope | Answers | `403 insufficient_scope` |
| `claims` request parameter (OIDC Core section 5.5) | No; discovery says `claims_parameter_supported: false` and the parameter is ignored | Yes; single claims by name, each shown on the consent screen under its scope |
| Request objects | Yes; `organization_id`, `idp_hint` and `resource` inside one are not read | Signed RS256 or ES256 only; every parameter is read |
| `private_key_jwt` assertion (clients the operator registers with a key; not listed in discovery) | Token endpoint URL as `aud`; RS, PS or ES, 256 to 512 | The issuer as the only `aud`; RS256 or ES256 |
| Token and refresh hooks | Yes | No |
| Admin REST API | Hydra's | None; clients are managed on `/admin/clients` |
| Dynamic client registration | No; Forseti removes it from discovery | No |
| CIMD (MCP clients onboarding themselves) | Yes | Yes |
| `/hydra` front proxy | Yes | No |
| Revocation | Yes | Yes |
| Revoking an access token | Ends every refresh and access token of its grant; a resource server that validates the JWT locally accepts it until `exp` | Denies its `jti` at `/userinfo` and introspection and deletes the grant's refresh tokens; the grant's other access tokens stay in force, and a resource server that validates the JWT locally accepts it until `exp` |
| Introspection | Hydra's admin API | Internal listener, confidential clients only |
| Logout | RP-initiated, back-channel, front-channel | The same; the back-channel token has `typ: logout+jwt` and `exp` |
| `post_logout_redirect_uri` without `id_token_hint` | Refused | Accepted with a `client_id` that registers it, after the user confirms |
| Issuer in an account deletion notice (`sub_id.iss`) | `[hydra].issuer` as typed, which has to equal Hydra's `urls.self.issuer` | `[self].url`, no trailing slash |
| Signing keys | Hydra's JWKS; import and HSM possible | Generated on first boot, sealed in the database; `forseti rotate-oauth-key` and `remove-oauth-key` |
| Per-client token lifespans | Yes | Yes, same field names |
| CORS on the token, device authorization, revocation and userinfo endpoints | Off by default; with `serve.public.cors` enabled, for its `allowed_origins` and, except on device authorization, the client's `allowed_cors_origins` | `Access-Control-Allow-Origin: *`, always on, without credentials |
| Per-IP rate limits | None; set them at the proxy | `429` at the token, device authorization, revocation, userinfo and JWKS endpoints, among others; the JWKS carries `Cache-Control: public, max-age=300` |
