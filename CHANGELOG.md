# Changelog

## [0.2.53] - 2026-12-29

### Upgrade notes
- Run `forseti-config check` over your Kratos and Hydra files; it finds outdated ones
- `check --strict` can fail on the new warnings
- Limit `GET` as well as `POST` on Kratos's mail forms at your proxy, see the proxy guide

### Added
- Compose file for Forseti, Kratos, Hydra, Postgres and Caddy, with a quickstart
- `forseti-config init` also writes `config.toml`, the identity schema and the audit template
- `forseti-config init --standalone`
- `forseti-config check` finds outdated schemas and audit templates, and missing audit webhooks
- `forseti-config check` lists every missing required key of `config.toml`
- `forseti-config check --env-file` and `--standalone`
- `forseti healthcheck`
- deb and rpm: systemd unit and `forseti` user

### Changed
- `forseti-config init` turns on passkeys, mailed codes and every audit webhook
- `forseti-config oidc enable` prints the callback URL
- Operator guide: configuration, MCP and Linux authentication have their own pages

### Fixed
- `forseti-config init` output didn't boot
- `forseti-config check` failed on a webhook token set through the environment
- A missing `config.toml` was reported as a missing field
- SQLite: the server creates the database's directory
- Kratos guide: cookie domain, `validate config` and `SKIP_MIGRATIONS` were wrong

## [0.2.52] - 2026-12-28

### Upgrade notes
- Upgrade Forseti before the apps that receive deletion notices
- Select the organization of every client marked in `/admin/clients`; its users sign in again
- Third-party receivers of deletion notices have to follow the new format
- Notices queued before the upgrade are refused: clear those accounts by hand, listed at `/admin/webhooks`
- Deleting an identity disabled before the upgrade tells no app

### Security
- Operator clients get `groups` and `org` from one organization, Default until selected
- Older invites end with an accept, a removal or a new invite
- Usernames stay reserved after an account deletion
- Org slugs given up by a rename or deletion stay reserved

### Added
- Clients can get the teams of all organizations as `org-slug/team-slug`
- `/admin/webhooks` shows the receiver's error code
- `forseti-config check` warns when `[hydra].public_url` leads back to Forseti
- Built-in OAuth: sign-out with `client_id` instead of `id_token_hint`
- Operator guide: third-party apps after an account deletion

### Changed
- Deletion notices name the user in a top-level `sub_id`
- Deletion notices go to every app the user authorized and didn't revoke
- Authorized apps lists apps without a live grant
- Hydra: skipped consents are recorded at the next sign-in
- Reserved org names match whole words: "Factory" passes
- The Kenning client template is now Sortello

### Fixed
- Deleting a disabled identity told no app
- Nextcloud and Mattermost templates failed at sign-in
- Templates lacked sign-out and deletion URLs, and Stackpit's audience
- `/signed-out` showed for a browser that was still signed in

## [0.2.51] - 2026-12-26

### Security
- An org's app label shows only to that org's members
- Org owners can't set token lifetimes on their clients
- Invites and domain mails are limited per person, not only per org
- Deleting an account cancels the pending invites it sent
- SAML guide: publish only Jackson's `/_next/static/`
- Proxy guide: body caps for Kratos and Hydra

### Added
- Org owners see their org's audit trail at `/admin/audit`
- `robots.txt`
- Guide for pruning the Kratos and Hydra databases

### Changed
- Discovery no longer lists `private_key_jwt`
- CIMD clients per host: default raised from 50 to 250
- The sign-in card doesn't name apps of a named org
- An unknown client at `/handoff` writes no audit row
- Built-in OAuth: front-channel logout always sends `iss` and `sid`

### Fixed
- ChatGPT couldn't finish connecting
- CIMD clients can use any port on a loopback address
- App logout works while the second factor is still owed
- Reloading an expired sign-in page keeps the app
- "Sign out and continue" on an invite opened an error page
- "Remove password" showed for accounts without a password
- Kratos webhook and Linux login writes finish after a disconnect
- An upload over 2 MiB shows a message instead of a blank page
- Proxy guide: the path-prefixed sketch never reached Kratos or Hydra
- Built-in OAuth: a disabled resource forced consent on every sign-in
- Built-in identity: a mailed recovery returns to the app
- Built-in identity: passkey prompts work for 10 minutes
- Built-in identity: notices to a dead mailbox stop after one try
- Linux: `pam_forseti` skipped later modules on SSH key logins

## [0.2.50] - 2026-12-24

### Security
- A member's email address could run script in an org owner's browser
- SAML: a sign-in started with another tenant's `idp_hint` is refused
- Disabling an identity also disables its Linux account
- Built-in identity: an SSO-only session can't add another way to sign in
- An org owner's edit removes the operator's verified mark from a client

### Added
- Page for an expired sign-in request
- Built-in OAuth: refused requests name their reason on the error page
- `forseti-config check` warns when a password change ends no sessions
- Org-scoped admin pages keep their organization

### Changed
- Hydra build: consent is asked once for each new audience
- App-initiated logout ends all of the browser's app sessions
- Password removal and mailed recovery revoke app sessions and grants
- Inviting and proving a domain by mail need a verified address
- Built-in OAuth: device requests with `audience` or `resource` are refused
- Linux: `pam_forseti` runs before `pam_unix`, new homes are private
- `forseti-config prune hydra-system` is removed
- `forseti-config check` exits 2 when it finds no file

### Fixed
- Writes finish when the browser disconnects or the request times out
- Concurrent membership changes could leave an org without an owner
- One client could use up the global rate limits
- A CIMD client could stay refused after an interrupted first sign-in
- Deleting an identity survives an unclear answer from Kratos
- Claim codes are valid for the stated 15 minutes
- Linux: local logins work while the daemon is down
- Linux: complete group lists for large teams
- `forseti-config` diffs print no secrets, writes keep the file's owner
- Memory stayed high after a burst of password checks
- Pruning OAuth grants was slow on a large Postgres database

## [0.2.49] - 2026-12-22

### Added
- Device grant (RFC 8628) for any client registered with the device code grant
- Consent screen says where the user is sent back to
- A reviewed CIMD client shows its badge on consent, admin and authorized apps
- Warning log for registry scopes without a description

### Changed
- Post-logout redirect URIs follow the redirect URI scheme rule
- Built-in OAuth: remembered-login cookie is `__Host-forseti_op` over https; remembered logins end once
- `__Host-` session cookie names for Kratos and Hydra are accepted
- CIMD per-IP limit counts unseen client ids and rejected requests, not sign-ins to known clients
- A remembered login of another user restarts the sign-in instead of failing
- A device sign-in always shows the consent screen, with a device notice
- Built-in OAuth: a device verification completes only in the browser that confirmed the code
- CIMD documents: at most 20 redirect URIs of 512 bytes each

### Fixed
- Built-in OAuth: a rejected sign-in returns its error to the client from any browser
- Hydra build: other requests can't evict a pending `localhost` sign-in's redirect port
- Built-in OAuth: an abandoned device code can be confirmed again
- Deleting a client deletes its trust record
- Authorize POST with a raw `#` in a parameter value
- A consent granted without a screen registers its audience on the client
- Loopback redirect ports are stored for `localhost` only

## [0.2.48] - 2026-12-21

### Fixed
- CI: dependency advisory check and build caches (no change to Forseti itself)

## [0.2.47] - 2026-12-21

### Added
- Built-in OAuth: the `claims` request parameter (OIDC Core 5.5)
- Granted claim names in the consent audit event, authorized apps and data export
- Built-in OAuth: `[oauth].authorize_rate_per_minute` and `authorize_rate_per_hour`
- Native identity: notice mail when a password is disabled after 100 failures
- Audit events `org.deleted` and `org.domain.policy_changed`

### Changed
- Webhook outbox: delivered and aborted rows are deleted after 30 days
- Async hooks read `headers` and `auth` from the config at delivery
- SAML: a login issued for another organisation is refused

### Fixed
- A second submit of a logout form ends on the signed-out page

## [0.2.46] - 2026-12-20

### Added
- Native identity: localised mail templates, replaceable from `[identity].mail_template_dir`
- Native identity: sign-in by emailed code (`code_passwordless_enabled`)
- Native identity: `[[identity.hooks]]` webhooks on flow completion
- Kratos build: boot warning for each `[identity]` and `[oauth]` key it ignores

### Changed
- Built-in OAuth: the JWKS answers `Cache-Control: public, max-age=300`
- Built-in OAuth: a rotated signing key starts signing 364 seconds after `rotate-oauth-key`
- Logo cache: 64 MiB, entries expire after 60 seconds
- Keyed rate limits track up to 100,000 keys
- Audit log: indexes on organization and target id
- The mail transport is built once and reused

### Fixed
- Linked providers page wrote to the database on every load
- A very large `reveal_ttl_seconds` pruned every pending secret reveal
- Dashboard, authorized apps and data export ran one query per row

## [0.2.45] - 2026-12-18

### Added
- Forseti standalone: tarballs, `forseti-standalone` packages and a `:standalone` image
- `forseti --version` names the identity and OAuth backends
- Standalone quickstart in the docs

### Changed
- Container image: `/app/data` is writable, for the database and signing key

## [0.2.44] - 2026-12-13

### Added
- Admin: remove an identity's password
- `forseti set-resource-claim` sets or removes an operator-set claim
- Kratos build: boot warning when `[identity].registration_enabled` is `false`

### Changed
- Native identity: a never-verified reset gives the address a new account id
- Resource-claim linking needs a verified address
- Native identity: an AAL2 session ends a lifespan after reaching AAL2
- Native identity: 100 second-factor failures also disable the password
- Native identity: finishing a recovery ends the browser's earlier session
- `http` redirect URIs are accepted on loopback hosts only
- Built-in OAuth: used refresh tokens are kept until they expire
- Built-in OAuth: every 401 `invalid_client` carries a `Basic` challenge
- CIMD: a plural auth-method list without `none` is refused
- `forseti-config check` and `status` pass without Kratos or Hydra files

### Fixed
- Native identity: a mailed recovery code could be redeemed as an admin code
- Built-in OAuth: no back-channel logout for a just-expired login session

## [0.2.43] - 2026-12-13

### Added
- Native identity: `[identity].registration_enabled` closes self-registration
- Built-in OAuth: introspection answers carry `ext`
- Notice mail names `[brand].support_email` when set

### Changed
- Built-in OAuth: `prompt=select_account` is `invalid_request`
- Built-in OAuth: `prompt=create` is refused while registration is closed
- Built-in OAuth: a refresh fails once a granted scope leaves the client
- Upstream ID tokens with more than one audience are refused
- CIMD: only a `200` response is a document
- CIMD: a plural auth-method list holding `none` is accepted
- RFC 9728 metadata URL keeps the resource's query
- Pending SAML and provider-link cookies use the `__Host-` prefix on https
- Native identity: a signed-in browser's sign-in submit keeps its session

### Fixed
- Native identity: over-long registration values were stored on the flow
- Native identity: the mail worker could spin on rows it didn't claim
- Slow duplicate-parameter check on authorize and token requests

## [0.2.42] - 2026-12-12

### Added
- `forseti remove-oauth-key <kid>` deletes a retired signing key
- Native identity: sign in to link a provider to an existing account
- Native identity: notice mail for provider link, unlink and backup codes
- Admin client form: `private_key_jwt` and inline `jwks` on Hydra builds
- Built-in OAuth: introspection answers carry `token_use`
- CIMD: `token_endpoint_auth_methods_supported` is read

### Changed
- Kratos: recovery no longer ends the account's other sessions
- `forseti-config check` warns about the `revoke_active_sessions` recovery hook
- Native identity: a password change asks for the current password
- Native identity: backup codes are 24 characters
- Native identity: re-authentication renews the session and rotates its token
- Native identity: a mailed recovery keeps second-factor failure counts
- Built-in OAuth: revoking an access token ends the grant's refresh tokens
- Built-in OAuth: a JWT bearer request without `scope` gets none
- Built-in OAuth: `backchannel_logout_uri` must be a public `https` URI
- Built-in OAuth: plain request objects may omit `client_id` and `response_type`
- CIMD: `response_types` only needs to contain `code`
- CIMD: invalid documents are never cached
- Logout with a stale hint no longer ends the browser's session
- `return_to` may be up to 8192 bytes

### Fixed
- `prompt=login` with an `id_token_hint` lost the re-auth cookie
- Admin session list paging on Kratos
- `/oauth/register` with a handled challenge ended on the error page
- lettre and p521 advisories

## [0.2.41] - 2026-12-11

### Added
- Built-in OAuth: front-channel logout
- Admin client form: per-client token lifespans
- Kratos: admin second-factor reset
- `[oauth].jwt_bearer_assertion_max_age_secs`

### Changed
- Built-in OAuth: `private_key_jwt` assertions need the issuer as the only `aud`
- Built-in OAuth: typed request objects ignore query parameters
- Built-in OAuth: access tokens are always RS256
- Built-in OAuth: `client_credentials` and JWT bearer tokens carry only the requested audience
- Built-in OAuth: `/userinfo` follows the access token's scope
- Built-in OAuth: sign-in flows are bound to the browser that started them
- Native identity: `password_min_length` defaults to 15
- Kratos: recovery ends the account's other sessions
- Disabling an identity ends its Kratos sessions

### Fixed
- Built-in OAuth: one-off consents got no account deletion webhook
- Built-in OAuth: superseded consent grants were never pruned
- Built-in OAuth: generated client secrets were stored as Argon2id
- Admin client list paging on Hydra

## [0.2.40] - 2026-12-10

### Added
- Built-in OAuth: `client_credentials`, `private_key_jwt` and the JWT bearer grant with trusted issuers
- Built-in OAuth: ES256 per client, signed request objects, CORS on the token endpoints
- Built-in OAuth: `[oauth]` token lifetimes and a 90-day refresh limit
- `[security].cookie_secret` takes a list, `forseti reseal` rotates stored secrets
- Native identity: notice mail on account changes
- Native identity: sign-in methods wait, then lock, after repeated failures

### Changed
- A password change or recovery ends the account's other sessions
- Native identity: `password_breach_check` defaults to on, passwords are NFC-normalised
- Built-in OAuth: access tokens without an audience carry the issuer as `aud`
- Built-in OAuth: `id_token_hint` is verified, `auth_time` is the sign-in time

### Fixed
- Account export listed only the first 250 sessions on Kratos
- Admin client form dropped grants and auth methods it does not list

## [0.2.39] - 2026-12-08

### Changed
- License keys are signed with ML-DSA-65 plus Ed25519; v1 keys are no longer accepted
- Upstream ID tokens signed with ES256 need `id_token_signed_response_alg = "ES256"`

## [0.2.38] - 2026-12-08

### Changed
- Sign-out confirmation: clearer wording, "Stay signed in" returns to the app

### Fixed
- Recovery codes were not listed after generation or reveal on Kratos

## [0.2.37] - 2026-12-07

### Security
- serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650)

## [0.2.36] - 2026-12-07

### Added
- `[webhook].signing_alg`: account-deletion events can be signed with ES384
- `[webhook].verification_jwks_path` publishes extra verification keys in the webhook JWKS
- Upstream ID tokens: RS384, RS512, PS256, PS384, PS512 and ES384
- `id_token_signed_response_alg` pins one algorithm per upstream provider
- Hydra ID tokens for Linux login: RS384, RS512, PS256, PS384, PS512 and ES384

### Changed
- Outbound TLS prefers post-quantum key exchange (X25519MLKEM768)
- Native OAuth signing keys are RSA-3072; run `rotate-oauth-key` on existing deployments
- Retired native OAuth keys leave the JWKS after 30 days
- `ssh-dss` keys are refused
- The example `cookie_secret` is refused at startup
- Startup stops when a queued deletion event has an unpublished key id

### Fixed
- Verification reset, the prune guard, invites and host auth

### Security
- polymail 0.1.8 (lettre RUSTSEC-2026-0560, RUSTSEC-2026-0561)

## [0.2.35] - 2026-12-03

### Changed
- forseti-unix: names in the host's `/etc/passwd` are never served
- forseti-unix: offline lifetime counts from the last online login, not the last sync
- Linux auth docs: do not set `broken_shadow` on pam_unix

### Security
- curve25519-dalek 5.1.0 via ed25519-dalek 3 and signetlib 0.2 (RUSTSEC-2026-0620)
- Bundled SQLite via diesel 2.4 and libsqlite3-sys 0.39 (RUSTSEC-2026-0459)

## [0.2.34] - 2026-11-29

### Changed
- forseti-unix: a rate-limited device login is denied, without the offline prompt
- forseti-unix: cached lookups keep resolving while the server is down
- More reserved names for new POSIX accounts (`ubuntu`, `ec2-user`, `deploy`, ...)
- Warning when the webhook signing key file is group- or world-readable
- Static assets no longer hashed on every request

### Fixed
- Team-scoped hosts could look up groups of teams outside their scope
- Accepting an invite or re-joining as an existing member failed on Postgres
- POSIX reconcile could purge accounts of identities that still exist
- forseti-unix: a timed-out request was sent to the daemon twice
- Verified operators with a Default membership were not promoted to owner
- Admin sign-in and step-up dropped `?org=` from the return URL
- Changing the language could re-enable a disabled identity
- A trailing slash on a Kratos or Hydra URL broke some requests
- Webhook worker could spin when the database rejected writes
- Member list hid identity lookup failures from the log

## [0.2.33] - 2026-11-29

### Added
- forseti-unix: `host_secret_file` reads the host secret from a file
- forseti-unix: `min_id` and `max_id` limit the ids accepted from the server
- Guix service: `host-secret-file` keeps the host secret out of the store

### Changed
- Built-in OAuth: a replayed authorization code ends the grant's access tokens
- Claim-email codes count every submission, 5 per code
- New POSIX accounts cannot take reserved system names
- Private org logos revalidate instead of downloading on every view
- CI builds and tests all four backend combinations, with a format check

### Fixed
- Concurrent claim-email submissions could pass the attempt cap
- One-shot secret reveals could be read twice on Postgres
- Removing a member could leave team memberships behind
- forseti-unix: local users could grow the daemon cache without bound
- forseti-unix: server entries with uid 0 or gid 0 were accepted
- forseti-unix: daemon files were created with the process umask
- forseti-unix: out-of-range PAM return codes were undefined behaviour
- SAML callback could panic on an unexpected link decision

## [0.2.32] - 2026-11-26

### Added
- Built-in OAuth server: a build that runs without Hydra (`--features oauth-native`)
- Built-in OAuth: code flow with PKCE, refresh tokens, userinfo, discovery, JWKS
- Built-in OAuth: CIMD and the device grant behind Linux PAM sign-in
- Built-in OAuth: token revocation, introspection on the internal listener
- Built-in OAuth: RP-initiated and back-channel logout
- Built-in OAuth: `forseti rotate-oauth-key` rotates the signing key
- Native identity build: passkeys and WebAuthn security keys
- Native identity build: admins can reset a user's second factors
- `make check-matrix`, `run-native-oauth`, `stack-up-native-oauth`, `test-integration-native-oauth`
- Operator guide for the built-in OAuth server

### Changed
- Native builds name both backends: `--features identity-native,oauth-ory`
- A consent page opened from another session shows the error page; the request stays pending
- A session end that leaves OAuth sessions behind says so in its confirmation

### Fixed
- Failed OAuth session revokes were reported as success
- Advisories: cookie, url updated

## [0.2.31] - 2026-11-21

### Added
- Native build: limit of 15 code guesses per address per hour
- Prometheus histograms are trimmed without a scraper

### Changed
- The config tool is its own binary: `forseti config ...` becomes `forseti-config ...`
- Packages and the container image ship `forseti` and `forseti-config`
- The Ory SDK is gone; Kratos and Hydra calls use one HTTP client
- SAML metadata URLs are fetched by Forseti: HTTPS and public hosts only
- Email addresses with quotes, brackets, commas or colons are refused
- Hydra public endpoint calls do not follow redirects

### Fixed
- SAML: an email link bound to another subject needs confirmation
- SAML: linking failed on Postgres when the link already existed
- `/hydra` passthrough: dot segments answer 400, responses capped at 2 MiB
- PAM module: reentrant shadow lookup
- Advisories: lettre, quinn-udp, rustix updated

## [0.2.30] - 2026-11-15

### Added
- Native build: upstream sign-in through OpenID Connect providers and GitHub (`[[identity.oidc_providers]]`)
- Native build: Enterprise SAML SSO
- Native build: link and unlink providers under Settings
- `make stack-up-native-saml`, `e2e-licensed-native`
- Separate operator guides for the Kratos and native identity backends

### Changed
- Native build: an email change waits for the code mailed to the new address
- Native build: recovering a never-verified account resets its credentials and sessions
- Native build: a never-verified account cannot enrol TOTP or link a provider
- Upstream OIDC discovery and token calls time out after 5 s (was 10 s)

## [0.2.29] - 2026-11-14

### Fixed
- Container image build (0.2.28 has no image)

## [0.2.28] - 2026-11-14

### Added
- Native identity backend: a build that runs without Kratos (`--no-default-features --features identity-native`)
- Native build covers registration, login, verification, recovery, settings, TOTP and backup codes
- `[identity].privileged_session_minutes` sets the re-authentication window (default 15)
- `make check-native`, `run-native`, `stack-up-native`, `test-integration-native`, `e2e-native`

### Changed
- Native build needs `[security].cookie_secret` and `[email].enabled = true`
- Native build has no SAML, upstream OIDC sign-in, WebAuthn or `forseti config` verbs

## [0.2.27] - 2026-11-12

### Added
- CIMD scopes discovered from each resource's RFC 9728 `scopes_supported`
- Registry rows store their resource's advertised scopes; changes are audited
- `config check` warns unless Hydra uses `strategies.scope: exact`; set it in `hydra.yml` and restart Hydra

### Changed
- CIMD scope allowlist: only config, built-in, document and registry scopes reach a client. List step-up scopes, and scopes of servers without RFC 9728 metadata, in `[oauth.scope_descriptions]`
- Registry scopes are granted only for their own resource's audience
- CIMD scope ceiling raised to 256 entries
- Scopes containing `*` never reach a CIMD client
- Global CIMD rate limit counts first sightings of a client only
- IPv6 clients are rate-limited per /64
- 30 s request timeout on the public listener
- `allow_private_targets` refuses to boot on a production URL
- Warning when `X-Forwarded-For` arrives but isn't trusted

### Fixed
- Identity deletes finish when the browser disconnects
- Claim-email confirmation re-checks the identity before deleting it
- Linux client: SQLite advisory RUSTSEC-2026-0459

## [0.2.26] - 2026-11-10

### Added
- Self-service resource claims: users link an upstream OIDC account to set a claim
- Admin claims page configures the upstream issuer, client and value template
- Settings page to link, replace and remove resource claim values

### Changed
- A self-service claim may be listed on only one resource

## [0.2.25] - 2026-11-08

### Changed
- Audit webhook tokens under 32 bytes refuse to boot on a production URL. Existing short tokens: `forseti config rotate webhook-token --yes`, then `forseti config prune webhook-token`, then restart Kratos and Forseti
- `config check` reports short audit webhook tokens
- POSIX device poll shares the 60/min per-IP rate limit with device init
- Offline audit ingest body capped at 256 KiB
- Database pool create and recycle timeouts fixed at 5 s
- Organization names limited to 64 characters, no control characters
- CI advisory audit also covers the Linux client lockfile

### Fixed
- Admin audit filter by action prefix ignored names with underscores
- SSH public key form accepted several keys or control characters as one key
- Invite mail could carry injected header lines from an org name
- PAM module dereferenced a null conversation callback
- Linux daemon debug output printed the host secret

## [0.2.24] - 2026-11-03

### Added
- Resource registry: per-resource access-token claims from admin metadata

## [0.2.23] - 2026-11-02

### Changed
- Google sign-in trusts verification only for Gmail and Workspace addresses

## [0.2.22] - 2026-10-31

### Fixed
- Revoking access for apps with a URL client ID returned 404
- Admin client pages broke for apps with a URL client ID
- Revoking another user's session id reported success and was audited
- Internal Hydra address no longer listed in the CSP `form-action`

### Changed
- Proxy guide: throttle password logins, block `/kratos/admin`, correct `X-Real-IP` note

## [0.2.21] - 2026-10-31

### Changed
- OAuth login asks for email verification before signing into an app that reads the email

## [0.2.20] - 2026-10-28

### Added
- Terms and privacy notice on the registration page

### Changed
- Footer link reads "Terms of Service", matching the page

## [0.2.19] - 2026-10-26

### Added
- `idp_hint` sends signed-out users straight to an upstream provider
- Upstream providers listed in OpenID discovery as `idp_hints_supported`

## [0.2.18] - 2026-10-24

### Security
- tokio 1.54.1 and ctutils 0.4.5 (RUSTSEC-2026-0385, -0386)

## [0.2.17] - 2026-10-24

### Added
- Self-service account data export
- `forseti delete-identity` CLI subcommand
- Kenning client template

### Changed
- Every deletion path removes the same rows and notifies consented apps
- Objects created by a deleted identity are kept for their other members
- Logouts land on a signed-out page; point Hydra's `post_logout_redirect` at `/signed-out`

### Fixed
- `acr_values` treated as a preference list, not a hard requirement

## [0.2.16] - 2026-10-22

### Security
- SAML account linking requires a fresh sign-in
- RP-initiated logout bound to the caller's session
- Offline passphrase changes require a recent sign-in
- rustls-webpki 0.103.16, webpki-roots and webpki-root-certs 1.0.10 (RUSTSEC-2026-0381, -0382, -0383)
- Placeholder audit webhook token refused on public https URLs
- Weekly dependency advisory check

### Changed
- Account deletion requires a sign-in within 15 minutes

### Fixed
- Language and identity state changes wiped operator metadata
- Account-deletion webhooks named the wrong issuer in the subject

## [0.2.15] - 2026-10-18

### Security
- hickory-resolver 0.26.3 (GHSA-5j98-2g5x-46v6, GHSA-6f2x-v7q7-m7m5, GHSA-6w6g-hm98-mhgm)
- quinn-proto 0.11.19 (RUSTSEC-2026-0338 to 0342)
- forseti-unix: rustls 0.23.46 (RUSTSEC-2026-0346 to 0349)

## [0.2.14] - 2026-10-18

### Added
- Weekly cargo-fuzz campaign over the redirect, cookie, CSRF, locale and config parsers

## [0.2.13] - 2026-10-18

### Security
- rustls 0.23.46 (RUSTSEC-2026-0346 to 0349)

### Changed
- Config CLI parses YAML with serde-saphyr instead of serde_yaml_ng

## [0.2.12] - 2026-10-18

### Fixed
- claude.ai MCP connector rejected at CIMD validation over an extra grant type

## [0.2.11] - 2026-10-05

### Security
- Signing out left apps signed in through Hydra's login session
- The `orgs` claim could list organizations outside the client's own
- Self-serve join accepted an unverified address
- A SAML link kept working after the member was removed
- Someone other than the challenge's subject could answer a consent page
- Revoking a session or changing the password left its app grants live
- Profile and logo URLs were not checked or size-capped

### Added
- Username step for new accounts before continuing to an app
- `POST` authorize, `prompt=create` and `login_hint`
- Back-channel logout per browser session (`sid`)
- Forseti pages for Hydra errors, sign-out and registration

### Changed
- `prompt=none` never shows a page and returns errors to the app
- Remembered and first-party consents allow silent sign-in
- Verified signups continue to the app or invite they started from
- The internal listener has its own forwarded-for trust flag, off by default
- OAuth clients without a Forseti metadata row (created with `hydra create oauth2-client` and not reconciled) receive only the Default organization in the `orgs` claim; register clients through Forseti or run `forseti reconcile-client-metadata` after creating them

## [0.2.10] - 2026-09-22

### Security
- Anyone could register an unverified allowlisted address and become an operator
- `prompt=login` and `max_age` never re-authenticated anyone
- Linux `force_mfa` hosts were unlocked by a days-old second factor
- A tenant's SAML identity provider could take over an existing member's account
- The administrator-reviewed badge showed for clients nobody had reviewed
- Apps could quietly widen the audiences they may request
- Invite, claim and SSO tokens were written to the log stream
- Setting an offline passphrase was an unbounded Argon2id call
- The SSRF guard missed several reserved ranges and honoured `HTTP_PROXY`
- Organization-set logout URIs were never SSRF-checked
- Invites and claim emails could be sent to one address without limit
- A crafted app link could repin a user's organization for a month
- A CIMD document could overwrite an OAuth client Forseti did not track
- A panic in a handler dropped the connection instead of erroring

### Changed
- Admin access requires a *verified* allowlisted address; an unclaimed entry grants nothing
- `prompt=login` and `max_age` are honoured, so apps sending them will see a login screen
- Linux `force_mfa` measures freshness from the second factor, not the token
- SAML confirms a matching existing account with the user's own credential first
- SAML provisions new users only on an organization's verified domain
- Only operator-created OAuth clients auto-approve or carry the administrator badge
- **Before upgrading, run `forseti reconcile-client-metadata`** to stamp existing operator clients
- `config check` fails on a missing Kratos verified-address hook, Hydra DCR, and placeholder secrets
- New limits on offline-passphrase saves, invites and claim emails

## [0.2.9] - 2026-09-20

### Security
- Org owners could mint recovery codes for co-members and take their accounts
- Org owners could create OAuth clients that skip the consent screen
- Team rename, delete and membership weren't bound to the org in the URL
- Org overview and branding were readable by non-members
- Handoff trusted any OAuth client, including self-registered ones
- SAML login handed the browser a 15-minute recovery link
- Invite and one-shot-reveal tokens were stored in plaintext
- CIMD client registration had no ceiling
- `X-Real-IP` was attacker-controlled on a short forwarded-for chain
- The NSS resolver aborted sshd and sudo on an interior NUL
- The Linux client pinned a vulnerable rustls (RUSTSEC-2026-0285)

### Changed
- Identity and session admin pages are operator-only; `?org=` no longer admits owners
- Org-created OAuth clients are limited to their own org's registered audiences
- New `[oauth.cimd].max_clients` and `max_clients_per_host`

## [0.2.8] - 2026-09-19

### Fixed
- Sign-in left the user on a blank page when an app redirected on past its own callback (Tailscale, and any app like it)

### Changed
- Consent and logout hand back to Hydra with a page instead of a redirect, so an app's own navigation is no longer the browser's business
- OAuth apps no longer widen the sign-in page's `Content-Security-Policy`

## [0.2.7] - 2026-09-19

### Security
- rustls accepted TLS 1.3 handshake messages at the wrong encryption level (RUSTSEC-2026-0285)

## [0.2.6] - 2026-09-19

### Added
- Tailscale app template for the OAuth2 client picker
- Operator guide covers Tailscale custom OIDC, including WebFinger

## [0.2.5] - 2026-09-09

### Changed
- The username form is always on `/settings/profile`, no longer behind `[profiles].enabled`
- `preferred_username` ships with the `profile` scope regardless of that setting
- Username and public profile save independently

## [0.2.4] - 2026-09-05

### Fixed
- The image's css stage ignored a failed Tailwind download
- The NSS module pulled the unmaintained `paste` crate

## [0.2.3] - 2026-09-05

### Added
- `[proxy].trusted_hops` picks the client from the forwarded-for chain
- `[database].max_connections` and `acquire_timeout_secs`

### Changed
- Licences signed by the shop's web key are accepted alongside the root key
- The host client reads its daemon socket path from the binary, not the environment

### Security
- The host client rejected malformed POSIX names only at the server
- Outbound fetches followed redirects and could buffer an uncapped body
- Client-supplied `client_uri` and `logo_uri` were rendered unchecked

## [0.2.2] - 2026-08-09

### Fixed
- A CIMD client never picked up a second resource server's scopes

## [0.2.1] - 2026-08-04

### Fixed
- Repeat consent duplicated a client's registered audience on every grant

## [0.2.0] - 2026-08-04

### Added
- MCP clients connect via CIMD (URL client IDs), no registration step
- Resource registry with admin UI replaces the audience config allow-list
- Forseti can front Hydra's issuer: augmented discovery plus a `/hydra` proxy
- Consent shows a CIMD client's host as its primary identity

### Changed
- Client audiences are trusted only from admin-created records

### Removed
- Dynamic Client Registration (RFC 7591) and initial access tokens

### Fixed
- Client metadata rows failed to load on Postgres deployments

## [0.1.23] - 2026-08-04

### Added
- `[oauth].allowed_resource_audiences` binds RFC 8707 `resource` to the token audience
- Dynamically registered clients get those audiences pre-registered

## [0.1.22] - 2026-08-03

### Added
- `[security].extra_form_action` for sign-in destinations Forseti can't derive

### Security
- A registered redirect URI could inject a directive into the sign-in page's CSP

### Fixed
- Sign-in didn't return to the app when consent was skipped
- Second-factor sign-in stalled on the challenge page
- Social sign-in buttons never left the sign-in page
- Linking an upstream provider from settings was blocked the same way

## [0.1.21] - 2026-08-02

### Changed
- All dependencies updated to their latest releases

## [0.1.20] - 2026-08-01

### Fixed
- No container image was published for 0.1.18 or 0.1.19

## [0.1.19] - 2026-08-01

### Fixed
- Granting consent left the browser on an unchanged page (0.1.18 only)
- Confirming an RP-initiated logout had the same failure (0.1.18 only)

## [0.1.18] - 2026-08-01

### Added
- Cancel a Linux login that was started for another account

### Security
- Consent and device approval are bound to the signed-in session
- Enrolled Linux hosts no longer receive Hydra's device code
- The Linux PAM OAuth client can no longer be made public

### Fixed
- Concurrent client registration reported a valid token as spent
- Last-owner protection failed in organizations above 500 members

## [0.1.17] - 2026-07-31

### Added
- Ten UI languages: English, German, French, Spanish, Italian, Portuguese, Russian, Thai, Arabic and Chinese (Simplified)
- User-chosen username, emitted as the `preferred_username` claim
- Profile language picker lists every shipped locale

### Changed
- Google and Apple email verification carries into Kratos, skipping verification mail
- Microsoft `organizations` and `consumers` pseudo-tenants are now refused

### Fixed
- Only English and German could be saved as a language preference
- Legal-page strings were missing from the seven non-English/German locales

## [0.1.16] - 2026-07-30

### Added
- Sign in with Apple, via `forseti config oidc enable apple`
- Apple brand mark on the sign-in button

## [0.1.15] - 2026-07-26

### Added
- Per-client logo, uploaded by an operator and shown on the consent screen

### Security
- `return_to` values carrying control characters are rejected
- Split cookie headers are joined before parsing
- Claim-email decoy path now mirrors the real write

## [0.1.14] - 2026-07-19

### Added
- OAuth `organization_id` pin accepts an org slug as well as an id
- Non-members are offered a one-time join into a pinned public org during app login
- Sign-in link on the public org landing page

### Changed
- Public org landing note now points to on-page sign-in/register

## [0.1.13] - 2026-07-18

### Added
- `[oauth].login_session_remember_for` to configure Hydra's login SSO session lifetime (defaults to 24h)

### Fixed
- Authorized apps no longer disappear after an hour; a remembered consent grant now persists until revoked

## [0.1.12] - 2026-07-17

### Security
- Secret-holding config values (cookie secret, PAM client secret, metrics scrape token, audit webhook tokens) are redacted in debug output
- Webhook signing key and the SQLite database (plus `-wal`/`-shm`) are created with owner-only (0600) permissions; previously both were briefly or permanently world-readable under the default umask
- Anonymous client registration (`POST /oauth2/register`) now also has a global rate limit, configurable via `[oauth].dcr_global_rate_per_minute` / `dcr_global_rate_per_hour` (defaults 40/400)
- The default audit IP-pseudonymization salt is now derived from the cookie secret instead of the public instance URL, which made de-pseudonymization feasible from a log dump alone. Pseudonymized IPs in existing audit rows won't correlate with new ones, and rotating the cookie secret rotates them again; set `[audit].ip_salt` to opt out (a boot warning reminds you)
- Tailwind CLI downloads in the container build and the release workflow are now pinned by checksum

### Changed
- `/admin/status` probes Kratos and Hydra concurrently, so the page loads quickly even when an upstream is down
- The dead-letter list on `/admin/webhooks` is capped at 500 rows

### Fixed
- A replaced or removed org logo could keep being served from the in-process cache indefinitely
- Anonymous requests (e.g. to a public org logo) no longer trigger a needless Kratos session lookup
- Consent-session pagination no longer stops early on an unexpected Hydra `Link` header part, which could have left some sessions out of the account-deletion webhook fan-out
- PAM module: opaque FFI handle types switched from empty enums to the sound `repr(C)` pattern
- Org branding and theme changes are now recorded in the audit log
- Malformed consent submissions render a friendly error instead of a raw deserialization message

## [0.1.11] - 2026-07-13

### Added
- `forseti config` interactive menu and non-interactive subcommands: enable/disable OIDC sign-in providers, rotate/prune the audit webhook token and Kratos/Hydra secrets, set courier SMTP, restore from backups, `status` view
- Audit webhook token accept-list for zero-loss rotation
- `config check` lints for OIDC providers, mappers, flow hooks, secret lists, and config.toml consistency

### Changed
- CLI parsing moved to clap; unrecognized subcommands now error instead of starting the server
- `config init` templates are comment-free; rationale moved to the operator guide and the CLI's own descriptions

### Fixed
- Container image failed to build since the legal pages landed: the build stage never copied `assets/`, so ghcr was stuck at 0.1.8

## [0.1.10] - 2026-07-10

### Added
- Operator-editable legal pages: `/privacy`, `/terms`, `/imprint`, with per-locale overrides
- Social login and linked-providers page show provider names and brand icons

### Fixed
- Translated UI was broken in the container image: locales weren't bundled

## [0.1.9] - 2026-07-09

### Added
- POSIX provisioning: searchable identity picker, accept a UUID or an email
- Edit an enrolled host after enrollment
- Scope a host to any of several org groups, not just one
- "Use a different account" on the OAuth consent screen, to re-authenticate as someone else
- OIDC `groups` claim: a client granted the `groups` scope receives the user's active-org team slugs (flat array) in the ID token and userinfo, for downstream role mapping (e.g. Parseable, Grafana, ArgoCD).
- Per-organization theming: brand colors and a preset applied to login, consent, and registration
- Three built-in themes (default, midnight, cyberpunk) with auto-derived dark-mode variants
- Public per-org login landing page at `/o/{slug}`, owner-enabled from org branding settings
- Org owners can upload a logo image (PNG/JPEG/WebP, max 256 KB) from the branding page, validated by magic bytes
- The authenticated app is white-labeled by the active organization's theme
- Tenant logos render on login, registration, and the public landing page

### Changed
- Grouped the admin and settings navigation into labelled sections
- Team slugs are now immutable after creation; renaming a team changes its display name only.
- Outbound mail (org invites + claim-email) now goes through polymail: the `[smtp]` config section becomes `[email]` with a `provider` field, adding Lettermint, Postmark, and SendGrid alongside SMTP. Secrets inject via env (`FORSETI_EMAIL__TOKEN` / `__API_KEY` / `__PASS`). SMTP fields renamed (`scheme` to `tls` with `none`/`start_tls`/`implicit`, `username`/`password` to `user`/`pass`, `from` to `from_address`); the `skip_tls_verify` escape hatch is dropped.

### Security
- Safe response headers: X-Content-Type-Options, X-Frame-Options, minimal CSP
- Reserved and lookalike organization-name denylist on create and rename
- Operator trust-anchor on themed pre-auth pages; audit log for public-login and logo changes
- Enforce the configured `[posix].offline_min_len` when minting offline verifiers
- POSIX rate limiters no longer trust `X-Forwarded-For` behind an untrusted proxy

### Fixed
- Login-screen sign-out hit a CSRF 403 on the account-switch path
- "Revoke access" on Authorized apps failed against Hydra v2 (it sent a client id and the revoke-all flag together, which Hydra rejects with a 400)
- Offline-passphrase hashing blocked the async runtime while computing Argon2
- Concurrent POSIX uid/gid allocation could collide; a team's gid could change after being served
- Offline verifier sync silently dropped accounts past 500 per org
- Offline audit uploads acknowledged events that failed to persist

## [0.1.8] - 2026-06-24

### Added
- Linux host authentication (preview): provision Kratos identities into POSIX accounts; enrolled hosts resolve passwd/group/SSH keys
- Interactive Linux login via the OAuth 2.0 Device Authorization Grant (RFC 8628), with `force_mfa` AAL2 enforcement
- Offline Linux login with a dedicated passphrase when the server is unreachable
- `forseti-unix` host client — daemon, NSS module, `pam_forseti.so`, Guix packaging
- Per-host seat cap on provisioned accounts; resolution is never license-gated

### Security
- PAM account stack fails closed on a daemon outage; local/root logins unaffected
- Panic-guarded PAM entrypoints; daemon socket bounded before auth
- Unique device `user_code`; id_token audience pinned to the PAM client; device-auth refuses an empty client secret
- Org member removal now revokes the member from the org's POSIX group
- A `[security].cookie_secret` under 32 bytes now hard-fails boot

### Fixed
- Identity deletion purges POSIX rows at every path; hourly reconcile sweep catches out-of-band deletes
- Expired commercial license re-evaluated hourly, not only at restart
- Org-invite invalid-email redirect used the org id instead of its slug

## [0.1.7] - 2026-06-20

### Added
- Two-factor authentication is enforced at login — once an identity has a second factor, every login (including to connected apps) requires it; driven by Kratos `required_aal: highest_available` on both the session and settings flows
- Recovery codes as the 2FA break-glass — the 2FA page and dashboard warn when you have a second factor but no recovery codes, so losing a device can't lock you out
- `config-check` / `config-init` operator CLI — lint a Kratos/Hydra config against the recommended (security-critical) settings, or generate a fresh pair with CSPRNG-minted secrets
- Sole owners of an organisation with other members can no longer delete their own account — they're asked to transfer ownership first, so an org is never orphaned

### Changed
- Self-host the Geist / JetBrains Mono web fonts instead of loading them from Bunny Fonts — no third-party request, and preloading kills the font-swap flash on page load

### Fixed
- Static assets (provider logos, theme toggle script) 404'd in the Docker image — the runtime stage only copied `styles.css`, not the rest of `static/`
- Dashboard "Active Sessions" tile read 0 with one session signed in — it didn't count the current session, which Kratos's `/sessions` list omits
- Embedded static assets weren't refreshed when files changed — `include_dir!` contents aren't tracked by cargo, so a newly-added asset (e.g. the theme toggle script) 404'd until a clean rebuild; a build script now re-embeds on change
- "Remove security key" buttons on the 2FA page rendered inconsistently — one filled, the rest outlined; they're now uniform

## [0.1.6] - 2026-06-19

### Added
- App-template logos on the client picker and list — known apps show their logo (grayscale, colour on hover) instead of a letter tile
- 18 more "popular app" client templates: Vaultwarden, Discourse, Apache Superset, WordPress, Penpot, NetBox, Jenkins, Rocket.Chat, Seafile, Actual Budget, Audiobookshelf, Mealie, Matomo, Rancher, OpenProject, Plane, Mattermost, and Atlassian Data Center
- `/admin/status` counters for Kratos audit-webhook rejections and freshness anomalies

### Fixed
- Kratos audit webhook no longer aborts self-service flows on slow 2FA enrollment

## [0.1.5] - 2026-06-18

### Added
- Dark / light / system theme, selectable from the top bar (defaults to system, following the browser)

## [0.1.4] - 2026-06-10

### Added
- Enterprise SAML SSO via a Jackson / Ory Polis bridge (commercial)

### Changed
- License grace window fixed at 30 days read-only after expiry

### Docs
- Commercial-feature docs consolidated under `docs/commercial/`

## [0.1.3] - 2026-06-09

### Added
- App templates on the new-client page — a "Popular apps" group pre-fills the form for ~23 known apps (GitLab, Nextcloud, Grafana, …) with their redirect URIs, scope, and auth settings
- Connection-details card on the client detail page showing the issuer, OIDC endpoints, and a labelled client ID to paste into the app
- Labelled one-shot secret reveal after client creation, with a short explainer for the RFC 7592 registration access token

## [0.1.2] - 2026-06-01

### Added
- cargo-deny advisory scan in CI
- Trivy image scan reporting CVEs to the GitHub Security tab

### Changed
- Docker base image: Debian 12 (bookworm) → 13 (trixie)
- CI GitHub Actions updated to latest versions

## [0.1.1] - 2026-05-31

### Changed
- Normalised HTML template formatting (djLint)

## [0.1.0] - 2026-05-30

### Added
- Initial release
