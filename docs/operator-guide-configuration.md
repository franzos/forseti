# Configuration reference

Forseti loads configuration from `config.toml` (or the path in `$FORSETI_CONFIG_PATH`) and overlays environment variables prefixed with `FORSETI_`. Section separator is a double underscore: `FORSETI_KRATOS__PUBLIC_URL` sets `kratos.public_url`.

An unknown key inside a section is a hard error: the server and every CLI verb exit non-zero, naming the key and its section. Keys that belong to the other backend (`[kratos]`, `[hydra]`, `[audit].webhook_token`, the native `[identity]` keys) are accepted on every build, so one file works across builds. An unknown top-level key in the file logs a warning and is ignored.

The authoritative schema is `src/config.rs`. The example file is `config.example.toml`. Every key both builds read follows; `[kratos]` is in the [Kratos guide](./operator-guide-kratos.md#kratos), and the `[identity]` keys only the native build reads are in the [native guide](./operator-guide-native.md#identity-configuration).

## `[hydra]`

Hydra build only; the built-in OAuth build does not read it (see [Built-in OAuth server](./operator-guide-native-oauth.md#configuration)).

| Key          | Type   | Default | Description                              |
|--------------|--------|---------|------------------------------------------|
| `public_url` | string | —       | Hydra's public URL as reachable from Forseti (token endpoint, JWKS, OAuth2 endpoints). Forseti fetches Hydra's discovery document from here, so when the proxy routes `{issuer}/.well-known/openid-configuration` to Forseti, point this at Hydra directly (e.g. `http://hydra:4444`) and set `issuer` to the browser-facing URL. Through the proxy, the fetch lands on Forseti itself and recurses until it runs out of file descriptors. `forseti-config check` warns when it has the origin of `[self].url`. |
| `admin_url`  | string | —       | Server-only Hydra admin URL. Used to fetch and accept login/consent/logout challenges. |
| `issuer`     | string | unset (falls back to `public_url`) | Hydra's advertised issuer (`urls.self.issuer` in `hydra.yml`) when it differs from `public_url` — the normal case behind a front proxy, e.g. `https://accounts.example.com/hydra`. Drives the CSP `form-action` origin, the path-insertion well-known discovery routes, and the CIMD shim's redirect base. Type it exactly as in `hydra.yml`, trailing slash included: it is signed into [account deletion notices](#account-deletion-notices). See [Fronting the issuer](./operator-guide-mcp.md#fronting-the-issuer-front-proxy-vs-haproxy). |
| `front_proxy`| bool   | `false` | Reverse-proxy `GET/POST /hydra/{path}` on Forseti's public listener to `public_url`, so Forseti itself owns the issuer origin (single-binary deployments, the dev playground). Redundant when an external proxy (haproxy) already routes `/hydra/` to Hydra; it does no harm there, since those requests never reach Forseti. |

## `[self]`

| Key   | Type   | Default | Description                                                              |
|-------|--------|---------|--------------------------------------------------------------------------|
| `url` | string | —       | Forseti's own externally reachable URL. Used to build `return_to` round-trips. On the built-in OAuth build also the issuer, so it must be an http(s) origin with no path, query, fragment or userinfo. |

## `[security]`

| Key                | Type   | Default            | Description                                                            |
|--------------------|--------|--------------------|------------------------------------------------------------------------|
| `cookie_secret`    | string or list of strings | ephemeral per-boot (default build); required (any build with a native backend) | Seeds the HMAC keys for every Forseti-signed cookie. On the native identity build also the key material for stored TOTP secrets and one-time codes, on the built-in OAuth build for the sealed signing key. Long random secret. With a list, the first entry seals, signs and MACs; every entry opens and verifies. |
| `frame_ancestors`  | string | `"'self'"`         | CSP `frame-ancestors` on every public_app response. `"'none'"` blocks framing entirely. |
| `x_frame_options`  | bool   | `true`             | Also emit `X-Frame-Options: SAMEORIGIN` for older browsers.            |
| `extra_form_action` | list of strings | `[]`      | Extra origins for the CSP `form-action` directive. Needed for an upstream OIDC provider added to `kratos.yml` by hand, or a host a provider bounces through. On the native build, for a configured provider whose authorization endpoint is on another host than its `issuer`. |

`cookie_secret` is the root key behind the HMAC for Forseti's signed cookies (one-shot flash, `active_org` switcher, `forseti_app_referrer` handoff, `forseti_claim_link` resource-claim link, CSRF double-submit). Each cookie derives its own key from this secret plus a per-use domain-separation salt (see `src/flash.rs`, `src/orgs/cookie.rs`, `src/handoff/cookie.rs`).

Generate one with `openssl rand -hex 32` (a hex string is decoded to bytes; anything that isn't valid hex is taken as raw UTF-8 bytes). The decoded key must be at least 32 bytes or Forseti hard-fails at boot, and so does the commented example value from `config.example.toml`. Override via `FORSETI_SECURITY__COOKIE_SECRET`.

A list (`cookie_secret = ["<new>", "<old>"]`) applies these rules to every entry and also refuses an empty or duplicate entry. The first entry seals stored secrets, signs cookies and MACs codes; a value made under any entry still opens or verifies. Values that are derived again instead of stored (the upstream sign-in PKCE verifier, the resource-claim link PKCE pair, and the audit `ip_salt` fallback) use the first entry only, so an upstream sign-in or claim link in flight when the first entry changes fails once.

On the default build (Kratos and Hydra), when unset, Forseti generates a 32-byte ephemeral key per process and logs a warning. That means flash, active-org, and app-referrer cookies don't survive a restart, and separate instances can't validate each other's cookies, so **set `cookie_secret` in production** and on any multi-instance deployment. On that build none of these are the session cookie (that's Kratos's), and none are catastrophic on their own (the flash banner is short-lived, the org cookie's selection is re-validated at use, the handoff cookie's `referrer_uri` is re-checked against the Hydra client), but a stable secret avoids the restart churn.

A build with either native backend refuses to boot without `cookie_secret`, because there the secret is durable key material. On the native identity build, replacing it outright makes stored TOTP secrets unreadable and invalidates outstanding codes, backup codes and logout links; see [`cookie_secret` is key material](./operator-guide-native.md#cookie_secret-is-key-material) and [Rotating the secret](./operator-guide-native.md#rotating-the-secret). On the built-in OAuth build, a stored signing key that opens under no entry stops Forseti at boot until the old secret is back in the list; see [`cookie_secret` and the signing key](./operator-guide-native-oauth.md#cookie_secret-and-the-signing-key).

CSRF protection uses a double-submit token (`src/csrf.rs`) keyed off the same secret; there's nothing extra to configure for it.

## `[brand]`

| Key             | Type   | Default            | Description                                                            |
|-----------------|--------|--------------------|------------------------------------------------------------------------|
| `name`          | string | `"Forseti"`     | Brand name shown in the header, page titles, and email templates.      |
| `support_email` | string | none               | Support address rendered in footer / error pages and in notice mail.   |
| `logo_url`      | string | none               | Optional logo URL. When omitted, the brand name is rendered as text.   |
| `consent_intro` | string | (localised sentence) | Intro paragraph rendered on `/oauth/consent` above the scope list. Unset, it follows the user's language; set, it's shown as written in every language. |
| `theme_preset`  | string | none               | Global theme preset applied to every page: `default`, `midnight`, or `cyberpunk`. Each derives its own dark-mode variant automatically. A per-org preset overrides this within that org's scope. |
| `brand_primary` | string | none               | Global primary brand colour (`#rrggbb`). Overrides the preset's primary. |
| `brand_on_primary` | string | none            | Foreground colour used on top of `brand_primary` (`#rrggbb`); set it to keep text legible on a custom primary. |
| `brand_secondary`  | string | none            | Secondary / accent brand colour (`#rrggbb`). |
| `operator_trust_anchor` | string | none | Operator identity shown on pre-auth cards (login, consent, device verify). The strongest anti-phishing lever against a tenant impersonating the operator brand — never set this from tenant-controlled input. |

## `[[apps]]`

Zero or more entries. Each renders a card on the dashboard's "Your apps" section. Omit the section to hide the dashboard block.

| Key           | Type   | Default | Description                                                                       |
|---------------|--------|---------|-----------------------------------------------------------------------------------|
| `name`        | string | —       | Card title.                                                                       |
| `description` | string | `""`    | One-line description under the title.                                             |
| `url`         | string | —       | Link target.                                                                      |

## `[database]`

Forseti-owned database. Separate from the Kratos/Hydra Postgres — schema isolation, independent backups, no risk of colliding with Ory's migrations. Both sqlite and Postgres are first-class backends.

| Key               | Type    | Default                  | Description                                                                                                                                          |
|-------------------|---------|--------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------|
| `url`             | string  | `"sqlite://./forseti.db"` | `sqlite://path/to/file.db` (or a bare path) for single-binary self-hosters; `postgres://user:pass@host/db?connect_timeout=5` for HA. URL scheme picks the backend. |
| `skip_migrations` | bool    | `false`                  | When `true`, the boot-time migration run is skipped. Use this when schema changes are gated through a deploy pipeline instead of the running binary. |
| `max_connections` | usize   | twice the CPU count      | Postgres pool ceiling. Ignored for sqlite, whose pool is fixed at 8 (one writer at a time is the point).                                              |
| `acquire_timeout_secs` | u64 | `30`                   | How long a request waits for a free pooled connection before failing with a pool error (surfaces as a 500) instead of hanging. Both backends. Pool connection create and recycle timeouts are fixed at 5 s. |

Defaulting to sqlite-next-to-the-binary is deliberate: clone, run, get a working Forseti with persistent state. Operators who want Postgres set `[database]` explicitly.

**Multi-instance sqlite footgun.** sqlite + multiple Forseti instances corrupts the database. Forseti can't see other instances, only deployment shape — so at boot it logs a `warn!` and surfaces a banner on `/admin/status` when the backend is sqlite *and* `self.url` is `https://` with a non-loopback / non-RFC1918 host. Switch to Postgres for any HA setup.

**Sqlite and the disk.** Forseti runs sqlite in WAL mode with `synchronous` at `FULL`, so a commit returns once the disk has it, and a power cut doesn't bring back a revoked session or a used refresh token. The price is one disk sync per commit, and commits run one at a time: a disk that syncs in 10 ms allows about 100 commits a second for the whole instance, and signing in to an app with a password on the native build takes about 14 of them. There is no key to relax this. When sign-ins queue behind the disk, use faster storage or Postgres.

**Per-process state in multi-instance deployments.** Postgres makes the database safe to share, but a few components are process-local, so running several instances changes their behavior:

- Webhook delivery: every instance runs its own outbox worker. Rows are claimed with a short lease before sending, so each row is delivered by exactly one worker; extra instances add polling, not duplicate deliveries.
- Rate limits: the per-IP and global buckets are in-memory, per instance. Behind a load balancer the effective limit is roughly the configured value times the instance count; size the configured limits with that in mind.
- Logo cache: each instance caches served org and client logos independently, up to 64 MiB, and keeps each entry for 60 seconds. After a logo is replaced or removed, the instance that handled the change drops its cached copy immediately; the others pick up the change within a minute.
- Domain-challenge email cooldown: the one-hour cooldown between ownership-challenge emails to a domain is tracked per instance, so N instances can send up to N challenge emails per domain per hour.

Migrations run on startup by default (`FORSETI_DATABASE__SKIP_MIGRATIONS=true` to opt out). The two backends carry parallel SQL files under `migrations/{sqlite,postgres}/`.

**Upgrading with a large audit table on Postgres.** Migration `20261219000000_audit_org_target_indexes` builds two indexes on `audit_events` with a plain `CREATE INDEX`, which blocks writes to that table until the build finishes. Requests that write an audit event wait for it, so on a table with millions of rows run the upgrade in a quiet window, or prune old rows with `forseti audit-prune` first. Sqlite holds its single write lock for the build either way.

The playground compose file ships a dedicated `portal-postgres` sidecar on `127.0.0.1:5450` (separate from the Kratos/Hydra postgres, per the design's schema-isolation goal). Smoke-boot the Postgres path with:

```bash
FORSETI_DATABASE__URL="postgres://portal:secret@localhost:5450/portal?connect_timeout=5" cargo run
```

## `[internal]`

| Key    | Type   | Default            | Description                                                                                                                          |
|--------|--------|--------------------|--------------------------------------------------------------------------------------------------------------------------------------|
| `bind` | string | `"127.0.0.1:8081"` | Bind address for the internal listener (the audit webhook receiver and the POSIX resolver). Never expose this on a public interface — see [Internal listener](./operator-guide.md#internal-listener). |

The `[posix]` table (uid/gid bases, default shell, home prefix, free-tier seat cap) is documented in [Linux authentication → `[posix]`](./operator-guide-linux.md#posix).

## `[email]`

Forseti-owned outbound mail (org invites + claim-email). On the Ory build Kratos's courier handles its own self-service mail separately, and this section is optional: omit it (or set `enabled = false`) and org invites are refused with "Invite email could not be sent", while the claim-email send logs and skips. On the native build it also carries the verification and recovery codes and is required: Forseti refuses to boot unless `enabled = true`. Backed by [polymail](https://github.com/franzos/polymail-rs): `provider` selects the transport and the remaining fields are that provider's credentials, flattened in directly under `[email]`.

Sender identity and switch:

| Key            | Type   | Default | Description                                                                                     |
|----------------|--------|---------|-------------------------------------------------------------------------------------------------|
| `enabled`      | bool   | `true`  | Master switch. When `false` (or the section is absent), Forseti logs the would-be recipient and returns without sending. |
| `from_address` | string | —       | From address. Falls back to `noreply@<self.url host>` when unset. Required when `enabled = true`. |
| `from_name`    | string | —       | Optional display name paired with `from_address`.                                               |
| `provider`     | string | —       | Transport: `lettermint`, `postmark`, `sendgrid`, or `smtp`.                                      |

Provider fields (only those matching the chosen `provider`):

| Provider     | Fields                                                                                                        |
|--------------|--------------------------------------------------------------------------------------------------------------|
| `lettermint` | `token` (source from `FORSETI_EMAIL__TOKEN` in prod)                                                          |
| `postmark`   | `token` (source from `FORSETI_EMAIL__TOKEN` in prod)                                                          |
| `sendgrid`   | `api_key` (note: not `token`; source from `FORSETI_EMAIL__API_KEY`)                                           |
| `smtp`       | `host`; `port` (optional, defaults per `tls`: 465 implicit, 587 start_tls); `tls` one of `none`/`start_tls`/`implicit` (default `implicit`); `user`; `pass` (source from `FORSETI_EMAIL__PASS`) |

Environment variables override TOML field by field (Figment, `FORSETI_` prefix, `__` for nesting), so leave secrets blank in the file and inject them at runtime. polymail refuses to send SMTP credentials over `tls = "none"`, and Forseti fails startup on an enabled provider with a blank token / missing `from_address`.

## `[webhook]`

Outbound webhook signing (today: account-deletion fan-out, signed as RFC 8417 Security Event Tokens). Receivers verify via the JWKS at `/.well-known/webhook-jwks.json`. The delivery keys below also schedule the native build's async [flow hooks](./operator-guide-native.md#async-hooks), which are not signed.

| Key                | Type   | Default                          | Description                                                                                                                                                |
|--------------------|--------|----------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `signing_key_path` | string | `"data/webhook-signing-key.pem"` | On-disk PEM (PKCS#8) private key of the `signing_alg` type: Ed25519 for `EdDSA`, P-384 for `ES384`. When missing on boot, Forseti auto-generates a fresh key of that type, writes it `0600`, and logs a warning — back it up. An existing key file with any group or other permission bit still loads, with a warning to `chmod 600` it. A file at this path that isn't a valid PKCS#8 PEM key of that type is a hard startup error, and so is a valid key of the other type (the message names both) — remove or replace it. |
| `signing_alg` | string | `"EdDSA"` | `"EdDSA"` (Ed25519, RFC 8037) or `"ES384"` (ECDSA on P-384 with SHA-384); any other value stops the server at boot. The SET header carries this `alg`. With `EdDSA` the `kid` is the first 16 characters of base64url(SHA-256(public key)); with `ES384` it is the RFC 7638 thumbprint of the public JWK, and the JWKS publishes the key as `{"kty": "EC", "crv": "P-384", "x", "y", "use": "sig", "alg": "ES384", "kid"}`. |
| `verification_jwks_path` | string | unset | A JWKS file (`{"keys": [...]}`) of public keys published at `/.well-known/webhook-jwks.json` after the signing key; nothing is signed with them. Each key needs a unique `kid` other than the signing key's, a `kty` of `RSA`, `EC` or `OKP`, and no private members (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`); anything else is a hard startup error. Unset publishes the signing key alone. |
| `tick_seconds`        | u64 | `5`     | How often the delivery worker polls the outbox. 1 to 3600. |
| `max_attempts`        | i32 | `12`    | Delivery attempts before a row is dead-lettered. 1 to 64. |
| `max_age_hours`       | i64 | `72`    | A row queued or last requeued longer ago than this is dead-lettered regardless of attempts. At least 1. |
| `backoff_cap_seconds` | i64 | `21600` | Ceiling on the exponential retry backoff. At least 60. |
| `claim_lease_seconds` | i64 | `60`    | How long a worker's claim hides a row from other workers. 15 to 3600. |

A value outside its range stops the server at boot.

`webhook_outbox` keeps a delivered row for 30 days after delivery and an aborted row (the account deletion failed) for 30 days after it was queued; a background task deletes older ones every minute. A delivered [flow-hook](./operator-guide-native.md#flow-hooks) call (native build) keeps its row without the body it sent. Dead-lettered rows stay until an admin requeues or discards them on `/admin/webhooks`. The 30 days are fixed, not a config key.

### Account deletion notices

When an identity is deleted, Forseti sends a signed notice to the `account_deletion_url` of every client the user has authorized and not revoked. Set the URL on the client's page; the Stackpit, Formshive and Sortello templates fill it in. The format and the answers a receiver gives are in the [integration guide](./integration-guide.md#account-deletion-webhooks).

- Disabling the identity, removing its password or ending its sessions also ends grants, but the app is still told when the identity is deleted later. An app goes off the list when the user revokes it at `/settings/authorized-apps` or when you delete the client. That page therefore also lists apps without a live grant.
- On the Hydra build the notice names the user by `[hydra].issuer` (else `[hydra].public_url`), exactly as you typed it. It must equal `urls.self.issuer` in `hydra.yml`, trailing slash included. If it doesn't, receivers refuse every notice with `access_denied`.
- Stackpit and Sortello look for Forseti at the origin of their OIDC issuer: `https://accounts.example.com` for the issuer `https://accounts.example.com/hydra`. With Hydra on a subdomain or port of its own they can't receive notices.
- A dead-lettered notice shows the last HTTP status on `/admin/webhooks`, with the receiver's error code if it sent one, such as `HTTP 400 Bad Request: invalid_audience`. Fix the cause and requeue it, or remove the account in the app by hand and discard it.

### Third-party apps after a deletion

No free edition of the apps below reacts to a deletion at Forseti, so the account there stays until an admin of the app removes it. A browser that is signed in to Forgejo, GitLab, Grafana or Mattermost stays signed in too, because Forseti has no back-channel logout address to call there.

| App | What stays | How an admin clears it | What the user sees after signing up again with the same address |
|---|---|---|---|
| Forgejo 16 | The account, and a signed-in browser | `forgejo admin user delete --username <name>`; `--purge` also deletes the user's repositories, organizations and comments ([command line](https://forgejo.org/docs/latest/admin/command-line/)) | "Link to an existing account", which asks for the old account's password |
| Gitea (from its documentation) | The account | `gitea admin user delete --username <name>`; `--purge` also deletes the user's repositories, comments, packages, organization memberships and any organization they were the last owner of ([command line](https://docs.gitea.com/administration/command-line)) | A sign-in to the old account before the two are linked, with the default `ACCOUNT_LINKING = login` ([configuration](https://docs.gitea.com/administration/config-cheat-sheet)) |
| GitLab CE 19.7 | The account, and a signed-in browser | Admin > Instance overview > Users, the user's Account tab: "Delete user" moves the contributions to a ghost user, "Delete user and contributions" deletes them ([delete an account](https://docs.gitlab.com/user/profile/account/delete_account/)) | "An account already exists with the email address", and a sign-in with the old account's credentials to connect the two |
| Nextcloud 35, user_oidc 8.13 | The account and its files. A signed-in browser is signed out with the built-in OAuth server and stays signed in with Hydra, whose logout token has no `exp` | `occ user:delete <uid>`, with the uid from `occ user:list` ([user commands](https://docs.nextcloud.com/server/stable/admin_manual/occ_users.html)). Comments have to be deleted by hand first ([data subject requests](https://docs.nextcloud.com/server/stable/admin_manual/gdpr/subject_rights.html)) | A new account next to the old one |
| Grafana 13 | The account, and a signed-in browser | Administration > Users and access > Users, then delete the user ([user management](https://grafana.com/docs/grafana/latest/administration/user-management/server-user-management/)) | "Login failed", with "User sync failed", and no way in |
| Matrix Synapse | The account, its rooms and messages. Its access tokens end when `backchannel_logout_enabled` is on | `POST /_synapse/admin/v1/deactivate/<user_id>`, with `"erase": true` to hide the messages from people who join later. Uploaded media and the link to the old sign-in stay ([user admin API](https://element-hq.github.io/synapse/latest/admin_api/user_admin_api.html)) | A new account under another Matrix ID |
| Mattermost 12.2 | The account, and a signed-in browser | Deactivate the user in the System Console ([user management](https://docs.mattermost.com/administration-guide/configure/user-management-configuration-settings)). To delete for good, set `ServiceSettings.EnableAPIUserDeletion` to `true` in `config.json` and call `DELETE /api/v4/users/<id>?permanent=true` ([configuration](https://docs.mattermost.com/administration-guide/configure/environment-configuration-settings)) | "There is already an account associated with that email address", and no way in |
| Vaultwarden | The account and its vault | Delete the user on the admin page ([admin page](https://github.com/dani-garcia/vaultwarden/wiki/Enabling-admin-page)) | "Existing SSO user with same email", and no way in |
| Immich 4.0.1 | The account and its library. A signed-in browser is signed out | Administration > Users, delete in the user's menu. The library goes after 7 days by default, or at once with "Queue user and assets for immediate deletion" ([user management](https://docs.immich.app/administration/user-management/)) | "OAuth authentication failed", and no way in |

A new sign-up is a new user, even with the same address: it gets another `sub`, and the old username [stays reserved](./operator-guide.md#usernames). Don't turn on linking by email or name to get around the messages above, for example `ACCOUNT_LINKING = auto` in Forgejo and Gitea or `oauth_allow_insecure_email_lookup` in Grafana: it hands the old account to whoever holds the address or name.

### Rotating the webhook signing key

Rotation is a stop-replace-restart procedure. Forseti signs every SET with whatever key it loaded at boot, and `kid` is derived deterministically from the public key, so a key swap means a new `kid`. To keep the old key verifiable while receivers catch up, put its public JWK (copy it from `/.well-known/webhook-jwks.json` before the swap) in the file named by `verification_jwks_path`; remove it once the outbox holds no SET signed with it.

SETs are signed when the event is queued, and a retry sends the stored token unchanged. At boot Forseti reads the `kid` of every queued, undelivered SET (`PENDING` or `CONFIRMED`, not yet delivered) and refuses to start when one isn't published by the signing key or `verification_jwks_path`, naming the `kid`. So a swap can't leave a queued SET whose key receivers can't find: publish the old key, or go back to it until the outbox drains.

Moving to another key or algorithm (for example from `EdDSA` to `ES384`) without a gap for receivers:

1. Generate the new key as a PKCS#8 PEM (ES384: `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out new.pem`; EdDSA: `openssl genpkey -algorithm ed25519 -out new.pem`; then `chmod 600 new.pem`), and publish its public JWK through `verification_jwks_path`. Its `kid` must be the one Forseti will derive once it signs with the key, or receivers' cached JWKS won't match. Forseti has no command that prints a key's JWK, and `/.well-known/webhook-jwks.json` only shows the key it signs with, so build the JWK from the PEM with OpenSSL and coreutils' `basenc`:

   ```sh
   b64u() { basenc --base64url -w0 | tr -d '='; }

   # ES384: the public point is the last 96 bytes of the DER public key; kid is the RFC 7638 thumbprint
   openssl pkey -in new.pem -pubout -outform DER | tail -c 96 > pub.bin
   x=$(head -c 48 pub.bin | b64u); y=$(tail -c 48 pub.bin | b64u)
   kid=$(printf '{"crv":"P-384","kty":"EC","x":"%s","y":"%s"}' "$x" "$y" | openssl dgst -sha256 -binary | b64u)
   printf '{"kty":"EC","crv":"P-384","x":"%s","y":"%s","use":"sig","alg":"ES384","kid":"%s"}\n' "$x" "$y" "$kid"

   # EdDSA: the public key is the last 32 bytes; kid is the first 16 characters of base64url(SHA-256(key))
   openssl pkey -in new.pem -pubout -outform DER | tail -c 32 > pub.bin
   kid=$(openssl dgst -sha256 -binary pub.bin | b64u | cut -c1-16)
   printf '{"kty":"OKP","crv":"Ed25519","x":"%s","use":"sig","alg":"EdDSA","kid":"%s"}\n' "$(b64u < pub.bin)" "$kid"
   ```

   Put the printed object in the file's `keys` array.
2. Restart Forseti and wait out the JWKS cache time receivers use (the endpoint sends `max-age=86400`, a day).
3. Switch `signing_alg` and `signing_key_path` to the new key, move the old key's public JWK into `verification_jwks_path` in place of the new one, and restart.
4. Remove the old JWK from `verification_jwks_path` once no outbox row signed with it remains (rows are delivered or dead-lettered within `max_age_hours`, 72 by default, of being queued or requeued), and restart.

A plain swap of the same algorithm, without publishing the new key first:

1. Generate a new PEM (PKCS#8, of the `signing_alg` type) out-of-band, or just delete the existing file and let Forseti regenerate on boot.
2. Stop Forseti.
3. Replace `data/webhook-signing-key.pem` (mode `0600`, owned by the service user).
4. Start Forseti. It serves the new public key and its `kid` at `/.well-known/webhook-jwks.json`.

**In-flight deliveries** queued before the swap are already signed with the old `kid` and stay in the outbox; Forseti starts only with the old public JWK in `verification_jwks_path`, or after `webhook_outbox` has drained (`SELECT count(*) FROM webhook_outbox WHERE kind = 'set' AND state IN ('PENDING', 'CONFIRMED') AND delivered_at IS NULL` returns 0; delivered rows keep the `CONFIRMED` state). Receivers that cache JWKS aggressively and don't refetch on a `kid` miss reject SETs under the new `kid` until their cache expires; use the four-step order above for them.

Keep at least one backup of the previous key for forensic verification of historical SETs. Don't reuse `kid`s.

## `[oauth.scope_descriptions]`

Map of scope name to human-readable description, surfaced on `/oauth/consent`. A scope with no description here and no built-in one shows as its raw scope name, so with an empty table the consent screen lists raw names for every custom scope. The keys are also part of the CIMD scope allowlist: a CIMD client can only get a custom scope onto its Hydra row when the scope is a key here, an entry in `[oauth.cimd].client_scope_extra`, in the client's own metadata document, or in the stored `scopes_supported` of the registry row the request's `resource=` names (see [Scope allowlist](./operator-guide-mcp.md#cimd-zero-config-client-onboarding)). Keys here apply to every resource; registry scopes apply to their own resource only. List step-up scopes, and the scopes of resource servers without RFC 9728 metadata, here. A key makes the scope global, not only a label: every CIMD client may get it onto its ceiling, and consent grants it for any audience instead of only for tokens naming its resource. When a registry row's stored scopes gain names with neither a key here nor a built-in description, Forseti logs a warning naming them, since `forseti-config check` can't see registry scopes; describe one here only if it should apply to every resource. Example:

```toml
[oauth.scope_descriptions]
openid         = "Sign you in with your account"
email          = "Access your verified email address"
profile        = "View your basic profile (name)"
# `offline_access` is the OIDC Core 1.0 §11 standard name. `offline` is a
# Hydra-ism kept as a back-compat alias — both map to the same "issue a
# refresh token" semantics. Prefer `offline_access` for new clients.
offline_access = "Stay signed in by issuing refresh tokens"
offline        = "Stay signed in by issuing refresh tokens"
```

## `[oauth]` — audience policy

| Key                        | Type     | Default          | Description                                                                                                                                                |
|----------------------------|----------|------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `allowed_resource_audiences` | string[] | `[]`           | **Deprecated.** The consent-time audience allow-list lives in the [resource registry](./operator-guide-mcp.md#the-resource-registry-adminresources) now, managed at `/admin/resources`. Entries still listed here are imported into the registry once at startup (idempotent, `created_by = 'config-import'`) and a deprecation warning is logged; the values are never read at consent time. Cutover: deploy, verify the rows appear at `/admin/resources`, then delete the key. |

## `[oauth]` — built-in server rate limits

Read only by the built-in OAuth server (`oauth-native`); the Hydra build ignores them and logs `[oauth].<key> has no effect on this build` at boot for each one set. Each applies per client IP, one bucket per endpoint (see [Rate limits](./operator-guide-native-oauth.md#rate-limits)): `token_rate_per_*` to the token, device authorization, revocation, introspection, userinfo and JWKS endpoints, `authorize_rate_per_*` to the authorization endpoints (one bucket) and the logout endpoint.

| Key                     | Type | Default | Description                                                                 |
|-------------------------|------|---------|-----------------------------------------------------------------------------|
| `token_rate_per_minute` | u32  | `300`   | Max requests per minute. `0` disables this bucket.                          |
| `token_rate_per_hour`   | u32  | `3000`  | Max requests per hour, in parallel with the per-minute bucket. `0` disables. |
| `authorize_rate_per_minute` | u32 | `120` | Max authorization or logout requests per minute. `0` disables this bucket. |
| `authorize_rate_per_hour`   | u32 | `1200` | Max authorization or logout requests per hour, in parallel with the per-minute bucket. `0` disables. |

## `[oauth]` — built-in server assertions

Read only by the built-in OAuth server (`oauth-native`); the Hydra build ignores it and logs `[oauth].<key> has no effect on this build` at boot when it's set (see [Trusted issuers and the JWT bearer grant](./operator-guide-native-oauth.md#trusted-issuers-and-the-jwt-bearer-grant)).

| Key                                 | Type | Default | Description                                                                                                                              |
|-------------------------------------|------|---------|------------------------------------------------------------------------------------------------------------------------------------------|
| `jwt_bearer_assertion_max_age_secs` | u32  | `300`   | How far ahead the `exp` of a JWT bearer grant assertion may be, in seconds. Boot refuses a value under 60. Client assertions stay at 300. |

A `private_key_jwt` client assertion is accepted only with the issuer as its sole `aud` (RFC 10070 section 4); one whose `aud` is the token endpoint URL is refused (see [Clients](./operator-guide-native-oauth.md#clients)).

## `[oauth.cimd]` — CIMD shim knobs

Settings for the CIMD authorization shim at `GET /oauth2/authorize` (see [CIMD](./operator-guide-mcp.md#cimd-zero-config-client-onboarding) for the full picture). Defaults are set in code; override per-deployment when needed.

| Key                        | Type     | Default          | Description                                                                                                                                                |
|----------------------------|----------|------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `allow_private_targets`    | bool     | `false`          | Stand down the SSRF guard on outbound document fetches: allows `http://` and loopback/private-IP client_id and metadata URLs, so local fixture servers work in development and CI. Also lets a client saved through Forseti register an `http` redirect or post-logout redirect URI on any host (see [App templates](./operator-guide.md#app-templates)). **Never enable in production.** Forseti refuses to boot with it on when `[self].url` is production-shaped (`https` with any host except `localhost`, a loopback or private IPv4, or a loopback, unique-local or link-local IPv6), and `forseti-config check` reports it as FAIL. |
| `client_scope_extra`       | string[] | `[]`             | Scope entries every CIMD client's Hydra `scope` ceiling carries, after the built-in `openid offline offline_access` and before the document's `scope` and the request's allowlisted scopes. Each entry (whitespace-separated values count as separate scopes) is also on the [scope allowlist](./operator-guide-mcp.md#cimd-zero-config-client-onboarding) and applies to every resource; registry scopes are the per-resource source. Entries containing `*` are ignored. |
| `allowed_client_hosts`     | string[] | `[]`             | When non-empty, only client_id URLs whose host matches an entry exactly (case-insensitive; subdomains do NOT match) may use the shim. Empty = open: any HTTPS client_id host is accepted, consent-gated, per the MCP open-client model. A client-vendor list (`["claude.ai"]`), not a per-resource list. |
| `ip_rate_per_minute`       | u32      | `10`             | Per-IP rate limit on authorization requests naming a `client_id` Forseti hasn't seen (no metadata row, or one whose registration never finished), per minute. A known client's request counts only when it's rejected, or on the Hydra build when it would evict a `localhost` redirect URI another client IP's sign-in may still be using, which every new port does once the client's row holds 32 live ones (see [The `localhost` compensation](./operator-guide-mcp.md#cimd-zero-config-client-onboarding)); its other sign-ins aren't limited here. A request that would be charged and has no client IP is refused while the limit is on. In-memory, per-process. `0` disables this bucket. |
| `ip_rate_per_hour`         | u32      | `100`            | Same per-IP limit, per hour. Enforced in parallel with the per-minute bucket. `0` disables.                                                                |
| `global_rate_per_minute`   | u32      | `40`             | Global (all-callers-share-one-bucket) limit on first sightings of a `client_id` (no metadata row, or one whose registration never finished, so a document fetch), per minute. `0` disables. |
| `global_rate_per_hour`     | u32      | `400`            | Global limit on first sightings of a `client_id`, per hour, in parallel with the per-minute window. `0` disables.                                         |
| `max_clients`              | u32      | `500`            | Ceiling on how many CIMD clients may exist in total. The rate keys above bound how fast clients are registered; this bounds the standing count, since every distinct client_id URL leaves a permanent Hydra client and metadata row behind. Only a *new* client_id is refused — everything already registered keeps working. `0` lifts the ceiling. Deleting a CIMD client on `/admin/clients` removes its metadata row and frees the slot. |
| `max_clients_per_host`     | u32      | `250`            | Same ceiling, per client_id host, so one host can't consume the global allowance on its own. The default leaves room for ChatGPT, which can use one client_id per connector (see [Client ceilings](./operator-guide-mcp.md#cimd-zero-config-client-onboarding)). `0` lifts it. |

### RFC 8707 `resource` → access-token audience

OAuth clients that target a specific resource server — every MCP client, for instance — name it with RFC 8707 `resource=<uri>` on the authorize request. Hydra/fosite ignores that parameter entirely: it derives the requested audience only from Hydra's non-standard `audience=` form parameter. A client that does the standard thing would therefore receive a token with `aud: []`, and its resource server rejects it forever.

Clients should send `resource=`. It's the standard carrier and the one that can add a new resource through consent. Hydra checks `audience=` against the client's registered `audience` before Forseti sees the request, so it works only for values already on the client.

Enrolling the resource in the [resource registry](./operator-guide-mcp.md#the-resource-registry-adminresources) (`/admin/resources`) makes Forseti bridge the gap:

- Consent is the only place an audience is decided. It takes the union of both carriers — `resource=` on the authorize URL and Hydra's `audience=` — and grants a value only when it is **either** an enabled registry row **or** on the registered `audience` of a client Forseti knows an operator created. Everything else is dropped with a `tracing::warn!`.
- "Knows an operator created" means `oauth_client_metadata.source = 'admin'`, i.e. the client was made through Forseti's admin UI. Self-registered clients (`source = 'cimd'`, or historical `'dcr'` rows) and clients with no metadata row at all never count — their record content is not operator policy.
- So the registry is where an audience for **any other client** goes, including one created outside Forseti (`hydra create client`). Entries are matched verbatim first and canonically second, so a non-URI identifier like `stackpit-web` can be registered and works; URI entries additionally match across a trailing slash or fragment (`https://host/mcp` and `https://host/mcp/` are one resource, and the no-slash form is what gets granted).
- Granting an audience the client's record doesn't carry yet also registers it there (capped at 20 entries, idempotent), whether the user clicked Allow or consent was skipped (`skip_consent` or a remembered consent). fosite re-validates the granted audience against the client record on the **refresh** grant (but not on the initial code exchange), so without that a client gets one working access token and then `invalid_request` on every refresh.
- A remembered consent covers only the audiences the user approved. On the Hydra build every consent the user remembered for the client counts. On the built-in OAuth server only the newest one does, so a client that alternates between two resources shows the consent screen each time, unless one request asked for both. When a client asks for a registry resource that no such consent holds, the user sees the consent screen, even if another user approved the same resource for the same client. It stays silent afterwards if they tick "remember my decision". Two things need no approval from the user: `skip_consent` and, on the Hydra build, an audience you wrote on an admin-created client that isn't in the registry, enabled or not. When you delete a registry row, remove its value from the clients' audience too, or it counts as yours. On the Hydra build a consent granted under `skip_consent` counts as the user's after you turn that off. With `prompt=none` the client gets `consent_required`.
- A registered value stays on the client after its registry row is disabled, until you remove it from the client's `audience`. Until then refresh tokens keep it, and on an admin-created client it also counts as consent policy.

The registry is a ceiling, not a grant: an audience only reaches a token when the user consents to a request that actually asked for that resource. If the registry is unreadable at consent time, Forseti fails closed and denies every requested audience.

### Access-token claims from `metadata_admin`

Some resource servers need a per-user value in the access token that no standard claim carries, such as forgejo-mcp, which reads the audience of the user's Forgejo Authorized Integration from `forgejo_aud`. This is the equivalent of Keycloak's user-attribute mapper or Auth0's `app_metadata` plus a custom claim: the value lives in the identity's `metadata_admin`, which only operators can write, and the resource's [registry](./operator-guide-mcp.md#the-resource-registry-adminresources) row names the keys consent copies into tokens for that resource.

Set them on the row (**Access-token claims**, on create or via **Edit** in the list), separated by spaces. Only Forseti-wide admins can set them: an org-scoped admin could otherwise route any user's operator-written metadata to their own resource server. Names are letters, digits, `_`, `-`, `.` and `:`, up to 64 characters and 10 per row; claims Hydra sets itself (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `client_id`, `scp`, `ext`) and the ID-token-only `nonce` and `at_hash` are refused.

Hydra puts session claims under `ext` in the JWT. To have them at the top level as well, list them in `hydra.yml`:

```yaml
oauth2:
  allowed_top_level_claims:
    - forgejo_aud
```

Set the value on an identity with `forseti set-resource-claim`, on every build. It reads the same `config.toml` as the server, writes one key and leaves the others alone, stores the value as a string, and accepts any key:

```bash
forseti set-resource-claim <id> forgejo_aud 'u:1:...'
forseti set-resource-claim <id> forgejo_aud --remove
```

It prints one line and exits 0, or exits 1 when the identity doesn't exist or the write fails. Removing a key that isn't set exits 0 and says so.

On a Kratos build the Kratos admin API works as well. The patch below replaces the whole `metadata_admin`, so carry over any keys already in it:

```bash
curl -X PATCH http://kratos:4434/admin/identities/<id> -H 'Content-Type: application/json' \
    -d '[{"op":"add","path":"/metadata_admin","value":{"forgejo_aud":"u:1:..."}}]'
```

A token carries a row's claims only when consent grants that resource as an audience, matched like the audience itself (verbatim, then canonically); disabled rows contribute none. Keys missing from `metadata_admin`, or set to `null`, are left out, and a failed registry read issues the token without them. Hydra stores the claims with the consent and reuses them for every refresh, so a change to `metadata_admin` or to the row reaches tokens only after the user's next authorization, not on refresh.

### Self-service resource claims

Writing a value per user by hand doesn't scale past a handful of people. A registry row can instead let users set the value of one of its claims themselves, on **Settings > Resource accounts** (`/settings/resource-claims`). The user signs in at an upstream OIDC issuer, Forseti validates the ID token, derives the value from the token's `sub`, and writes `metadata_admin.<claim>`, touching no other key. Users can't type a value in unverified: anyone who learns another user's value could otherwise act as them at the resource. Nothing from the upstream (tokens, profile) is stored.

The case it's built for is forgejo-mcp. It reads the audience of the user's Forgejo Authorized Integration from `forgejo_aud`, and Forgejo generates that audience itself as `u:<forgejo-user-id>:<uuid>`. The user creates the integration in Forgejo, pastes the audience on the settings page and signs in at Forgejo; Forseti checks that the `u:<id>` part is the Forgejo account they signed in with, then stores the value.

**Register a public OAuth2 application at the issuer.** In Forgejo, create an OAuth2 application (user **Settings > Applications**, or the site administration for an instance-wide one) with **Confidential client** unticked and the redirect URI `<self.url>/settings/resource-claims/callback`, e.g. `https://id.example.com/settings/resource-claims/callback`. One redirect URI covers every row that uses the application. There is no client secret to copy: Forseti is a public client with PKCE (S256). Forgejo requires PKCE for public clients and shows its consent screen, with the account name, on every link. Issuers that only allow confidential clients don't work.

**Configure the row.** On the row's claims page (**Edit** in the list, Forseti-wide admins only), the **Self-service** section takes five fields. All five empty turns self-service off; otherwise the first four must be valid and the fifth is optional.

| Field | Value |
|-------|-------|
| Claim | One of the row's access-token claims, e.g. `forgejo_aud`. |
| Issuer URL | Exactly as the issuer's discovery document states `issuer`, character for character, trailing slash or not. Forgejo's is its `ROOT_URL` without the trailing slash, e.g. `https://git.example.com`. `https://` only, no credentials, query or fragment, no `localhost` or loopback/private IP literal, at most 2048 characters. |
| Client ID | The application's client id. Printable ASCII without spaces, at most 255 characters. |
| Value template | Letters, digits, `_`, `.`, `:` and `-`, with exactly one `{sub}` (the upstream subject) and at most one `{uuid}` (a canonical lowercase UUID the user enters), at most 128 characters. Forgejo: `u:{sub}:{uuid}`. A template without `{uuid}` needs no input; the user just signs in. |
| ID token algorithm | Optional, the issuer's `id_token_signed_response_alg`: the one ID token signing algorithm accepted, one of `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`. Empty accepts all of them except `ES256`, which is accepted only when set here. |

The save writes one critical `admin.resource.claims_updated` audit row with the previous and new values of all fields, and the list shows a **Self-service** badge on the row. At every link Forseti fetches `<issuer>/.well-known/openid-configuration`; the document's `issuer` must equal the configured value byte for byte, its authorization, token and JWKS endpoints must sit on the issuer's origin, and when it lists `code_challenge_methods_supported` that list must include `S256`. ID tokens must be signed with the row's ID token algorithm, or with RS256, RS384, RS512, PS256, PS384, PS512 or ES384 when it is empty; an issuer that signs ES256 needs the ID token algorithm set to `ES256`, and without it the link fails with a log line saying the provider signs with ES256. The key's `kty`, `crv` (P-256 for ES256, P-384 for ES384) and any `alg` must match. The ID token's `aud` must be the row's client ID alone; a token with more than one audience is refused, with or without `azp`. The settings page adds each listed issuer's origin to its CSP `form-action`, so no `[security].extra_form_action` entry is needed.

**A self-service claim is global.** Consent copies a claim by name into tokens for every resource that lists it, so a self-service claim may appear on no other row, neither as that row's self-service claim nor in its access-token claims. Forseti checks both directions on the claims page and the create form (`claim "<name>" is already used by another resource`), and a partial unique index backs it. Ordinary claims can still be shared between rows.

**Who sees a row.** The settings page lists enabled rows with self-service configured. A row in the default org is visible to every user; a row in a named org only to that org's members. This gates the settings page and its link and remove actions only; consent copies claims without an org check.

**Linking.** Only an account with a verified address can link: start and callback refuse an unverified one with "Account not active yet. Did you forget to verify your email address?" and a `resource.claim.link_failed` row with reason `address_unverified`. Removing a value needs no verified address. When the template has `{uuid}`, the submitted value must match the template. On the way back Forseti renders the template with the verified `sub` and the submitted UUID and compares the result to the submitted value; a mismatch says the account doesn't match. A `sub` that renders outside the claim-value characters or past 255 characters is refused. Linking also needs a recent sign-in: past `privileged_session_minutes`, start sends the user to sign in again and back to the page, and writes no audit row. An issuer whose discovery document sets `authorization_response_iss_parameter_supported` has to send `iss` on the way back; without it the link is refused (RFC 9207 section 2.4). Users can link again to replace the value, or remove it (a JSON Patch `remove`, no round trip). Each outcome is audited: `resource.claim.linked` and `resource.claim.removed` (both critical) and `resource.claim.link_failed` with a `reason`, each with the resource, the claim and, once known, the upstream `sub`. As with admin-written values, a change reaches tokens on the client's next authorization.

**Rate limits.** Starting a link is limited to 30 per 10 minutes per client IP and 10 per 10 minutes per identity, since each start fetches the issuer's discovery document. The callback has its own bucket of 60 per 10 minutes per client IP. Removing isn't limited. The numbers are fixed in code; client IPs follow [`[proxy]`](#proxy--reverse-proxy-trust).

**Turning self-service off leaves values in place.** Values already linked stay in `metadata_admin` and keep reaching tokens for the row, and the row drops off the settings page, so users can't remove them anymore. Remove one with `forseti set-resource-claim <id> forgejo_aud --remove`, or on a Kratos build through the Kratos admin API (Kratos rejects a `remove` of a key that isn't there):

```bash
curl -X PATCH http://kratos:4434/admin/identities/<id> -H 'Content-Type: application/json' \
    -d '[{"op":"remove","path":"/metadata_admin/forgejo_aud"}]'
```

To stop the claim reaching any token at once, also drop it from the row's access-token claims.

**In-flight links and `cookie_secret`.** A link is bound to a signed `forseti_claim_link` cookie (10 minutes, path `/settings/resource-claims`), and the PKCE verifier and nonce are derived from [`[security].cookie_secret`](#security). With `cookie_secret` unset, Forseti generates a random key per process (and refuses to boot on a production-looking `self.url`). A restart then invalidates every link in flight: a user who is at the issuer during the restart comes back to "The link request expired or doesn't belong to this session. Please start again." and nothing is written. The same happens when a multi-instance deployment doesn't share the secret. Two tabs linking at once share the one cookie, so the first one fails the same way.

**Top level or `ext`.** Hydra's `oauth2.allowed_top_level_claims` decides where the claim lands, exactly as for admin-written values above: listed, it's at the top level of the access token and under `ext`; not listed, only under `ext`. List the claim when the resource server reads it from the top level.

**Private issuers in development.** The issuer URL and every upstream fetch go through the same SSRF guard as CIMD. `[oauth.cimd].allow_private_targets = true` lets an `http://` or private issuer through, which is how the playground's mock issuer (`http://host.containers.internal:8092/default`) works. Never enable it in production.

Whether the per-IP limiter trusts forwarded-for headers is a single deployment-wide knob: `[proxy] trust_forwarded_for` plus `trusted_hops` (see below). The same settings drive the audit middleware (audited client IP) and every per-IP limiter — the underlying question ("is there a trusted reverse proxy, and how many?") doesn't change per-endpoint. Limiters without a global knob of their own (`/claim-email`, `/oauth/device`, `/handoff`) carry a derived global backstop of 20x their per-IP caps.

A request passes the per-IP buckets before the global ones, and each per-minute bucket before its per-hour one. A refused request takes nothing from the buckets behind the one that refused it, so an address over its own limit doesn't use up the global budget.

Every rate-limit knob across `[oauth]`, `[claim_email]`, `[handoff]`, and `[posix].resolver_rate_per_minute` is clamped at config-load time to a sanity ceiling — `1_000` per minute, `10_000` per hour, `100_000` per day. A clamped value emits a `tracing::warn!` at boot so an operator typo (`per_minute = 1_000_000`) is loud rather than silent. `0` is preserved as the documented "disable this bucket" sentinel.

## `[auth]` configuration

Per-IP + global rate limiting on `GET /registration`. These knobs apply to **every** Kratos-flow registration, not just external-org self-serve joins — `/registration` carries no per-org dimension in the URL (the target org lives inside the opaque Kratos flow), so there's no cheap way to key a bucket per org.

| Key                                    | Type | Default | Description                                                                                                    |
|-----------------------------------------|------|---------|------------------------------------------------------------------------------------------------------------------|
| `registration_ip_rate_per_minute`      | u32  | `30`    | Per-IP rate limit on `GET /registration`, requests per minute. `0` disables the bucket.                        |
| `registration_ip_rate_per_hour`        | u32  | `300`   | Per-IP rate limit on `GET /registration`, requests per hour, in parallel with the per-minute bucket. `0` disables. |
| `registration_global_rate_per_minute`  | u32  | `120`   | Global (all-callers-share-one-bucket) rate limit, requests per minute. Bounds total traffic even when a spoofed `X-Forwarded-For` defeats the per-IP bucket. `0` disables. |
| `registration_global_rate_per_hour`    | u32  | `1200`  | Global rate limit, requests per hour, in parallel with the per-minute global bucket. `0` disables.             |

These are clamped at load time under the same ceilings as `[oauth]`/`[orgs]`/`[claim_email]`/`[handoff]`. See [External access mode](./operator-guide.md#external-access-mode-public-self-serve) for what this limiter does and does not cover. On the native build the same values also limit `GET /self-service/registration/browser` and the registration form submit (`POST /self-service/registration`), each with its own buckets.

## `[proxy]` — reverse-proxy trust

| Key                    | Type | Default | Description                                                                                                                                                                                                                              |
|------------------------|------|---------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `trust_forwarded_for`  | bool | `false` | Honour `X-Forwarded-For` when deriving the audited client IP and keying per-IP rate limiters. Set `true` ONLY when Forseti's listener is reachable solely through your reverse proxy. See [proxy guide](./operator-guide-proxy.md). |
| `trusted_hops`         | u8   | `1`     | Number of proxies in front of Forseti, each appending one `X-Forwarded-For` entry. The client is the entry this many from the right; everything further left is caller-supplied and ignored. `0` behaves as `1`. |

**How the chain is read.** Every proxy appends the address it accepted the connection from, so the rightmost `trusted_hops` entries were written by infrastructure you control and the entry just inside them is the real client. Forseti never reads the leftmost entry, which is whatever the caller sent. Your proxy therefore does not need to strip inbound `X-Forwarded-For` (nginx's default `$proxy_add_x_forwarded_for` append is fine), but it must *append*, not overwrite, and if it sets `X-Real-IP` it must overwrite that one. If the chain is shorter than `trusted_hops` (the request did not come through the proxy), Forseti falls back to the TCP peer. It never reads `X-Real-IP`.

**Safety precondition: the listener must be unreachable except through the trusted proxy.** There is no trusted-proxy allowlist. Anyone who can reach the listener directly is, from Forseti's point of view, the last proxy: they append nothing, so their own header becomes the chain and they choose both the audited IP and their rate-limit key. Bind the listener to loopback or a private interface, or firewall the port to the proxy's address, before enabling the flag. The global rate-limit buckets are the only backstop otherwise. With `trust_forwarded_for = false` (the default) Forseti keys on the TCP peer address, which cannot be forged.

**Limiter keys.** Per-IP limiters key an IPv6 client by its /64, since one host usually holds the whole prefix; an IPv4-mapped IPv6 address counts as IPv4. The audit `ip_hash` keeps the full address. When a request on the public listener carries `X-Forwarded-For` while `trust_forwarded_for` is off, Forseti logs one warning per process: behind a proxy that means every caller shares the proxy's bucket.

**Request timeout.** Forseti cuts a public-listener request at 30 s and answers `503`; the audit middleware still records it. A `503` doesn't mean a write stopped: a form submit, a sign-in provider's callback, a resource-claim link, an app's consent step and an SSO sign-in run to their end after the cut, and also when the browser goes away. Check the result before repeating one. On shutdown Forseti waits up to 30 s for open connections, then goes on without them; a write whose browser is already gone isn't waited for. Set the container's or service manager's stop timeout to 60 s, or it kills the process first. The internal listener has no timeout. The timeout doesn't cover a client that sends its headers or body slowly, so the reverse proxy must enforce client header and body timeouts (haproxy `timeout http-request` and `timeout client`, nginx `client_header_timeout` and `client_body_timeout`).

## Environment overrides

Every key is overridable via env var:

```bash
FORSETI_KRATOS__PUBLIC_URL=https://kratos.example.com
FORSETI_KRATOS__ADMIN_URL=http://kratos.internal:4434
FORSETI_AUDIT__WEBHOOK_TOKEN="$(openssl rand -hex 32)"
FORSETI_BRAND__NAME="Example Accounts"
```

A variable that maps to an unknown key inside a section (`FORSETI_PROXY__TRUST_FORWARDED`) fails boot like the same key in the file. Variables without a `__` separator land at the top level and are not checked.

Recommended pattern: keep non-secret structural config in `config.toml`, load secrets from env (typically injected by your secrets manager or orchestrator).
