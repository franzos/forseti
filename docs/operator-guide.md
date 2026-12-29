# Operator Guide

A reference for deploying `forseti` as the self-service UI and OAuth2 login/consent bridge for an Ory Hydra installation, or with its built-in OAuth server instead of Hydra, and with Ory Kratos or Forseti's native identity backend holding the identities, at, for example, `accounts.example.com`.

This guide assumes self-hosting the full stack: `forseti`, Postgres, Hydra on the Hydra build and Kratos on the Kratos build. It does not assume prior familiarity with Kratos's surface area. To get a first installation running, start with one of the quickstarts, [with Kratos and Hydra](./quickstart-ory.md) or [standalone](./standalone.md). This guide covers what the builds share; every `config.toml` section is in the [Configuration reference](./operator-guide-configuration.md), and what only one build needs is in [Kratos identity backend](./operator-guide-kratos.md), [Native identity backend](./operator-guide-native.md) and [Built-in OAuth server](./operator-guide-native-oauth.md) (see [Choosing the backends](#choosing-the-backends)).

For app-developer documentation on how downstream applications consume Forseti as an OIDC Provider, see [`integration-guide.md`](./integration-guide.md). For project status, see [`../README.md`](https://github.com/franzos/forseti/blob/master/README.md).

## What this is

`forseti` is a Rust + Axum self-service UI for Ory Kratos or its own native identity backend, and an OAuth2 login/consent/logout bridge for Ory Hydra or its own built-in OAuth server. It renders the self-service flows (login, registration, recovery, verification, settings) and implements the three handlers Hydra delegates to the IdP: `/oauth/login`, `/oauth/consent`, `/oauth/logout`. Branding is config-driven; there are no hardcoded organization names. Licensing: AGPL-3.0-or-later for the OSS core, with `src/commercial/` under the proprietary source-available Forseti Commercial License 1.0 — see the [License section of the README](https://github.com/franzos/forseti/blob/master/README.md#license).

## Choosing the backends

Forseti builds with one identity backend and one OAuth backend, each chosen at compile time with a cargo feature; a binary carries exactly one of each. On the identity side, the Kratos backend (`identity-ory`, the default) renders Ory Kratos's flows, and the native backend (`identity-native`) keeps identities, sessions and self-service flows in Forseti's own database. On the OAuth side, Ory Hydra (`oauth-ory`, the default) is the OAuth2 and OIDC server, and the built-in server (`oauth-native`) serves them from Forseti itself.

| Build | Features | Services to run |
|---|---|---|
| Kratos + Hydra (default) | `identity-ory,oauth-ory` | Forseti, Kratos, Hydra |
| Native identity + Hydra | `identity-native,oauth-ory` | Forseti, Hydra |
| Kratos + built-in OAuth | `identity-ory,oauth-native` | Forseti, Kratos |
| Native identity + built-in OAuth | `identity-native,oauth-native` | Forseti |

Any other combination doesn't compile.

Every release carries two of the four, and the docs call them by name:

| | Forseti | Forseti standalone |
|---|---|---|
| Features | `identity-ory,oauth-ory` | `identity-native,oauth-native` |
| Tarballs | `forseti-<target>.tar.gz` | `forseti-standalone-<target>.tar.gz` |
| Packages | `forseti` | `forseti-standalone` |
| Container image | `ghcr.io/franzos/forseti:<version>`, `:latest` | `ghcr.io/franzos/forseti:<version>-standalone`, `:standalone` |
| Start with | [Quickstart with Kratos and Hydra](./quickstart-ory.md) | [Standalone quickstart](./standalone.md) |

The two packages install the same paths and conflict with each other. `forseti --version` prints the backends a binary was built with, for example `forseti 0.2.45 (identity: native, oauth: native)`.

The two mixed pairs, native identity with Hydra and Kratos with the built-in OAuth server, are built from source with `--no-default-features --features <identity>,<oauth>`.

There's no import in either direction: identities don't move between Kratos and the native backend, and clients and consents don't move between Hydra and the built-in server. Pick before the first user registers.

[Comparing the builds](./feature-comparison.md) lists every feature that differs between the backends, so you can tell which build fits before you install one.

Build-specific setup is in [Quickstart with Kratos and Hydra](./quickstart-ory.md), [Standalone quickstart](./standalone.md), [Kratos identity backend](./operator-guide-kratos.md), [Native identity backend](./operator-guide-native.md) and [Built-in OAuth server](./operator-guide-native-oauth.md).

## Deployment topology

The recommended shape is **path-prefixed on a single host**: Forseti at the root, Hydra under `/hydra/*`, Kratos under `/kratos/*`. Everything is same-origin, cookies are host-only, no CORS to configure, only `:443` exposed. Hydra's production guide explicitly endorses this layout. The subdomain shape (`accounts.example.com` / `hydra.example.com` / `kratos.example.com`) is also supported when there's a reason to split — different rate-limit tiers, independent WAF rules, splitting Hydra to its own cluster. See [`operator-guide-proxy.md`](./operator-guide-proxy.md) for the comparison and haproxy configs. The diagram shows the Kratos build; the native build has no Kratos, so it drops the `/kratos/*` route, both Kratos ports and the Kratos database. The built-in OAuth build has no Hydra, so it drops the `/hydra/*` route, both Hydra ports and the Hydra database, and Forseti serves the OAuth2 endpoints at its root.

```
                          Internet
                             |
                             v
                  +-----------------------+
                  |     Reverse proxy     |  TLS termination
                  |    (haproxy / nginx)  |  X-Forwarded-* headers
                  +-----------------------+      strip /hydra and /kratos prefixes
                             |
                             v
                  accounts.example.com:443
                     /        |         \
                    /         |          \
                   v          v           v
                  /        /hydra/*    /kratos/*
                  |           |            |
                  v           v            v
            +-----------+  +--------------+  +----------------+
            | forseti|  | Hydra public |  |  Kratos public |
            |   :3000   |  |    :4444     |  |     :4433      |
            +-----------+  +--------------+  +----------------+
                  |              |                  |
                  |  admin calls (server-to-server, on private network)
                  |              |                  |
                  v              v                  v
                  +- (Hydra admin :4445) (Kratos admin :4434) -+
                                       |
                                       v
                                  +--------+
                                  |Postgres|
                                  | :5432  |
                                  +--------+
```

- The reverse proxy is the only ingress. TLS terminates here. `X-Forwarded-Proto: https` and `X-Forwarded-Host` are mandatory — without them Hydra/Kratos emit `http://` URLs and CSRF cookies without `Secure`.
- Forseti listens on `:3000` and serves at the root.
- Hydra's **public** API is served under `/hydra/*` with the prefix stripped before the upstream sees it. Hydra's `issuer` and `public` URLs are set to `https://accounts.example.com/hydra` so discovery emits the right `jwks_uri`, `token_endpoint`, etc.
- Kratos's **public** API is served under `/kratos/*` with the prefix stripped. `serve.public.base_url` is set to `https://accounts.example.com/kratos`. The browser hits Kratos directly for some operations — CSRF token resolution, `whoami` cookie handling, `/.well-known/ory/webauthn.js`.
- Hydra and Kratos do **not** honour subpath mounting natively ([hydra#352](https://github.com/ory/hydra/issues/352), [kratos#1152](https://github.com/ory/kratos/issues/1152)) — the proxy strips the prefix, the upstreams serve at root, and the published URLs carry the prefix because the issuer/base_url config tells them to.
- Kratos's **admin** API (`:4434`) and Hydra's **admin** API (`:4445`) are bound to the internal network. Forseti calls them server-side. Never expose admin APIs through the public proxy.
- Postgres holds the identity store (Kratos), the OAuth2 state and JWKS (Hydra), and Forseti's own data. Internal-only.
- All cookies — Forseti session/CSRF, `ory_hydra_session`, `ory_kratos_session`, plus the per-flow CSRF cookies each service emits — are host-only on `accounts.example.com`, `SameSite=Lax`, `Secure`, `HttpOnly`. Don't set `cookies.domain` on Kratos or Hydra in this shape; host-only is tighter and there's no cross-subdomain traffic to enable.
- Give both session cookies their `__Host-` names so a sibling subdomain can't plant or shadow them: `session.cookie.name: __Host-ory_kratos_session` in `kratos.yml` and `serve.cookies.names.session: __Host-ory_hydra_session` in `hydra.yml`. Forseti accepts either Kratos name. Browsers only keep a `__Host-` cookie that is `Secure`, `Path=/` and has no `Domain`, so this needs https and no cookie domain on either service; the http dev stack keeps the bare names. Renaming signs every user out once.

## Prerequisites

- **Postgres** (>= 13). One database per service: `kratos` (Kratos build only), `hydra` (Hydra build only), optionally `forseti`. The playground's `init-db.sh` shows the bootstrap pattern.
- **Mail provider.** Mailcrab (used in `infra/docker-compose.yml`) is a development sink. In production, use a real provider. On the Kratos build, two pieces of the stack send mail independently: **Kratos** (verification, recovery, MFA-enrol mails) speaks SMTP via `courier.smtp.connection_uri` in `kratos.yml`, and **Forseti** (org-invite + claim-email mails) sends via `[email]` in `config.toml`, which supports Lettermint, Postmark, SendGrid, or an SMTP relay. Both can point at the same SMTP relay. The native build sends all of its mail, verification and recovery codes included, through `[email]`, and refuses to boot without it.
- **DNS** records pointing `accounts.example.com`, on the Hydra build `hydra.example.com`, and on the Kratos build `kratos.example.com` (or a single hostname with path-based routing) at the reverse proxy.
- **TLS certificates.** Let's Encrypt via Caddy or `certbot`, or a managed cert solution.
- **Container runtime** if running Forseti as a container, or a Linux host with a writable working directory if running the static binary.

## Configuration

Every `config.toml` section is in the [Configuration reference](./operator-guide-configuration.md), except the ones documented with their feature: `[admin]`, `[orgs]` and `[identity]` below, `[posix]` in [Linux authentication](./operator-guide-linux.md), `[saml]` in [Enterprise SAML SSO](./commercial/saml.md).

### `[brand]`

See [brand](./operator-guide-configuration.md#brand).

### `[database]`

See [database](./operator-guide-configuration.md#database).

### `[email]`

See [email](./operator-guide-configuration.md#email).

### `[webhook]`

See [webhook](./operator-guide-configuration.md#webhook).

#### Account deletion notices

See [Account deletion notices](./operator-guide-configuration.md#account-deletion-notices).

### `[oauth.scope_descriptions]`

See [oauth.scope_descriptions](./operator-guide-configuration.md#oauthscope_descriptions).

### `[proxy]` — reverse-proxy trust

See [proxy — reverse-proxy trust](./operator-guide-configuration.md#proxy--reverse-proxy-trust).

## Appearance

Users choose between **System**, **Light**, and **Dark** from a control in the
page footer (on both signed-in pages and the login/registration screens). The
default is **System**, which follows the browser/OS setting.

The choice is stored in a per-browser cookie (`forseti_theme`), not on the
account — it doesn't follow a user across devices or browsers. The server reads
the cookie and renders the theme directly, so there's no flash on load;
operating the control itself requires JavaScript.

Branded deployments: the dark palette flips the brand colour to a light tone by
default. A single brand colour that passes contrast checks on a light
background usually won't on the dark one, so set a dark-mode brand override
under the `html.dark` scope if you ship custom brand colours.

### Language

The UI ships with ten locales: English (`en`, default), German (`de`), French
(`fr`), Spanish (`es`), Italian (`it`), Portuguese (`pt`), Russian (`ru`), Thai
(`th`), Chinese (`zh`), and Arabic (`ar`). Arabic renders right-to-left. Kratos's own error and
prompt messages are translated too, so a login failure reads in the visitor's
language rather than falling back to Kratos English.

A visitor picks a language from the footer switcher, which appends `?lang=<code>`
and persists the choice in a per-browser cookie (`forseti_locale`, one year,
`HttpOnly`, `SameSite=Lax`). With no cookie set, Forseti negotiates against the
browser's `Accept-Language` header and falls back to English. The set is
compile-time (translations live in `locales/`, embedded into the binary); there's
no config knob to add or restrict locales at runtime.

## Legal pages

Forseti serves three public, themed legal pages — `/privacy`, `/terms`, and
`/imprint` — linked from the footer on every page. These are **instance-level**
(the operator is the GDPR data controller), not per-org. Out of the box each
serves a short English stub embedded in the binary, meant to be replaced.

To override them, point `[legal].dir` at a directory and drop Markdown files
named `{doc}.{locale}.md` into it, where `doc` is `privacy`, `terms`, or
`imprint` and `locale` is one of the supported subtags (`en`, `de`, `fr`, …).
Resolution per request is `{doc}.{locale}.md` → `{doc}.en.md` → the shipped
default, so `privacy.de.md` serves German visitors while `privacy.en.md` covers
everyone else. You don't have to provide every doc or every language; anything
missing falls back down that chain.

```toml
[legal]
dir = "/etc/forseti/legal"
```

Notes:

- A **set-but-missing or unreadable** `dir` is a startup error (fail fast, not a
  silent fallback). Omit the section entirely to keep the built-in defaults.
- The Markdown is rendered with raw HTML **stripped** (`<script>`, embedded
  `<div>`, etc. are dropped, not emitted), so style the pages with Markdown, not
  inline HTML.
- Files are read on each request (off the async runtime), so editing a file
  takes effect without a restart.

## Admin surface

Forseti exposes an operator-facing admin surface under `/admin/*` for managing the Ory stack from the same UI users sign in through. There is no separate admin binary or out-of-band tooling.

### `[admin]`

| Key              | Type     | Default | Description                                                                 |
|------------------|----------|---------|-----------------------------------------------------------------------------|
| `allowed_emails` | string[] | `[]`    | Lowercased and matched case-insensitively against the session's `traits.email`. Empty list (or omitted section) closes `/admin/*` to everyone. |

Example:

```toml
[admin]
allowed_emails = ["alice@example.com", "ops@example.com"]
```

A config allowlist (rather than a Kratos identity-schema role) keeps admin membership declarative and reviewable in version control. The trade-off is that adding or removing an admin requires a config reload rather than a database write; for the small operator pool this is aimed at, that's a feature.

### Admin access model

There are **two tiers** of admin access. Same `/admin/*` URL prefix, different gates, different blast radius. This trips up operators who assume `[admin].allowed_emails` covers everything under `/admin/*` — it doesn't.

**Tier 1 — Forseti-wide admin (operator).** Reached by hitting `/admin/...` with no `?org=<slug>` query parameter. This is the surface that touches every identity, every Hydra client, every session, every audit row across the deployment. Gated by:

1. **Active Kratos session.** Anonymous requests are 303-redirected to `/login?return_to=...` so the user lands back on the admin page after signing in.
2. **Email allowlist, verified.** The session's `traits.email` must appear in `[admin].allowed_emails` **and** be a verified address on the signed-in identity. Non-allowlisted users, and allowlisted users who have not verified that address, get a 403 page (rendered inside the admin shell so the rejection is unambiguous).
3. **AAL2.** Single-factor sessions are 303-redirected to `/login?aal=aal2&return_to=...`, forcing Kratos to demand a second factor before granting access.

The order matters: a non-allowlisted user with a valid AAL2 session still gets a 403. An allowlisted user with an AAL1 session is bounced to step-up before being told they're allowed in.

**Why "verified" is part of the gate.** Kratos issues a session at registration, before the address is verified. Without the verification requirement, anyone who signed up as an allowlisted address that was not yet a registered identity would land as a Tier-1 admin as soon as they enrolled their own second factor — an address on the allowlist that nobody has claimed yet is an open door, not a reservation. The same rule governs the Default-org owner floor: an unverified allowlisted address joins Default as a `member`, never an `owner`.

The practical consequence: **putting an address on the allowlist does nothing until somebody registers it and verifies it.** That is the intended behaviour. Adding a placeholder or a not-yet-hired colleague to `[admin].allowed_emails` is harmless.

Two Kratos hooks back this up, both written by `forseti-config init`. `forseti-config check` looks for the first one only:

- `require_verified_address` on `selfservice.flows.login.after.password` and `.passkey` — refuses to re-authenticate an identity whose address is unverified. It is deliberately **not** on the AAL2 step-up methods, which elevate an existing session rather than authenticate; the hook there would strand a user mid-step-up.
- `show_verification_ui` on the registration flow — puts the verification screen in front of a new user immediately.

Neither closes the register-to-verify window on its own, because the registration-issued session never passes through the login flow. The admin gate above is the actual guard; these make the hole harder to leave open by accident.

**Tier 2 — Org-scoped admin (org owner).** Reached by hitting `/admin/...?org=<slug>`, and only on the surfaces listed below. This is what an org owner uses to manage *their own* org. Gated by:

1. **Active Kratos session** — same as Tier 1.
2. **Org ownership.** The caller must be an `owner` of the org named by `<slug>` (i.e. an `organization_members` row with `role = 'owner'`). Non-owners — including members with the `member` role and Forseti-wide admins who aren't members of that specific org — get a 403.
3. **AAL2** — same as Tier 1.
4. **Orgs license** — only for non-Default orgs. Additional orgs are a commercial feature and a missing/expired license renders the upsell page instead.
5. **Operator, for the Default org.** `?org=default` also requires the Tier-1 allowlist check (verified allowlisted address). The Default org holds the operator's own OAuth clients, so an ordinary identity that ends up owning Default must not manage them.

**`[admin].allowed_emails` is not checked on Tier 2 for non-Default orgs.** This is deliberate: org owners need to manage their own org without the operator having to add every customer's email to the allowlist. The trust boundary there is "you own this org", not "the operator vouches for you".

**Which surface is which.** Only four of the admin surfaces accept `?org=`; the rest are Tier 1 whatever you append to the URL.

| Surface                                | Tier                  | Notes                                                                                     |
|----------------------------------------|-----------------------|-------------------------------------------------------------------------------------------|
| `/admin/status`, `/admin/configuration`| Tier 1 only           | Deployment-wide health and live Ory config.                                                 |
| `/admin/identities/*`, `/admin/identity-picker` | Tier 1 only  | A Kratos identity is global — one identity spans every org — so an org-scoped view of it would hand an org owner the member's whole account, recovery codes included. Org owners get their member view at `/settings/organization/members`. |
| `/admin/sessions/*`                    | Tier 1 only           | Sessions belong to those same global identities.                                            |
| `/admin/hosts/*`, `/admin/posix/*`     | Tier 1 only           | Linux host enrollment and POSIX provisioning are deployment infrastructure.                 |
| `/admin/saml/*`, `/admin/license`      | Tier 1 only           | SSO connections and the installation's licence.                                             |
| `/admin/clients/*`                     | Tier 1 or Tier 2      | Org owners get OAuth client self-service for their own org, with the constraints below.     |
| `/admin/resources/*`                   | Tier 1 or Tier 2      | An org owner may only register resources on a **verified domain** of their org.             |
| `/admin/audit`, `/admin/webhooks`      | Tier 1 or Tier 2      | Scoped to the org's own rows. An org owner's audit rows carry no IP hash, user agent or request id, and name the actor only while they're in the org. |

**What an org owner's OAuth client can't be.** A client created under `?org=<slug>` is held to what an org owner may vouch for, not what an operator may:

- `skip_consent` is forced off. An org owner can't mint a client that issues tokens to anyone who follows an authorize link without a consent screen.
- Every `audience` entry must be an enabled resource registered to that same org, so a client can't be pointed at another tenant's resource server.
- The metadata row is stamped `source = org` rather than `source = admin`. The consent path treats a registered audience as operator policy only for `source = admin`, so an org owner's declared audience is a request, not a policy statement.
- The `org` claim names that org and no other. `groups` and `orgs` are operator-only scopes, and so is the [organization setting](#organization-for-the-groups-and-org-claims) for the claims. The Stackpit template asks for `orgs` and for the audience `stackpit-web`, so an org owner can't save it as it is: they have to take `orgs` out of the scope, and `stackpit-web` has to be an enabled resource of their org, which an operator registers. Create the client for Stackpit as an operator instead.
- In a named org, an org owner can't set, change or clear a client's token lifetimes. A client's own lifetimes override the deployment's, so an access token could outlive the lifetime you chose and the user's revocation of the consent. Lifetimes an operator set stay, and saving the client with them unchanged works.
- The "Added by your organization" label on the consent screen shows only to members of the client's org. Everyone else gets the caution banner, because anyone who can create an org can create a client in it. In an org with external access anyone can join, so there the label only says that the org added the app, not that you know the org. The label doesn't affect a remembered consent.
- The sign-in and registration cards don't name the app, not even to the org's own members, because nobody is signed in yet at that point.

The last three don't apply to clients of the Default org. A Forseti-wide admin creating the same client isn't held to any of this.

**An operator's client in an org owner's hands.** A client an operator created in a named org can be edited by that org's owner, but not under the operator's name:

- Saving the client, or uploading or removing its logo, takes the operator's verification mark off and writes an `oauth.client.unverified` audit row with the org owner as the actor. The consent screen shows the caution banner and asks every time until an operator verifies the client again.
- The org owner can't verify it. In a named org, only clients with `source = org` can be verified from the org scope.
- The org owner can't change its `audience`. The row keeps `source = admin`, so the audience still counts as operator policy at consent.
- Rotating the secret keeps the mark, since the tokens still only go to the redirect URIs the operator reviewed. A client with the device grant loses it: it has no redirect URI, so whoever holds the secret gets the tokens.

`?org=default` is exempt from these rules, because its owner is an operator.

What this means in practice:

- An allowlisted operator reaches every surface, `?org=` or not — on the Tier-2 surfaces the parameter narrows the view to one org rather than granting anything.
- An org owner who is *not* on `[admin].allowed_emails` manages clients, resources, audit and webhooks for their own org and gets a 403 everywhere else under `/admin/*` — including `/admin/identities` and `/admin/sessions` with or without `?org=`.
- Links, forms and redirects on the Tier-2 surfaces keep `?org=`, so an org owner only needs the address of the first page. The sidebar lists the Tier-1 pages too; those links carry no scope and give an org owner the 403.
- If you want to restrict who can own an org — e.g. only allow paying customers — gate org creation, not the admin path. Org creation today goes through `/orgs/new` and is itself gated by the Orgs license; layer additional checks at the creation handler or via your billing flow.

The two-tier code lives at `src/admin/mod.rs::require_admin` (Tier 1) and `src/admin/mod.rs::require_admin_with_scope` (Tier 1 + Tier 2 routed by `?org=`).

### Admin pages

| Path                                  | Purpose                                                                                         |
|---------------------------------------|-------------------------------------------------------------------------------------------------|
| `/admin` → `/admin/status`            | Landing redirect.                                                                               |
| `/admin/status`                       | Kratos + Hydra health probes, courier queue (pending / failed counts), build versions, and audit-health counters (write failures + the two audit-webhook counters described in the [Kratos guide](./operator-guide-kratos.md#audit-webhook-counters-on-adminstatus)). |
| `/admin/clients`                      | List Hydra OAuth2 clients, filter by name. "Organization not confirmed" marks a client that requests `groups` or `org` and has no [organization](#organization-for-the-groups-and-org-claims) selected. |
| `/admin/clients/new`                  | Create a new OAuth2 client. Returns to the show page with a one-time secret + registration access token reveal. |
| `/admin/clients/{id}`                 | View / edit a client. Rotate-secret and delete confirm pages live under here.                   |
| `/admin/identities`                   | List Kratos identities, filter by email (Kratos `credentials_identifier`).                       |
| `/admin/identities/{id}`              | View identity traits, credentials, verifiable addresses, and recent sessions. Trigger recovery codes, disable / enable, or delete from here. Disable also disables the identity's Linux account; enable leaves that disabled, because enabling it takes a seat. Delete runs the same deletion as the settings page and `forseti delete-identity` (see [Deleting an identity](#deleting-an-identity)). |
| `/admin/sessions`                     | List every active session across all identities. Toggle "active only" and revoke individual sessions. |
| `/admin/audit`                        | Append-only audit event log. Filter by email substring, action prefix, severity, and `since` timestamp. Backed by the Forseti-owned `audit_events` table (sqlite or Postgres); retention is operator-configured via `[audit].audit_retention_days` and pruning runs through the `forseti audit-prune` CLI subcommand (not auto-run inside the HTTP server). |
| `/admin/audit/{id}`                   | Full detail page for a single audit row — actor, target, metadata, IP hash, user agent.        |
| `/admin/webhooks`                     | Dead-lettered account-deletion webhook rows (12 attempts or 72 h exhausted), and on the native build dead-lettered async [flow hook](./operator-guide-native.md#async-hooks) rows, shown to admins without an org scope only. Per-row "Requeue" and "Discard" actions; a count banner surfaces on `/admin/status` when the table is non-empty. |
| `/admin/webhooks/{id}`                | Full detail page for a dead-lettered webhook row — payload, attempt history, last error.       |
| `/admin/webhooks/{id}/requeue`        | POST — flip a `DEAD` row back to `CONFIRMED` so the background worker picks it up again, with all its attempts and a full `max_age_hours`. |
| `/admin/webhooks/{id}/discard`        | POST — drop the row without further delivery attempts.                                          |
| `/admin/resources`                    | The resource registry: MCP/API resource servers whose audiences consent may grant. List with corroboration badge, enable/disable toggle, delete. See [The resource registry](./operator-guide-mcp.md#the-resource-registry-adminresources). |
| `/admin/resources/new`                | Enroll a resource. Org-scoped admins may only register resources on a verified domain of their org. |
| `/admin/license`                      | View current license status (Unlicensed / Active / Grace / Expired), tier, expiry. Activate or deactivate from here. |
| `/admin/license/activate`             | POST — verify a pasted signed license blob against the baked-in public keys and persist.       |
| `/admin/license/deactivate`           | POST — drop the current license row. Premium features fall back to the upsell page.             |
| `/admin/hosts`                        | Enrolled Linux hosts. Enroll a new host (one-time `host_id:secret` reveal), rotate its secret, or revoke it. See [Linux authentication](./operator-guide-linux.md#linux-authentication). |
| `/admin/posix`                        | POSIX accounts. Provision a Kratos identity into a Linux account, manage its SSH keys, enable/disable/delete. Shows the current seat count against the cap. |

### App templates

`/admin/clients/new` shows a "Popular apps" group below the five base client types. Picking one (GitLab, Nextcloud, Grafana, …) pre-fills the create form for that app — redirect URIs, scope, token-endpoint auth method, PKCE, and any logout/webhook URLs — so you don't have to look up each app's OIDC quirks. The machine-to-machine type registers `client_credentials` only, with no response types and no redirect URIs. The edit form has a checkbox for `authorization_code`, `refresh_token`, `client_credentials` and the device code grant, plus the JWT bearer grant on the built-in OAuth build; saving keeps any other grant the client holds. The auth method select offers `private_key_jwt` on both builds, with a field for the client's public JWK Set (`jwks`), checked as on the built-in server (see [Clients](./operator-guide-native-oauth.md#clients)). Keys by URL (`jwks_uri`), `request_uris` and trusted issuers are built-in server only. On the Hydra build creating a `private_key_jwt` client shows no secret. Hydra keeps a stored client secret across a switch to `private_key_jwt`; it is not usable while the method is `private_key_jwt`. A `jwks` set through Hydra's admin API is checked only when a save changes it. A client whose `jwks_uri` was set through Hydra's admin API keeps it on save, and a save that adds a `jwks` to it is refused.

On both builds the admin form accepts an `http` redirect URI only on `localhost`, `127.0.0.1` or `[::1]` (RFC 9700 section 2.6); any other `http` host needs `[oauth.cimd].allow_private_targets`, the development hatch. The check runs when a client is saved, so a stored client keeps working and is refused at its next save. Post-logout redirect URIs follow the same rule. On the Hydra build a client written through Hydra's admin API or its own registration endpoint follows Hydra's rules, not this one.

The picker at `/admin/clients/new` is always the source of truth, but the bundled templates are:

| Category | Apps |
| --- | --- |
| First-party | Stackpit, Formshive, Sortello, Liwan |
| Git, CI/CD & infrastructure | GitLab, Gitea, Forgejo, Jenkins, Argo CD, Harbor, Rancher, Portainer, Proxmox VE, NetBox |
| Files, media & knowledge | Nextcloud, Seafile, Immich, Jellyfin, Audiobookshelf, Paperless-ngx, Outline, BookStack, HedgeDoc |
| Collaboration & productivity | Matrix Synapse, Discourse, Rocket.Chat, Mattermost\*, OpenProject\*, Plane\*, Vikunja, Mealie, Penpot, WordPress |
| Data, monitoring & feeds | Grafana, Apache Superset, Matomo, Miniflux, Open WebUI, Parseable |
| Other | Mastodon, Vaultwarden, Actual Budget, Atlassian Data Center\*, [Tailscale](#logging-into-tailscale) |

\* OIDC login requires that app's paid/enterprise tier — the template still works, but the form's guidance banner flags the licensing requirement.

The pre-filled URLs use literal placeholders you must replace before saving:

- `YOUR_DOMAIN` — the app's own hostname (e.g. `git.example.com`), not Forseti's. Several apps embed it in a fixed callback path.
- `PROVIDER_NAME` — for apps where the callback path includes the provider/auth-source name you configure app-side (Gitea, Forgejo, Vikunja, Paperless-ngx, Jellyfin). Replace it with whatever name you set there; some apps are case-sensitive about it.

Some templates carry a guidance banner on the form (e.g. PROVIDER_NAME notes, settings the app needs on its side) — read it before saving.

The template choice doesn't change the client's type: the stored `client_type` records the base preset (e.g. `web_app`), so the list filter and detail-page badge are unaffected by which app you started from. The template slug itself is recorded Forseti-side (purely so the app's logo can appear next to the client on the list) — it carries no trust or behaviour, and only clients created from a template after this shipped will show a logo.

After creating a client, its detail page (`/admin/clients/{id}`) shows a "Connection details" card with the issuer and OIDC endpoints (authorization, token, userinfo, JWKS, end-session) plus the client ID — everything you paste into the app's OIDC settings on the other end. The endpoints come from Hydra's discovery document; if Forseti can't reach Hydra at render time the card hides the endpoints and shows a note rather than guessing a (possibly wrong) issuer.

#### Signing out of Grafana

To sign users out of Forseti when they sign out of Grafana, set `signout_redirect_url` in Grafana to the end-session endpoint from the client's page, followed by `?client_id=CLIENT_ID&post_logout_redirect_uri=https%3A%2F%2FYOUR_DOMAIN%2Flogin`. That works on the built-in OAuth server.

With Hydra, leave `client_id` out, add `offline_access` to the scope on the client and in Grafana, add `refresh_token` to the client's grant types and set `use_refresh_token = true` in Grafana. Hydra refuses the redirect without an `id_token_hint`, and Grafana sends one only while its access token is valid. Without these settings, sign-out ends on Forseti's error page once that token has expired.

### Organization for the `groups` and `org` claims

An operator's client gets its `groups` and `org` claims from the organization selected under "Organization for groups and org claims", on the create form and on the client's page:

| Selected | `groups` | `org` |
|---|---|---|
| An organization | The user's team slugs there, or `[]` for someone who isn't a member | That organization, left out for someone who isn't a member |
| All organizations | `organization-slug/team-slug` for every organization the user is in | The one the app names with `organization_id`, else the user's active organization |
| Not confirmed | As with Default selected | As with Default selected |

- The user's active organization and the app's `organization_id` have no effect while one organization is selected, so nobody can bring in a team `admins` from an organization of their own. `orgs` always lists all of the user's organizations, whatever is selected.
- Someone who joins a named organization leaves Default, unless they're an allowlisted operator. If the teams your app maps to roles are in a named organization, select that one, or its members get `groups: []`.
- Select all organizations only for an app whose role mapping uses the full `organization-slug/team-slug` value.
- The create form starts with Default selected. "Not confirmed" is a client no operator has saved with a selection. `/admin/clients` marks it "Organization not confirmed" when it requests `groups` or `org`. Saving the client page without touching the selection keeps it unconfirmed.
- Only operators see the setting, and only on clients an operator created. A client made with `hydra create client` gets it once you mark it as verified.
- If Forseti can't read the setting or the memberships, the sign-in fails with `temporarily_unavailable` instead of issuing wrong claims.

**Saving a new selection ends the client's grants.** A refresh repeats the claims of the original sign-in, so old grants would keep the old groups. Confirming the setting for the first time counts as a new selection, Default included. Refresh tokens stop working, remembered consents are gone, and the users sign in again. Two things outlast it:

- Access tokens are valid until they expire, for whoever checks only their signature.
- The app gets no logout notice. One that keeps its own session and doesn't refresh tokens keeps the user signed in with the old roles until that session ends. End the sessions in the app if the old roles have to go at once.

On the Hydra build grants are ended account by account, and a consent the user accepted just before the save can still produce tokens with the old claims once, if the sign-in is finished within `ttl.login_consent_request` (30 minutes by default).

If not every grant could be ended, saving shows "Client partly saved" and the client's page keeps a warning. Save the client again: that repeats the step, and the warning goes once all grants have ended.

### Logging into Tailscale

Tailscale's [custom OIDC](https://tailscale.com/kb/1240/sso-custom-oidc) support takes any compliant provider, so a tailnet can sign in against your Forseti. Two of the requirements sit outside Forseti: the issuer has to be reachable from the public internet (Tailscale's servers fetch discovery and JWKS themselves, so a tailnet-only or LAN-only deployment won't do), and you have to prove control of your email domain with a WebFinger document. Tailscale reads both during tailnet creation; after that it behaves like any other provider.

1. **Create the client.** Pick the Tailscale template at `/admin/clients/new`. The callback is Tailscale's own (`https://login.tailscale.com/a/oauth_response`) and needs no editing; scope is `openid profile email`, authentication is `client_secret_basic`. Copy the client ID and secret.
2. **Publish WebFinger.** On the domain of your Tailscale admin's email address, serve `https://example.com/.well-known/webfinger` as `application/jrd+json`:

   ```json
   {
     "subject": "acct:admin@example.com",
     "links": [
       {
         "rel": "http://openid.net/specs/connect/1.0/issuer",
         "href": "https://auth.example.com"
       }
     ]
   }
   ```

   The `href` must be identical to the `issuer` in `https://auth.example.com/.well-known/openid-configuration` — that's Hydra's `urls.self.issuer`, trailing slash and all. A static file on the domain's web server is enough; Forseti doesn't serve this document, and it doesn't belong on the Forseti host unless Forseti is what answers for that domain.
3. **Hand Tailscale the details.** Issuer URL, client ID, client secret. Leave the prompt at the default `consent`; Hydra allows only `login`, `none`, `consent` and `registration` and answers `select_account` with `invalid_request`.

What Tailscale reads from the id_token: `sub`, plus `email` and `email_verified` from the `email` scope and `name`/`preferred_username` from `profile`. Accounts are keyed on the email address. Hydra's default RS256 with a 2048-bit key satisfies Tailscale's "ES256 or RSA ≥ 2048" requirement.

Three limits worth knowing before you commit to it:

- **No provisioning.** Tailscale doesn't support user or group provisioning over custom OIDC, so Forseti's `groups`/`org`/`orgs` claims are ignored and ACL groups stay hand-maintained on the Tailscale side.
- **The whole domain moves at once.** Every user on that email domain authenticates through the same provider.
- **Logout isn't federated.** Signing out of Tailscale leaves the Forseti session standing, and vice versa.

Custom OIDC is free for up to three users; past that Tailscale gates it behind a paid plan.

#### Tailscale and organizations

Tailscale keys everything on the user's email domain, so [organizations](#organizations) don't carry across. A single tailnet corresponds to one email domain, not to one Forseti org:

- **One org, one email domain** (the default deployment): nothing to think about. One WebFinger document, one client, one tailnet.
- **Several orgs sharing one email domain** (departments of the same company): still one tailnet, and the org boundary is invisible on the far side — Tailscale reads neither the `groups` claim nor `org`/`orgs`, so tailnet access and ACL groups are maintained by hand in Tailscale.
- **Orgs on different email domains**: one tailnet per domain, each with its own WebFinger document on *that* domain — which means whoever controls that domain's web server has to publish it. The documents can all name the same Forseti issuer; give each tailnet its own client so secrets rotate independently. The tailnets themselves stay separate: separate ACLs, devices and billing.

Note that the org stamped on a client is an admin-visibility scope, not an access rule: a client created inside org B is managed by that org's admins, but any Forseti identity can authenticate to it. Nothing in the authorization flow checks membership. Who ends up in the tailnet is decided on Tailscale's side, by email domain.

One more thing to watch: the email address is the join key. A user who changes their email in account settings is a different user to Tailscale.

### Audit logging

Audit events are persisted to the Forseti-owned `audit_events` table (sqlite or Postgres). The table is **append-only at the DB layer** — a BEFORE UPDATE/DELETE trigger refuses modifications unless the pruner sets a single-transaction override flag (`current_setting('app.audit_purge')` on Postgres, a sentinel row in `_forseti_meta` on sqlite). The flag is defence against application-bug clobbering history, not against a malicious operator with direct DB access.

Three sources feed the table:

1. **Forseti-owned handlers — direct emit.** Logout, settings session revoke, OAuth consent (granted / denied), account self-deletion, every admin action (`/admin/clients/*`, `/admin/identities/*`, `/admin/sessions/*`, `/admin/webhooks/*`).
2. **Kratos flow webhooks** delivered to `POST /internal/audit/kratos` on the **internal listener**. Flow-completion events only: `identity.created` (registration), `auth.login` (login.{password,passkey} — AAL2 step-up methods intentionally don't fire so a single sign-in produces one row, not two), `password.changed` (settings.password), `password.recovered` (recovery), `verification.completed` (verification), `mfa.*` (settings.{totp,webauthn,lookup}). Kratos's admin API does not fire flow hooks, so admin-driven identity writes go through path 1.
3. **Hydra consent decisions** emitted from Forseti's own `src/oauth/consent.rs` (Hydra has thin hook surface; scraping logs is fragile).

The `password.changed` webhook does more than audit: Forseti revokes the user's other Kratos sessions through the Kratos admin API, ends the user's app sessions in their other browsers and revokes those sessions' grants, keeping the browser that made the change. A grant whose login session had already ended, for example by signing out, stays until the user revokes the app at `/settings/authorized-apps` or its refresh tokens expire. A password reset counts too, since Kratos sets the new password through the same settings flow. `password.recovered` is audit-only, so a recovery abandoned before the new password is set leaves the other Kratos and app sessions alive. A failed Kratos listing or revoke is logged as a warning and the app sessions are still ended. This needs the `settings.after.password` hook and the `kratos_session_id` field the reference `audit_event.jsonnet` reads from `ctx.session`; a deployment without them keeps working, but skips this step (and logs a warning when the session id is missing).

The webhook receiver's bearer token, replay check and status counters are in the Kratos guide's [Audit logging](./operator-guide-kratos.md#audit-logging).

#### IP pseudonymization

Audit rows store a salted hash of the client IP, not the address itself, so events from the same address correlate without retaining the address. The salt comes from `[audit].ip_salt` when set; when unset it is derived from `[security].cookie_secret`, and a boot warning reminds you of that. The derived default has one operational consequence: rotating the cookie secret also rotates every `ip_hash`, so rows from before the rotation no longer correlate with rows after it. Set a dedicated `ip_salt` (`openssl rand -hex 32`) to decouple audit correlation from cookie-secret rotation.

#### Internal listener

Machine-to-machine endpoints live on a **separate HTTP listener** from the user-facing Forseti: today the audit webhook receiver (`POST /internal/audit/kratos`) and the POSIX resolver API (`GET /posix/v1/*`, consumed by enrolled Linux hosts' NSS/sshd). The split is the trust boundary — the internal listener should never be reachable from the public internet, while the public listener is built for it.

| Knob              | Default              | What to set in production                                                                                                                |
|-------------------|----------------------|------------------------------------------------------------------------------------------------------------------------------------------|
| `[internal].bind` | `127.0.0.1:8081`     | Loopback when Forseti and Kratos share a host. Bind to a specific private interface (e.g. `10.0.0.5:8081`) — or `0.0.0.0:8081` inside a container where the trust boundary is the docker / pod network — so Kratos in a separate container can reach it. **Never expose this on a public interface.** |

The internal listener does not mount `/readyz` or `/healthz`; those stay on the public listener so load balancers and orchestrators don't have to know about a second port. CSRF middleware is also not applied to the internal listener — these endpoints take JSON over `POST` (audit webhook) or authenticated `GET` (POSIX resolver), not cookie-bearing browser forms.

**Remote hosts and rebinding.** With the default loopback bind, only processes on the Forseti host can reach the resolver. Linux hosts elsewhere need the listener rebound to a private interface (`10.0.0.5:8081`) behind a firewall that admits only those hosts. Note the audit webhook and the resolver **share this listener** — rebinding to `0.0.0.0:8081` exposes *both*. The resolver authenticates each host with HTTP Basic (`host_id:secret`, SHA-256-hashed, constant-time compared), so its own auth holds, but the audit webhook's bearer token (`[audit].webhook_token`) and a network ACL in front of the listener both matter once it leaves loopback.

#### Default-org floor

Default-org membership used to be driven by a second `web_hook` on the registration flow. That endpoint is gone — Forseti now applies the Default floor **lazily, in the `auto_join_default_org` middleware**, on the user's first authenticated request. No webhook wiring is required for org membership; only audit needs the webhook.

The Default org is a floor, not a permanent auto-join: a user is a member of it only while they hold no other org (allowlisted operators are always in it, as owner). The lazy check is one capped lookup that returns whether the identity is already in Default and how many non-default orgs it holds; when the floor is missing it runs a serialized transaction that inserts the Default row (owner for an allowlisted email, member for a non-default-less non-allowlisted one). Joining any other org drops the floor; leaving one's last other org restores it. Each instance runs the check at most once a minute per identity, so a user removed from Default while holding no other org, or whose last org is deleted, is back in Default within a minute. See [organizations internals](https://github.com/franzos/forseti/blob/master/docs/dev/organizations-internals.md#membership-the-default-floor-and-the-three-join-doors).

The `audit_metadata` column is operator-readable but goes through a `SafeMetadata` newtype that refuses sensitive-looking keys (`password`, `secret`, `token`, `cookie`, `authorization`, `otp`, `recovery`). Debug builds panic on offending keys; release builds drop them and `warn!` so a stray credential never reaches disk silently.

Sample events:

- `oauth.client.created` / `oauth.client.deleted` / `oauth.client.secret_rotated` — actor + client_id
- `oauth.client.claim_org_changed` - actor + client_id + `previous` and `claim_org` (an org id, or `*` for all organizations)
- `oauth.client.grants_ended` - actor + client_id, after the organization for the claims was saved; marked failed when some grants are left
- `admin.identity.disabled` / `admin.identity.deleted` — actor + identity_id
- `admin.session.revoked` — actor + session_id
- `account.self_deleted` — actor + event_id + webhook_targets count
- `oauth.consent.granted` / `oauth.consent.denied` — actor + client_id + scope; on the built-in server, a grant that includes claims named through the `claims` request parameter also carries `claims`, the claim names per target (`{"id_token": [...], "userinfo": [...]}`), names only
- `auth.logout`, `session.revoked`, `sessions.bulk_revoked` — actor
- `org.invite.created` / `org.invite.accepted` / `org.invite.revoked` — actor + org_id + invitee email + role
- `org.member.added` / `org.member.removed` / `org.member.role_changed` — actor + identity_id + org_id (+ new role for role_changed)
- `org.deleted` — actor + org_id + org slug
- `org.renamed` - actor + org_id + old and new name and slug; a save that changes neither writes no row
- `org.domain.policy_changed` — actor + org_id + `from` / `to` policy; re-saving the current policy writes no row
- `identity.created`, `auth.login`, `password.changed`, `password.recovered`, `verification.completed`, `mfa.*` — flow-driven, delivered via Kratos webhook

#### Retention

Default 90 days, overridable via `[audit].audit_retention_days`. Pruning is **not** auto-run inside the HTTP server — operators schedule the `forseti audit-prune` subcommand via cron / pipeline:

```bash
# In a systemd timer or cron, daily at 03:15 UTC:
forseti audit-prune
```

The subcommand reads the same `config.toml` as the running server, runs migrations idempotently (so a fresh box that never ran the server still works), then deletes rows older than `audit_retention_days` with the trigger override engaged. On Postgres that is a single transaction. On sqlite it deletes 1,000 rows per transaction, oldest first, with a short pause in between so the running server can write. Each transaction sets and resets the override itself, so an interrupted run leaves the table append-only and keeps what it has deleted; the next run does the rest.

### Known limitations

- **No granular roles inside a tier.** All Tier-1 allowlisted admins have identical privileges across the Forseti-wide surface; all Tier-2 org owners have identical privileges within their org. No read-only or per-surface scoping. Use Kratos's own access logs and the audit feed for fine-grained attribution.
- **Tier-1 allowlist is global.** A single `[admin].allowed_emails` controls operator access for the whole deployment; there's no per-realm partition. For per-customer scoping, use Tier 2 (org-scoped admin) instead (see [Admin access model](#admin-access-model)).
- **No CSV / JSON export.** Audit and identity lists render only in the UI for now.
- **No tamper-evidence (hash chain).** Append-only is enforced by the trigger; for stronger guarantees ship the row stream to an S3 archive with object-lock externally.
- **OIDC sign-ins need an audit webhook of their own.** `forseti-config oidc enable` copies one from another flow; `forseti-config init` output has them. On a `kratos.yml` without any, it warns, and `forseti-config check` WARNs until login has one (see [Enabling and disabling OIDC providers](./operator-guide-kratos.md#enabling-and-disabling-oidc-providers)).

## Linux authentication

See [Linux authentication](./operator-guide-linux.md).

### Provisioning an account

See [Provisioning an account](./operator-guide-linux.md#provisioning-an-account).

### Enabling PAM login (device-auth)

See [Enabling PAM login (device-auth)](./operator-guide-linux.md#enabling-pam-login-device-auth).

### Offline authentication

See [Offline authentication](./operator-guide-linux.md#offline-authentication).

## Hydra configuration

On the Hydra build, Hydra is the OAuth2 server and Forseti is the IdP UI Hydra delegates to. Reference config: `infra/hydra/hydra.yml`. The built-in OAuth build has no Hydra to configure; see [Built-in OAuth server](./operator-guide-native-oauth.md).

### URLs

```yaml
urls:
  self:
    issuer: https://hydra.example.com
  login:   https://accounts.example.com/oauth/login
  consent: https://accounts.example.com/oauth/consent
  logout:  https://accounts.example.com/oauth/logout
  error:   https://accounts.example.com/error
  post_logout_redirect: https://accounts.example.com/signed-out
  registration: https://accounts.example.com/oauth/register

webfinger:
  oidc_discovery:
    supported_scope: [email, profile, org, orgs, groups, extended_profile]
    supported_claims: [sub, iss, aud, exp, iat, auth_time, nonce, acr, amr, sid, email, email_verified, name, given_name, family_name, picture, website, preferred_username, locale, updated_at, org, orgs, groups, bio, pronouns, links]
```

- `issuer` is the public hostname downstream apps see in `iss` claims and use for OIDC discovery.
- `login`, `consent`, `logout` redirect the user to Forseti carrying a challenge query parameter. Forseti exchanges the challenge with Hydra's admin API and accepts or rejects it.
- `error` is where Hydra sends OAuth errors it can't return to the client (unknown client, unregistered redirect URI). `post_logout_redirect` is the landing after a logout that names no registered `post_logout_redirect_uri`; a logout Forseti continues without ending anything (the hinted session is gone and another user is signed in) lands on Forseti's `/` instead, and `/signed-out` sends a browser that is still signed in there too. Hydra refuses a `post_logout_redirect_uri` without an `id_token_hint`; the refusal goes to `error`. `registration` serves `prompt=create`: Forseti's authorize endpoint rewrites it to Hydra's `prompt=registration`, and Hydra hands the challenge to this URL. Unset, users see Hydra's unbranded fallback pages.
- `webfinger.oidc_discovery` fills discovery's `scopes_supported` and `claims_supported`. Hydra adds `openid`, `offline` and `offline_access` itself.
- `forseti-config check` warns when any of these are unset, and when a landing or device URL isn't on the same origin as `urls.login`.

### Secrets

```yaml
secrets:
  system:
    - <64-byte random string>

oidc:
  subject_identifiers:
    supported_types: [pairwise, public]
    pairwise:
      salt: <32-byte random string>
```

#### Hydra's system secret

`secrets.system` encrypts Hydra's signing keys, the sessions stored with authorization codes, access and refresh tokens, and the public keys of trusted JWT issuers. The first entry encrypts new rows, every entry decrypts. `forseti-config rotate hydra-system` puts a new secret first and keeps the old ones; restart Hydra afterwards.

Hydra never re-encrypts what it stored, so an old entry stays needed until nothing written with it is left. Without it Hydra can't read its signing keys and stops issuing tokens. A long list does no harm. To retire an entry by hand:

1. Back up Hydra's database and restart Hydra with the new secret first in the list.
2. Write each key set again, so it is encrypted with the new secret: read it with `GET /admin/keys/<set>` and send the same body back with `PUT /admin/keys/<set>`. The sets are `hydra.openid.id-token` and `hydra.jwt.access-token`, plus any you created yourself. The response holds private keys, so don't leave it on disk.
3. Delete and create each trusted JWT issuer (`/admin/trust/grants/jwt-bearer/issuers`), if you have any.
4. Wait until every refresh token issued before step 1 has expired: `ttl.refresh_token`, 720 hours by default. With `-1` they never expire, and the old entry has to stay.
5. Remove the old entry, restart Hydra, and check that `/.well-known/jwks.json` answers and a client can refresh its tokens. If not, put the entry back.

Set `secrets.cookie` as well (`forseti-config init` does). While it is unset, Hydra derives its cookie key from the first system secret, so rotating that one ends remembered logins at the restart. Setting it later ends them once too.

### Requests to private addresses

```yaml
clients:
  http:
    disallow_private_ip_ranges: true
```

Hydra sends the back-channel logout request itself, from inside your network. Forseti checks a logout URI an org owner enters only when the client is saved, so a host that resolves to an internal address later makes Hydra call that address. With this setting, off by default, Hydra refuses private addresses when it connects, for logout as well as for `jwks_uri`, `request_uris` and its token hooks.

`clients.http.private_ip_exception_urls` lists full URLs (matched without their query) that Hydra may call on a private address anyway, such as a token hook. The list doesn't apply when a client is saved: while the setting is on, Hydra refuses to create or change a client whose `backchannel_logout_uri`, `jwks_uri` or `request_uris` resolves to a private address, listed or not. That includes the change Forseti makes when consent adds an audience to a client, so check your clients for internal URLs before you turn it on.

### Client registration

Use the `hydra` CLI against the admin API. Example for a first-party app:

```bash
hydra create client \
  --endpoint http://hydra-admin.internal:4445 \
  --name "Example App" \
  --grant-type authorization_code,refresh_token \
  --response-type code \
  --scope "openid offline_access email profile" \
  --redirect-uri https://app.example.com/auth/callback \
  --token-endpoint-auth-method client_secret_post \
  --backchannel-logout-uri https://app.example.com/auth/backchannel-logout \
  --skip-consent
```

- `--skip-consent` sets the client's top-level `skip_consent` field (it is not a `metadata` key), which auto-grants consent without prompting, except on a device flow, which always shows the consent screen. Set this only for clients the operator trusts to honor scope semantics (typically first-party apps).
- Capture the printed `client_id` and `client_secret` and pass them to the downstream app's operator. (With DCR retired, Hydra's RFC 7592 management endpoints are gone — a `registration_access_token` has nothing to talk to; client changes go through the admin UI or the admin API.)
- A client created through the `hydra` CLI or Hydra's admin API skips Forseti's checks, the `http` redirect URI rule included (see [App templates](#app-templates)).

See [`integration-guide.md`](./integration-guide.md) for the downstream-app perspective on registration parameters.

### Spec alignment (OAuth 2.1 / RFC 9700)

Where the playground sits relative to current OAuth / OIDC normative work (as of December 2026):

| Spec / behaviour | Status in this stack |
|---|---|
| OAuth 2.1 draft-18 — PKCE on every code flow (S256) | Enforced for public clients via Hydra `oauth2.pkce.enforced_for_public_clients: true` (`infra/hydra/hydra.yml:71`) |
| OAuth 2.1 — Implicit grant removed | Not enabled on the playground; do not add `response_type=token` clients |
| OAuth 2.1 — ROPC removed | Not enabled |
| OAuth 2.1 — Exact-string redirect matching | Hydra default; no wildcard / prefix matching |
| OAuth 2.1 — Refresh tokens sender-constrained OR rotated | Rotated (Hydra default; one-shot with reuse detection) |
| RFC 9068 JWT Access Token profile (`typ=at+jwt`) | Partial — Hydra v26 emits JWT access tokens with `typ: JWT`. Strict RFC 9068 validators that require `typ=at+jwt` will reject. Either relax your validator or stay on opaque tokens + introspection until Hydra ships the profile |
| RFC 8707 Resource Indicators (`resource=` parameter) | Hydra ignores `resource=` entirely; Forseti's consent handler bridges it — a requested `resource` is bound into the access token's `aud` when it matches an enabled [resource registry](./operator-guide-mcp.md#the-resource-registry-adminresources) row (default deny). See [RFC 8707 `resource` → access-token audience](./operator-guide-configuration.md#rfc-8707-resource--access-token-audience) |
| RFC 9449 DPoP | **Not implemented.** Tokens are bearer-only |
| RFC 8705 mTLS client auth + cert-bound tokens | Not configured |
| RFC 9126 PAR (Pushed Authorization Requests) | Not served: Hydra has no PAR endpoint |
| RFC 9101 JAR (signed request objects) | Supported by Hydra; no Forseti-side enforcement |
| RFC 9396 RAR (Rich Authorization Requests) | Not used |
| RFC 9700 OAuth Security BCP (Jan 2025) | Reference document — the items above cover the BCP's MUST-level requirements except DPoP/mTLS |
| CIMD (draft-ietf-oauth-client-id-metadata-document) | Implemented by Forseti's `/oauth2/authorize` shim + augmented discovery, since Hydra has no native support ([ory/hydra#4061](https://github.com/ory/hydra/issues/4061)). Public clients (`none`) only; a document without an auth method is public |

### MCP support

See [MCP](./operator-guide-mcp.md).

#### Audience binding (RFC 8707 `resource` and Hydra's non-standard `audience`)

See [Audience binding (RFC 8707 resource and Hydra's non-standard audience)](./operator-guide-mcp.md#audience-binding-rfc-8707-resource-and-hydras-non-standard-audience).

#### CIMD: zero-config client onboarding

See [CIMD: zero-config client onboarding](./operator-guide-mcp.md#cimd-zero-config-client-onboarding).

#### Fronting the issuer (front proxy vs haproxy)

See [Fronting the issuer (front proxy vs haproxy)](./operator-guide-mcp.md#fronting-the-issuer-front-proxy-vs-haproxy).

## SMTP

On the Kratos build, two SMTP transports operate independently and can both point at the same relay:

- **Kratos courier** — verification codes, recovery codes, MFA enrolment notifications, and any Kratos-template-driven mail. Configured under `courier.smtp` in `kratos.yml`; see the Kratos guide's [SMTP](./operator-guide-kratos.md#smtp).
- **Forseti mailer** — org invites and the hand-rolled `/claim-email` verification code. Configured under `[email]` in `config.toml`. Forseti sends directly (via [polymail](https://github.com/franzos/polymail-rs)) because Kratos's admin API doesn't expose a one-off "send this message" endpoint in v26+.

The native build has no courier: the Forseti mailer also sends its verification and recovery codes.

### Forseti mailer

Lives Forseti-side. Without it, org invites are refused before a row is written, and claim-email mails are dropped. An invite whose mail the provider rejects is deleted again and not audited as `org.invite.created`. Pick a provider via `provider`; an SMTP relay (which can be the same one Kratos uses) looks like:

```toml
[email]
enabled      = true
from_address = "no-reply@example.com"
provider     = "smtp"
host         = "email-smtp.us-east-1.amazonaws.com"
port         = 465
tls          = "implicit"           # none | start_tls | implicit
user         = "AKIAIOSFODNN7EXAMPLE"
pass         = ""                    # set via FORSETI_EMAIL__PASS in prod
```

Or a transactional API provider (token injected via env):

```toml
[email]
enabled      = true
from_address = "no-reply@example.com"
provider     = "postmark"           # or lettermint
token        = ""                    # set via FORSETI_EMAIL__TOKEN
```

(SendGrid is the same shape but uses `api_key` instead of `token`, injected via `FORSETI_EMAIL__API_KEY`.)

Sanity-check: on the Kratos build, omitting the section (or `enabled = false`) leaves the mailer dormant — useful for OSS deployments that don't have a provider handy or for tests. The claim-email send then `tracing::info!`s the would-be recipient and continues without error; org invites are refused. The native build refuses to start without `[email]`: it sends verification and recovery codes through it.

## Member profiles

The **Username** form on `/settings/profile` is always available; it is the handle downstream apps read as `preferred_username` (see [Usernames](#usernames) below). Everything else is off by default. When `[profiles].enabled = true`:

- `/settings/profile` grows a **Public profile** form (bio, location, pronouns, website, avatar URL, links).
- `/users/{identity_id}` renders a profile view — only when the viewer shares at least one org with the target. Anonymous viewers and non-sharing viewers see a 404 (not 403; no "this page exists" leak).
- The members roster on `/settings/organization/members` links each row with a non-empty profile to that view page.
- Avatar: external `avatar_url` only — no upload pipeline. When unset, a deterministic SVG identicon (hash → 5-cell mirrored pattern) renders as fallback.
- Audit: `profile.updated` event on each public-profile save. `profile.username_changed` (with the old and new handle) is logged whenever the username changes, feature on or off. No view-events.

```toml
[profiles]
enabled = true
```

### OIDC exposure

The `profile` scope always carries the handle when the user set one:

- `preferred_username` — the handle the user chose, omitted when unset
- `updated_at` — seconds since the epoch, last change to any portal-owned profile field

With `[profiles].enabled` on it picks up two more standard claims when the user filled the fields:

- `picture` — the `avatar_url` value
- `website` — the `website` value

#### Usernames

The username field is what downstream apps read as `preferred_username`. Several of them provision a local account from it — Forgejo and Gitea derive the local username from this claim, and with `ACCOUNT_LINKING = auto` they will match an *existing* local account by it. That makes a recycled handle an account-takeover path. An app must link accounts by `iss` and `sub`, the only identifier OIDC Core section 5.7 calls unique and stable; in Forgejo and Gitea, don't set `ACCOUNT_LINKING = auto`. For apps that match by name anyway, Forseti is stricter than OIDC Core requires:

- 2 to 39 characters, ASCII letters, digits, `.`, `_`, `-`, starting and ending alphanumeric. No `@`, so a handle can never be confused with an email address.
- Unique case-insensitively across the deployment, enforced by a unique index rather than an application check.
- A handle released by a rename stays reserved for its holder, and only they can take it back.
- A deleted account's handle and its earlier ones stay reserved for good, without a link to the account, so the same person can't take them again either. An account that never verified an address is the exception: `unverified-prune` and the claim-email flow free its handles. An account that may have verified an address before changing it keeps them reserved.
- At most one change per 30 days per user.
- A short denylist covers role words (`admin`, `root`, `support`, `security`, `postmaster`, …) and the vendor names already denied to self-registered clients.

Forseti never defaults the claim to the user's email. Apps that want an email-derived local username should configure that on their own side (in Forgejo, `[oauth2_client] USERNAME = email`).

A new `extended_profile` scope exposes Forseti-specific claims:

- `bio` (string, up to ~280 chars)
- `pronouns` (string)
- `links` (array of `{label, url}` pairs)

Add a description under `[oauth.scope_descriptions]` so the consent screen reads naturally:

```toml
[oauth.scope_descriptions]
extended_profile = "View your bio, pronouns, and personal links"
```

Revocation is whole-grant — to stop sharing the extended block, the user revokes the OAuth client at `/settings/authorized-apps` and re-consents with a narrower scope set.

### When to leave it off

- SaaS-shape deployments where customers share an org tenant but shouldn't see each other's profile data.
- MCP / API-only deployments where users are mostly machines.
- Anywhere bio + links would be noise rather than helpful context.

The OSS default is off so these deployments don't accidentally surface a feature that doesn't fit their topology.

## Reverse proxy

The reverse proxy terminates TLS, forwards real client IPs, and routes to Forseti, Kratos public, and Hydra public.

Two topologies are supported:

- **Path-prefixed on one host** (`accounts.example.com/`, `/hydra/*`, `/kratos/*`) — **recommended.** Same-origin everywhere, host-only cookies, no CORS to configure, only `:443` exposed. Explicitly endorsed in Hydra's production guide.
- **Subdomains** (`accounts.example.com`, `hydra.example.com`, `kratos.example.com`) — workable, matches Ory's canonical examples. Cross-origin once anything in Forseti calls Kratos/Hydra from the browser, so you'll grow CORS config over time.

See [`operator-guide-proxy.md`](./operator-guide-proxy.md) for the full reasoning, the third shape we evaluated and rejected (distinct ports), and haproxy configs for both supported shapes. The diagram at the top of this guide shows the subdomain shape; both are valid.

Forseti serves `/robots.txt`: crawlers may fetch the legal pages and `/o/{slug}`, and nothing else, so they don't follow an app's sign-in links into `/oauth2/authorize` and `/login`. One that ignores the file is the proxy's to limit.

### Nginx sketch (subdomain shape)

```nginx
server {
    listen 443 ssl http2;
    server_name accounts.example.com;
    ssl_certificate     /etc/letsencrypt/live/accounts.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/accounts.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host  $host;
    }
}

server {
    listen 443 ssl http2;
    server_name kratos.example.com;
    location / {
        proxy_pass http://127.0.0.1:4433;
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host  $host;
    }
}

# repeat for hydra.example.com -> 127.0.0.1:4444
```

### Caddy sketch (subdomain shape)

```caddyfile
accounts.example.com {
    reverse_proxy 127.0.0.1:3000
}

kratos.example.com {
    reverse_proxy 127.0.0.1:4433
}

hydra.example.com {
    reverse_proxy 127.0.0.1:4444
}
```

Caddy injects `X-Forwarded-*` headers automatically and handles TLS via Let's Encrypt.

For the path-prefixed shape, the rewrite is the load-bearing bit — `/hydra/*` and `/kratos/*` must be stripped before the upstream sees them, since Hydra and Kratos don't honour subpath mounting. The haproxy example in the proxy doc shows the exact rewrite rules.

Forseti keys the audit log and per-IP limiters on the TCP peer unless `[proxy].trust_forwarded_for` is on. With a proxy in front, the peer is the proxy's IP; set `trust_forwarded_for = true` and `trusted_hops` to read the client from `X-Forwarded-For` (see [`[proxy]`](./operator-guide-configuration.md#proxy--reverse-proxy-trust)).

## Secrets management

The following secrets must be unique, long, and protected:

| Secret                                     | Where it lives               | Purpose                                            |
|--------------------------------------------|------------------------------|----------------------------------------------------|
| `hydra.yml: secrets.system`                | Hydra                        | Encrypts Hydra's signing keys and stored token sessions; old entries have to stay (see [Hydra's system secret](#hydras-system-secret)). |
| `hydra.yml: secrets.cookie`                | Hydra                        | Signs Hydra's login cookies. Unset, the key comes from `secrets.system`. |
| `hydra.yml: oidc.subject_identifiers.pairwise.salt` | Hydra               | Per-client pairwise subject identifier salt.       |
| `kratos.yml: secrets.cookie`               | Kratos                       | Signs Kratos session cookies.                      |
| `kratos.yml: secrets.cipher`               | Kratos                       | Encrypts sensitive trait values at rest.           |
| `kratos.yml: secrets.pagination`           | Kratos                       | Encrypts Kratos pagination tokens, at least 16 characters. Unset, Kratos falls back to a built-in default; `forseti-config init` generates one and `forseti-config check` warns without it. |
| OIDC client secrets (per upstream)         | `kratos.yml`, as literal values | Authenticate to upstream OIDC providers. Kratos doesn't expand `${VAR}` (see [`oidc`](./operator-guide-kratos.md#oidc)). |
| `[security].cookie_secret`                 | Forseti                      | Signs Forseti's cookies. On the native identity build also encrypts stored TOTP secrets and keys one-time codes, and on the built-in OAuth build seals the signing key, so it must be kept and backed up (see [`cookie_secret` is key material](./operator-guide-native.md#cookie_secret-is-key-material) and [`cookie_secret` and the signing key](./operator-guide-native-oauth.md#cookie_secret-and-the-signing-key)). |

Recommended pattern: load secrets from environment variables injected by your orchestrator or secrets manager (AWS Secrets Manager, HashiCorp Vault, Doppler, 1Password Connect). Do not commit any of the above to a repository.

Generate fresh values with `openssl rand -base64 64` (cookie/session secrets) or `openssl rand -hex 16` (Kratos's `secrets.cipher`, which must be exactly 32 characters).

## Backups

- **Kratos's Postgres database** holds every identity, credential hash, and active session. Restoring it restores user accounts.
- **Hydra's Postgres database** holds OAuth2 client registrations, consent grants, refresh tokens, and the JWKS used to sign id_tokens. Losing the JWKS invalidates every previously-issued id_token's signature.
- **Forseti's own database** holds organizations, the audit log, the webhook outbox, the resource registry, client trust metadata, and POSIX accounts; on the native build also every identity, credential and session, and on the built-in OAuth build every client, grant, refresh token and the sealed signing keys. Restore a native database with the same `[security].cookie_secret`, or its stored TOTP secrets stay unreadable and the built-in OAuth server refuses to boot. On the default sqlite backend that's `forseti.db` next to the binary: copy it while Forseti is stopped, or use `sqlite3 forseti.db ".backup backup.db"` online (a plain file copy of a live WAL-mode database can be inconsistent). On Postgres, include it in the `pg_dump` routine.
- **Forseti's webhook signing key** (`[webhook].signing_key_path`, default `data/webhook-signing-key.pem`, created `0600`) signs outbound Security Event Tokens. Without a backup, a rebuilt host mints a fresh key and `kid`, receivers that pinned the old JWKS reject deliveries, and Forseti refuses to start while a restored outbox holds undelivered SETs under the old `kid` and that key's public JWK isn't in `verification_jwks_path` (see [Rotating the webhook signing key](./operator-guide-configuration.md#rotating-the-webhook-signing-key)).
- Take daily logical backups (`pg_dump`) at minimum. Streaming replication or PITR is preferable for production.
- Test restore quarterly. A backup you have never restored is not a backup.

## Cleaning up the Ory databases

Kratos and Hydra don't delete expired rows on their own. Every visit to `/login` leaves a flow row in Kratos's database and every authorization request one in Hydra's, crawlers included, so run both cleanups on a schedule, for example once a night:

```bash
DSN='postgres://kratos:...@db/kratos' kratos cleanup sql -e -b 10000 --database.cleanup.sleep.tables 0s --keep-last 168h
DSN='postgres://hydra:...@db/hydra' hydra janitor --requests --tokens --grants -e --keep-if-younger 720h
```

Deleted rows are gone, so take a backup before the first run.

- **`-b`** is how many rows `kratos cleanup sql` deletes per table and run. The default is 100. Set it above what one interval leaves behind.
- **`--keep-last`** defaults to 0. Kratos answers 410 for a flow that expired and 404 for one that is deleted, and only the 410 says where the sign-in was going. Without this flag, a user who reloads an old sign-in tab after the cleanup loses the app they came from.
- **`--database.cleanup.sleep.tables`** is a pause after each table, a minute by default.
- **`--keep-if-younger`** has to be at least the longest refresh token lifetime in use, including the ones set on single clients. The janitor goes by Hydra's own `ttl.refresh_token` (720h by default) and doesn't look at a client's lifetimes, so a lower value deletes refresh tokens that are still valid.
- **`--limit`** caps the janitor at 10,000 rows of each kind per run. Raise it, or run it again, for a first cleanup of an old database.

On the native builds Forseti prunes its own tables in the background; there is nothing to schedule for the half it replaces.

## Observability

### Logs

- Forseti emits JSON logs to stdout via `tracing_subscriber`. Levels: `info` (request lifecycle), `warn` (recoverable issues), `error` (handler failures). Forward to your aggregator (Loki, CloudWatch, Datadog).
- Kratos and Hydra also emit structured logs; set `log.format: json` and `log.level: info` in their respective configs.
- Set `log.leak_sensitive_values: false` in `kratos.yml` outside development.

### Health endpoints

| Endpoint              | Service | Purpose                                                |
|-----------------------|---------|--------------------------------------------------------|
| `/healthz`            | Forseti | Liveness. Returns `ok` if the process is up.           |
| `/readyz`             | Forseti | Readiness. Returns `ready` (200) when Forseti will serve. If the background webhook worker has been silent for more than 4x `[webhook].tick_seconds` (floor 20s), it still returns 200 but the body reads `ready (degraded: webhook worker stale, ...)`; page serving is unaffected, so a stuck worker does not pull the instance out of rotation. On the native build the identity mail worker is checked the same way (silent for more than 20s: `ready (degraded: mail worker stale, ...)`). Monitor the body (or logs) to catch a stale worker before undelivered webhooks or codes pile up. |
| `/health/alive`       | Kratos  | Liveness.                                              |
| `/health/ready`       | Kratos  | Readiness (checks DB connectivity).                    |
| `/health/alive`       | Hydra   | Liveness.                                              |
| `/health/ready`       | Hydra   | Readiness (checks DB connectivity).                    |

Wire all three readiness probes into your load balancer / orchestrator.

### Metrics

Forseti exposes a Prometheus `/metrics` endpoint on the internal listener (`[internal].bind`) as a commercial feature: it needs a license with the `observability` capability and a configured scrape token, and it 404s otherwise. It serves HTTP RED metrics (request counts, latency, by method/route/status) plus a couple of bridged operational gauges. See [Commercial: Observability](commercial/observability.md) for enabling it, what it exposes, and the scrape config.

Hydra and Kratos expose their own Prometheus metrics on their admin ports, independent of this.

## Common gotchas

Gotchas specific to the Kratos build (cookie domain, CORS, AAL2, return URLs, WebAuthn, registration hooks) are in the Kratos guide's [Common gotchas](./operator-guide-kratos.md#common-gotchas).

### Issuer URL changes

If `urls.self.issuer` in `hydra.yml` ever changes, every previously-issued id_token becomes invalid (it embeds `iss`). Existing OAuth2 clients also discover endpoints via `<issuer>/.well-known/openid-configuration`, so OIDC discovery URLs change as well. Treat the issuer URL as immutable post-launch. On the built-in OAuth build the issuer is `[self].url`, and the same applies to it.

## Commercial license

Forseti ships an offline-signed license gate under `src/commercial/` that unlocks the paid-tier features outlined in [Commercial features](./commercial/index.md). The open-source build runs without a license and surfaces an upsell page on any gated capability — Organizations, SAML connectors, SCIM, SIEM streaming, bulk admin operations.

### Activation

Paste the license blob you received from sales at `/admin/license` and click **Activate**. A license is a base64 blob of about 4.8 KB, signed with ML-DSA-65 and Ed25519 together (the composite `id-MLDSA65-Ed25519-SHA512`); both signatures have to verify against one of the two public keys baked into the binary (`src/commercial/pubkey.der` for licenses issued by hand, `src/commercial/web-pubkey.der` for licenses from the shop). No network call is made during activation. Verified licenses are persisted in the Forseti-owned `forseti_license` table as a singleton row and survive restarts.

Each instance reads the license at boot and keeps it in memory. `/admin/license` updates the database and the instance that handled the request, so with more than one instance, restart the others after you activate or replace a license. Until then they apply the one they booted with.

Older license keys (the 364-character Ed25519-only format) are not accepted: pasting one shows "This license key uses an older format that this version of Forseti no longer accepts. Request a new license key.", and one already stored in the database leaves Forseti running unlicensed after the upgrade, with `license: persisted blob no longer verifies; operator must re-activate` and the reason in the log. Request a new key and activate it at `/admin/license`.

### Configuration

```toml
[license]
purchase_url = "https://example.com/buy"
```

- `purchase_url` — where the upsell page's CTA points. Empty default falls back to `mailto:<brand.support_email>`.

After `expires_at`, gated features stay read-only for a fixed **30 days** before hard-gating. This grace window is not operator-configurable.

### Revocation tradeoff

Licenses are **offline-verified**. Forseti never phones home, so once a blob is signed it can't be revoked remotely. Two mitigations:

- **Yearly licenses self-expire.** A leaked Pro or Enterprise blob is invalid within the renewal window, automatically.
- **Lifetime licenses are sold only on the Light tier**, where the blast radius of a leak is bounded by the per-license org cap.

If you need true revocation (e.g. a customer churns with 9 months left on their Pro renewal), the operational answer today is to re-issue every outstanding license against a rotated keypair — the leaked blob fails signature verification on the next deploy. Plan key rotation as a customer-facing event, not a routine operation.

### Pubkey rotation

To rotate the verification key:

1. In the issuer repo (`signet`), run `signet-issuer keygen --product forseti --force` (add `--web` for the shop key) to generate a fresh keypair.
2. Copy `keys/forseti/public.der` into Forseti at `src/commercial/pubkey.der` (or `web-public.der` to `src/commercial/web-pubkey.der`) and rebuild.
3. Re-issue every outstanding license against the new private key and ship the new blobs to customers.
4. Roll out the new binary. Forseti logs `license: persisted blob no longer verifies; operator must re-activate` and falls back to `Unlicensed` for any unmigrated install.

No overlap window: an install on the new binary won't accept blobs signed by the old key.

## Organizations

Even OSS deployments carry a real `organizations` table (seeded with one "Default" row). Multi-org is a commercial feature gated on `Feature::Orgs`; the Default org is free.

### Default-org admin

`/settings/organization` is the operator UI for renaming the Default org, swapping its logo, setting a support email, and managing members. The page replaces the old "edit `config.toml` to add admins" workflow — `admin.allowed_emails` still works (it's the *Forseti-wide* allowlist, separate from per-org `owner`/`member` roles), but new admins land cleanly via Member promotion in the UI.

### First-user bootstrap

The first identity to complete registration on a fresh install is auto-promoted to `owner` of the Default org. The threat model assumes the operator is the first to register on a freshly-deployed instance.

Identities whose email matches `admin.allowed_emails` are also auto-promoted to Default-org `owner` regardless of registration order, so Forseti admins always have governance in the Default org.

### Per-org branding

An org owner sets branding on the org's settings page (`/settings/organization/branding`), and those values override `[brand]` in `config.toml` for any request resolved into that org's scope; unset fields fall back to `[brand]`. Branding covers:

- **Theme preset** — `default`, `midnight`, or `cyberpunk`, each with an auto-derived dark-mode variant.
- **Brand colours** — primary, on-primary (foreground on the primary), and secondary, entered as hex; the derived dark-mode palette is contrast-checked.
- **Logo** — either a `logo_url` (absolute HTTPS; private, loopback, and cloud-metadata addresses are rejected) or an **uploaded** image (PNG/JPEG/WebP, ≤256 KB, validated by magic bytes and served from Forseti at `/branding/{slug}/logo`).
- **Support email**, and the **public-login** toggle that exposes the org's landing page at `/o/{slug}`.

The active org's theme white-labels the whole authenticated app, not just the login screen. The Default org is treated like any other org for this resolution — operators who want a single brand for everyone leave the Default org's branding empty.

### Slugs and invites

- An org's slug can be part of the `groups` claim, so a slug given up by a rename or a deletion is never given to another org. The org that renamed itself can take its old slug back; a deleted org's slugs stay reserved. Creating an org with such a slug or renaming one to it is refused.
- `default` is reserved for the Default org, along with the names of Forseti's own routes (`admin`, `login`, `settings` and so on).
- Reserved org names (`reserved_names` below) match whole words: "Factory" passes, "Ory Login" doesn't.
- Accepting an invite deletes the org's other pending invites to the same address. Removing a member deletes the org's pending invites to every verified address of theirs, and is refused while those addresses can't be read. Inviting an address again deletes the older pending invites to it once the new mail is sent, so only the latest link works.

### `[orgs]` configuration

| Key                              | Type     | Default   | Description                                                                                  |
|-----------------------------------|----------|-----------|------------------------------------------------------------------------------------------------|
| `active_org_cookie_ttl_seconds`   | u64      | `2592000` (30d) | Validity of the signed `forseti_active_org` switcher cookie.                            |
| `invite_ttl_days`                 | i64      | `7`       | How long a minted org invite stays claimable.                                                  |
| `invites_per_recipient_per_hour`  | usize    | `5`       | Invites to one address per hour, across all orgs. `0` disables the limit. |
| `invites_per_org_per_hour`        | usize    | `100`     | Invites one org can send per hour. The same number caps what one person sends per hour across all their orgs, invites and domain-verification mails together. `0` disables both. |
| `reserved_names`                  | string[] | (code-baked set) | Org-name denylist (create + rename), case-insensitive/confusable-folded match on whole words: `google` matches "Google-Login", not "Googleplex". An entry of several words matches them in sequence. When absent, falls back to the built-in operator-brand denylist (`src/orgs/reserved_names.rs`). |
| `logo_ip_rate_per_minute`         | u32      | `60`      | Per-IP rate limit on `GET /branding/{slug}/logo`, requests per minute. `0` disables the bucket. |
| `logo_ip_rate_per_hour`           | u32      | `600`     | Per-IP rate limit on `GET /branding/{slug}/logo`, requests per hour, in parallel with the per-minute bucket. `0` disables the bucket. |
| `landing_ip_rate_per_minute`      | u32      | `60`      | Per-IP rate limit on `GET /o/{slug}` (the public landing page), requests per minute. `0` disables the bucket. |
| `landing_ip_rate_per_hour`        | u32      | `600`     | Per-IP rate limit on `GET /o/{slug}`, requests per hour, in parallel with the per-minute bucket. `0` disables the bucket. |
| `landing_global_rate_per_minute`  | u32      | `300`     | Global (all-callers-share-one-bucket) rate limit on `GET /o/{slug}`, requests per minute, shared across every slug. `0` disables the bucket. |
| `landing_global_rate_per_hour`    | u32      | `3000`    | Global rate limit on `GET /o/{slug}`, requests per hour, in parallel with the per-minute global bucket. `0` disables the bucket. |
| `domain_verify_http_file_enabled` | bool     | `true`    | Offer the HTTP well-known-file domain-ownership method on the domains page. `false` disables it deployment-wide. |
| `domain_verify_dns_txt_enabled`   | bool     | `true`    | Offer the DNS TXT domain-ownership method. |
| `domain_verify_email_enabled`     | bool     | `true`    | Offer the email (`admin@`/`postmaster@`) domain-ownership method. |
| `domain_verify_http_timeout_seconds` | u64  | `10`      | Total timeout for the HTTP well-known-file fetch. |
| `domain_max_per_org`              | u32      | `100`     | Ceiling on registered domains (pending + verified) per org; bounds row growth and challenge-email fan-out. |

### External access mode (public self-serve)

A licensed, non-Default org can switch from **internal** (invite-only, the default) to **external**, which stands up a public landing page at `/o/<slug>` and a self-serve `/join/confirm` flow. Only an org owner with an active Orgs license can flip the switch (`require_external_mode_writable`); the Default org can never be external.

**Admins-only directory, hard-enforced.** Switching to external automatically sets the member-directory visibility to administrators-only and turns public login on. Unlike other visibility settings, administrators-only is **not** just a default for external orgs — it's enforced: an owner cannot loosen it to a more open policy while the org stays external. The attempt is rejected with a `400` and recorded in the audit log (`org.visibility_changed`, `warning` severity, marked failed) so a misconfigured or coerced owner leaves a trail. Switching the org back to internal lifts the restriction.

**Joining needs a verified address.** `/join/confirm` joins a signed-in visitor as a **member** when they confirm and their address is verified, the same bar as accepting an invite. Someone with an unverified address is sent to `/verification` first and joins nothing until they come back and confirm. Keep the [unverified-account reaper](#unverified-account-reaper) running for sign-ups that never verify.

**`trust_forwarded_for` prerequisite.** The rate limits on `/o/{slug}` and `/registration` are per-IP; behind a proxy they're only meaningful when `[proxy].trust_forwarded_for` is `true` and `trusted_hops` matches your proxy chain (see the [proxy guide](./operator-guide-proxy.md)). Otherwise every caller shares the proxy's address and one bucket — the global bucket (`[auth]`/`[orgs]` `*_global_rate_*`) is the backstop either way.

**Rate-limit posture and its limit.** `GET /o/{slug}` and `GET /registration` both carry paired per-IP + global buckets (see [`[orgs]` configuration](#orgs-configuration) and [`[auth]` configuration](./operator-guide-configuration.md#auth-configuration) above). The known gap: the actual registration **POST** goes straight from the browser to Kratos's own public endpoint — Forseti never sees it — so Forseti's `/registration` limit only bounds page *renders*, not submissions. Rate-limit Kratos's own public API at the reverse-proxy layer if you need to bound the POST itself.

**CAPTCHA: not implemented, by design.** Forseti doesn't own the registration POST (see above), so a server-enforced CAPTCHA would need a blocking Kratos `before` hook plus a new Forseti verify webhook plus a client-side widget plus org-conditional logic — a multi-system integration disproportionate to what this phase covers. A client-side-only widget with no server-side check would be a placebo, so none was built. If you need bot-resistant signup today, put a CAPTCHA-capable WAF or reverse-proxy rule in front of Kratos's public registration endpoint.

### Internal domain auto-join

The complement to external mode, for **internal** orgs: an owner registers email domains the org controls, and a user whose **verified** email matches an ownership-proven domain is offered a one-click prompt to join that org (as a `member`) — the workforce equivalent of "anyone with an `@acme.com` address can join the Acme org". Managed at `/settings/organization(s)/{slug}/domains`; owner-only, licensed, non-Default, and internal-only (external orgs use the self-serve path above instead).

**Opt-in and prompt-based, never silent.** Domain auto-join only happens when the owner sets the org's join policy to **auto-join** (the default is invite-only); an internal org with proven domains but the invite-only policy stays invite-only. Even with auto-join on, the user is *prompted* on their dashboard ("You have a verified `<domain>` address, join `<Org>`?") and joins only on explicit confirmation. The proven domain replaces the admin invite as the authorization, but the join is still an explicit act.

**Ownership must be proven** — a domain is not honoured until the org demonstrates control via one of three methods, each individually disableable in `[orgs]` config:

- **HTTP well-known file** (`domain_verify_http_file_enabled`) — Forseti fetches `https://<domain>/.well-known/forseti-domain-verify` and checks it contains the minted token. The fetch runs through the same SSRF guard as outbound webhooks (HTTPS-only, internal/loopback/link-local/IMDS addresses rejected, DNS-rebinding re-checked at connect, no redirects, size-capped, `domain_verify_http_timeout_seconds` timeout), so an owner cannot point a "domain" at an internal host.
- **DNS TXT** (`domain_verify_dns_txt_enabled`) — a TXT record at `_forseti-verify.<domain>` must contain the token.
- **Email** (`domain_verify_email_enabled`) — the token is mailed to `admin@<domain>` and `postmaster@<domain>`; the owner pastes it back. The owner's own address has to be verified first; Forseti sends them to the verification page otherwise. The confirmation is a constant-time compare, and the mail names the requesting org and actor so abuse of a paid account is attributable. Adding a domain this way counts towards the person's hourly mail limit, `invites_per_org_per_hour` (default 100, 0 disables), which they share across invites and all their organizations; over it the domain isn't added.

**Guardrails.** A domain can be verified under **at most one org** globally (a partial unique index, not just app logic), so no org can claim a domain another already owns or absorb its users. Freemail/public domains (gmail, outlook, proton, …) are rejected at add time. Eligibility is gated on the user's **specific** verified address (never the raw trait email), re-checked at the moment they confirm the prompt — so an unverified `ceo@victimcorp.com` registration is never offered or joined, and the prompt appears only once the user has clicked their verification link. `domain_max_per_org` caps how many domains an org can register.

**Prerequisite.** Because the join requires a genuinely verified address, this feature only works if Kratos email verification is enabled and identities are not created pre-verified (the playground default). Social sign-ins through Apple, and through Google with a Gmail or Workspace address, are the deliberate exception — their addresses arrive already verified (see [Which providers' verification Forseti trusts](./operator-guide-kratos.md#which-providers-verification-forseti-trusts)), so a Google Workspace user on a domain your org has proven is eligible for auto-join on first sign-in. If you'd rather every auto-join be backed by a mail round-trip Forseti performed itself, hand-edit those mappers to drop the `verified_addresses` block. Removing a domain stops future auto-join but does not remove members who already joined under it.

### `[identity]` configuration

```toml
[identity]
unverified_ttl_days = 7
privileged_session_minutes = 15
```

- `unverified_ttl_days` — TTL applied by the `unverified-prune` CLI. Identities whose verifiable addresses are all unverified are deleted when both the identity and its newest address were created more than N days ago (an address without a timestamp counts as the identity's age). Default `7`. GitHub uses `30`; we run more aggressive because a stuck unverified squatter blocks the legitimate owner. Operators with a slower onboarding flow can dial up.
- `privileged_session_minutes`: how long after sign-in a session may change settings without signing in again. Default `15`. Forseti uses it for the password-page deadline and for the settings pages it gates itself; on the Ory build Kratos enforces its own `selfservice.flows.settings.privileged_session_max_age`, so keep the two equal. On the native build it is the only setting for the window.

The native build reads more keys here (session lifespan, password policy, sign-in throttles, closing self-registration with `registration_enabled`, upstream providers); see the native guide's [`[identity]` configuration](./operator-guide-native.md#identity-configuration). The Kratos build reads no other `[identity]` keys; its identity settings live in `kratos.yml` (see [Kratos configuration](./operator-guide-kratos.md#kratos-configuration)).

### Unverified-account reaper

```bash
forseti unverified-prune
```

Walks Kratos's identity list and deletes any identity that's both old enough and still unverified. Mirrors `audit-prune` — same exit code semantics (0 = success, 1 = failure), same `[database].skip_migrations` plumbing (no migrations needed at all for this CLI; it only touches Kratos).

**Strongly recommended as a cron, not just a CLI you might forget to run.** Example systemd timer + service:

```ini
# /etc/systemd/system/forseti-unverified-prune.timer
[Unit]
Description=Daily unverified-account reaper

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target

# /etc/systemd/system/forseti-unverified-prune.service
[Unit]
Description=Run forseti unverified-prune
After=network.target

[Service]
Type=oneshot
User=forseti
WorkingDirectory=/opt/forseti
ExecStart=/opt/forseti/forseti unverified-prune
```

The reaper, together with the per-invite verified-only check and the hand-rolled claim-email flow at `/claim-email`, closes the unverified-email-squatting gap left by Kratos's default registration.

### Deleting an identity

```bash
forseti delete-identity <id>            # asks for confirmation on a terminal
forseti delete-identity <id> --yes      # no prompt; required when stdin is not a terminal
forseti delete-identity <id> --force    # delete a sole organization owner anyway
```

`<id>` is the Kratos identity id (shown on `/admin/identities/{id}`). On a terminal the command prints the identity's verified email and waits for the id or that email to be typed back; a mismatch exits 1 without deleting. Off a terminal (cron, CI, a pipe) the prompt is refused with exit 2 unless `--yes` is given. Exit 0 means the identity is gone. Exit 1 means the deletion was refused or failed and the identity is intact, or that Kratos answered neither the delete nor the lookup after it; run the command again when Kratos is back. That last case also writes the audit row, marked failed, for every entry point, and logs the command to run.

With `--yes`, an id that doesn't exist counts as deleted: the command removes whatever rows and OAuth grants still name it, writes the audit row and exits 0. That finishes a deletion that was cut short, except that invites to the identity's addresses and references stored by email stay, because the addresses went with the identity. It also means a mistyped id is not reported. Without `--yes` an unknown id exits 1. Delete on `/admin/identities/{id}` treats an id that doesn't exist the same way.

The command reads the same `config.toml` as the server, runs migrations idempotently, and uses the webhook signing key at `[webhook].signing_key_path`; if the file is missing it generates one and says so, the same as the server does on boot.

Deletion refuses an identity that is the only owner of an organization with other members, for the settings page, the admin page, this command and `unverified-prune` alike (a refused prune counts as failed). `unverified-prune` also skips an identity whose address was verified after the run listed it. Transfer ownership first, or pass `--force`: the identity is deleted, the organization keeps no owner, and the command prints one `left without an owner: <name>` line per organization (also recorded in the audit row as `orgs_left_without_owner`).

**What deletion removes and what it leaves.** Every entry point (the settings page, `/admin/identities/{id}/delete`, this command, the email-reclaim flow and `unverified-prune`) runs one deletion function, so the outcome is the same regardless of who triggered it:

- Removed: the Kratos identity with its credentials and sessions; Hydra login and consent sessions; organization and team memberships; the POSIX account, SSH keys, offline secret and device sessions; the member profile; the list of apps it authorized; linked-provider and SAML link rows; pending invites the identity sent; invites addressed to the identity's verified addresses (settings page, admin page and CLI only; reclaim and prune keep them for the address's next owner).
- Left in place: audit rows naming the identity, which age out under `[audit].audit_retention_days`; its username and earlier ones, reserved without a link to the identity (reclaim and prune free them when the account never verified an address, see [Usernames](#usernames)); organizations, teams, hosts, domains, SAML connections, resources and client verifications the identity created or added, with the `created_by`/`added_by`/`verified_by` reference set to NULL so the objects stay usable by their other members; on the native build also flow-hook calls not delivered yet or dead-lettered, whose body can name the identity (delivery empties it, an admin discards a dead letter on `/admin/webhooks`).
- Notified, not forced: every OAuth2 client the identity authorized and didn't revoke that registered an `account_deletion_url` receives a signed `account-purged` event through the outbox (see [Account deletion notices](./operator-guide-configuration.md#account-deletion-notices)). Receivers delete their own copy; Forseti never reaches into them. For apps without a receiver, see [Third-party apps after a deletion](./operator-guide-configuration.md#third-party-apps-after-a-deletion).

The output lists what was removed (`removed: ...`; `invites` counts the ones addressed to the identity and the pending ones it sent) and, when a step after the Kratos delete failed, which steps left something behind (`left as orphans: ...`; `oauth_login_sessions` and `oauth_grants` are sessions and grants at the OAuth server). Run the command again with `--yes` to retry them. The audit row is `admin.identity.deleted` at critical severity with actor kind `system`, source `delete-identity`, and `reason = cli`.

### Re-claim flow safety rails

The claim-email flow lets the legitimate owner of an email reclaim it from an unverified squatter. Two safety rails the operator should understand:

- **Admin-allowlist refusal.** If the squatter's email is in `admin.allowed_emails`, the claim is refused (both at mint and at confirm). Without this, an attacker watching for fresh entries in the allowlist could race the operator: as soon as a new admin email lands but before it's verified, an attacker could claim it and inherit Forseti-admin. The refusal logs `WARN claim-email: refused — target email is in admin.allowed_emails` with the email + target identity id, but externally returns the same generic banner as the not-found branch (no enumeration leak). When that warn fires, the right escape hatch is for the operator to delete the bogus identity via `/admin/identities` and let the legitimate owner register clean.
- **TOCTOU re-check at confirm.** If the legitimate owner happens to walk through `/verification` between the moment the claim code is minted and the moment the claimer submits it, the confirm path refuses to delete (now-verified identities are off-limits). Avoids the case where a verified user gets wiped because a race-window claim was already in flight.

The claim **destroys** the squatter's identity and redirects the claimer to a fresh `/registration`. The claimer does not inherit any state — they pick their own password, set their own traits, and get a new Kratos identity UUID. Email ownership proves only the right to delete + register-fresh; it does not transfer the existing account.

## Commercial features

Some features are gated behind a commercial license — see [`commercial/`](./commercial/index.md) for the overview and licensing model. In particular, **Enterprise SAML SSO** (per-org `/sso/{slug}` login against a corporate IdP) is documented in [`commercial/saml.md`](./commercial/saml.md), and the multi-org model in [`commercial/organizations.md`](./commercial/organizations.md).

## Further reading

- [`../README.md`](https://github.com/franzos/forseti/blob/master/README.md) — project overview and quickstart
- [`integration-guide.md`](./integration-guide.md) — downstream app integration
- [Ory Kratos docs](https://www.ory.sh/docs/kratos)
- [Ory Hydra docs](https://www.ory.sh/docs/hydra)
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
- [OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)
