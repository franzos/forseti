<div align="center">
  <img src="assets/logo.png" alt="Forseti" width="128" />

  # Forseti

  **The web UI Ory doesn't ship.** Every self-service identity flow for [Ory Kratos](https://www.ory.sh/kratos/) and [Ory Hydra](https://www.ory.sh/hydra/) — login, registration, recovery, MFA, OAuth2 consent — plus an admin console, in a single server-rendered binary.

  [![CI](https://github.com/franzos/forseti/actions/workflows/ci.yml/badge.svg)](https://github.com/franzos/forseti/actions/workflows/ci.yml)
  [![Release](https://github.com/franzos/forseti/actions/workflows/release.yml/badge.svg)](https://github.com/franzos/forseti/actions/workflows/release.yml)
  [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/franzos/forseti/badge)](https://scorecard.dev/viewer/?uri=github.com/franzos/forseti)
  [![License: AGPL v3](https://img.shields.io/badge/license-AGPLv3-blue.svg)](LICENSE)
  [![Container](https://img.shields.io/badge/ghcr.io-forseti-097aba?logo=docker&logoColor=white)](https://github.com/franzos/forseti/pkgs/container/forseti)

</div>

Ory's engines are excellent, but headless — you get APIs, your users need pages. Forseti is the missing frontend: one binary that talks to Kratos (identity) and Hydra (OAuth2/OIDC) and gives your users real screens for every flow, plus an admin surface for operators.

### Why Forseti

Because it's backed by software the giants scale with — OpenAI self-hosts Ory Hydra to issue tokens for ChatGPT — so your auth load rides on the most battle-tested engine in this space, not on Forseti itself. And it doesn't lock you in: Ory is the contract, Forseti is just the face. You can move to [Ory Network](https://www.ory.sh/) (their cloud) later, or build your own frontend against the same Kratos and Hydra APIs and swap it in. That makes Forseti a low-risk stepping stone — and, since it's fully themeable, a fine permanent answer if it's all you ever need.

<p align="center">
  <img src="docs/assets/screenshots/dashboard.png" alt="Self-service dashboard" width="32%" />
  <img src="docs/assets/screenshots/client-picker.png" alt="App template picker" width="32%" />
  <img src="docs/assets/screenshots/settings.png" alt="Account settings" width="32%" />
</p>

## What you get

| | |
| --- | --- |
| 🔐 **Every Kratos flow, server-rendered** | Login, registration, recovery, verification, and the full settings hub — profile, password, MFA/TOTP, passkeys, social logins, active sessions. |
| 🪪 **OAuth2 / OIDC bridge** | Login, consent, and logout screens for Hydra's authorization-code flow — turn Forseti into a drop-in OIDC provider for your own apps. |
| 🤖 **MCP authorization** | Authorize your Model Context Protocol servers off the same stack. Claude Code, Claude Desktop and claude.ai onboard themselves over CIMD — no registration endpoint, nothing to set up per connection — and one registry row decides which audiences consent can mint. [How it works ↓](#authorizing-mcp-servers) |
| 🧩 **40+ app templates** | One-click, pre-filled OAuth2 client setup for popular self-hosted apps (GitLab, Nextcloud, Vaultwarden, Grafana, Immich, …) — redirect URIs and per-app OIDC quirks already filled in. [Full list →](docs/operator-guide.md#app-templates) |
| 🛠️ **Admin console** | Manage identities, sessions, and OAuth2 clients; a resource registry for the audiences consent may grant; append-only audit log; live status dashboard. |
| 🏢 **Organizations** | Multi-tenant orgs with members, invites, per-org theming (brand colours, a preset, and an uploaded logo — the authenticated app is white-labelled by the active org), and per-org OIDC claims. Each org runs **internal** (invite-only) or **external** — a public self-serve signup page at `/o/{slug}` — plus optional email-domain auto-join for workforce orgs. |
| 📊 **Observability** *(licensed)* | Prometheus `/metrics` on the internal listener, token-gated: HTTP request counts and latency plus a couple of bridged operational gauges. [Setup →](docs/commercial/observability.md) |
| 🐧 **Linux host auth** *(preview)* | Back your Linux logins off the identity store: NSS `passwd`/`group` + per-user SSH-key distribution, interactive `ssh`/console login via the OAuth Device Authorization Grant (RFC 8628), and offline passphrase login when the server's unreachable. [Setup →](docs/operator-guide-linux.md) |
| 🌍 **Ten languages** | UI translated into English, German, French, Spanish, Italian, Portuguese, Russian, Thai, Chinese, and Arabic (RTL-aware), including Kratos's own error messages. A footer switcher sets the language; otherwise it follows the browser's `Accept-Language`. |
| 🌗 **Light & dark** | A built-in theme toggle (light / dark / follow-system) across every page. |
| 🛡️ **Production-minded** | CSRF on every form, signed cookies, rate-limited public endpoints, and an account-deletion webhook saga with retries. |

## Two builds: with Ory, or standalone

Every release ships two builds of Forseti. The first is what most of this page describes.

| | Forseti | Forseti standalone |
| --- | --- | --- |
| **Services to run** | Forseti, Kratos, Hydra | Forseti |
| **Identities and sign-in flows** | Ory Kratos | Forseti's own database |
| **OAuth2 / OIDC server** | Ory Hydra | Built into Forseti |
| **Pick it when** | You already run Ory, or you need what only Ory has: your own identity schema, sign-in by emailed code, Apple sign-in, flow hooks, token hooks, opaque access tokens | It's a fresh install and you want one binary and one database |
| **Tarballs** | `forseti-<target>.tar.gz` | `forseti-standalone-<target>.tar.gz` |
| **Packages** | `forseti` | `forseti-standalone` |
| **Container image** | `ghcr.io/franzos/forseti:latest` | `ghcr.io/franzos/forseti:standalone` |
| **Start here** | [Quickstart](#quickstart) | [Standalone quickstart](docs/standalone.md) |

The native backends in the standalone build are new in the 0.2 series, and they're my code, not Ory's. The argument under [Why Forseti](#why-forseti) (your auth load sits on Ory's engines) only holds for the build with Ory. What you get in return is two services less to run, configure and back up.

There's no import between the two: identities, clients and consents stay where they were created, so pick before the first user registers. [Comparing the builds](docs/feature-comparison.md) lists every feature that differs, row by row.

The backends are cargo features, one for identity and one for OAuth, so the two mixed pairs exist too: native identity with Hydra, and Kratos with the built-in OAuth server. They aren't released; build them from source with `--no-default-features --features identity-native,oauth-ory` or `identity-ory,oauth-native`.

## Authorizing MCP servers

The MCP 2026-07-28 spec is OAuth 2.1 + OIDC, so Hydra fits. What it's missing is CIMD ([ory/hydra#4061](https://github.com/ory/hydra/issues/4061)) and RFC 8707 `resource=`, which it ignores entirely. Forseti fills both gaps:

- **Clients onboard themselves.** Under CIMD the `client_id` *is* an HTTPS URL pointing at a metadata document the client's vendor hosts. Forseti's `/oauth2/authorize` shim fetches it (https only, public IPs, no redirects, 5 s timeout, 64 KiB cap), validates it, upserts the Hydra client and forwards into Hydra; the built-in OAuth server does the same against its own client store. Someone runs `claude mcp add yourapp https://mcp.yourapp.com/mcp --transport http`, signs in, and it works. RFC 7591 Dynamic Client Registration is retired: no `registration_endpoint` anywhere.
- **You decide which audiences exist.** One row at `/admin/resources` naming your canonical resource URI lets consent bind it into an access token's `aud`. Default deny: an unregistered resource comes back `aud: []`, and a CIMD document can't mint itself an audience. Effective on the next consent, no restart.
- **Discovery says so.** Forseti serves the RFC 8414 path-insertion documents with `client_id_metadata_document_supported: true` and the shim's `authorization_endpoint`, cross-origin, because claude.ai reads them from the browser.

A CIMD client's consent screen leads with the **host** of its metadata URL (`claude.ai`) — the part whoever runs it provably controls — with the self-asserted name on a second line. The verified badge shows only after an operator reviews the client. No auto-grant; the screen renders every time.

Your side is two endpoints and a header: an RFC 9728 metadata document, `WWW-Authenticate` on the 401, and local JWT validation against Hydra's JWKS.

Two limits: tokens are bearer-only, no DPoP yet, and clients that speak only DCR — Cursor, as of mid-2026 — won't connect until they ship CIMD. Details in the [integration guide](docs/integration-guide.md#protecting-an-mcp-server); the operator checklist is in the [operator guide](docs/operator-guide-mcp.md#mcp-support).

## Organization claims over OIDC

Forseti can fold the caller's org membership into the ID token and userinfo, so a connected app does tenant-aware access control without a second API call. Three opt-in scopes cover different needs; grant a client any combination (each still needs the user's consent, and only shows up when requested):

| Scope | Claim shape | Covers | Standardized? | Reach for it when |
| --- | --- | --- | --- | --- |
| `groups` | Flat array of team slugs | Teams of the **org you select for the client** | De-facto (widely implemented) | Wiring a third-party app (ArgoCD, Grafana, Harbor, Proxmox, …) that maps a `groups` claim to its own roles |
| `org` | One object: org + the user's role in it | The **org you select for the client** | Forseti-specific | An app that only cares about one tenant |
| `orgs` | Array of `{id, slug, role, name}` | **Every** org you belong to | Forseti-specific | A multi-tenant app (e.g. Stackpit) that renders an org switcher and enforces per-org roles |

`groups` is the portable path: it's in no RFC, but enough apps read a `groups` claim that it's become the lingua franca for role mapping, which is why the app templates use it. `org`/`orgs` are richer and self-describing (they carry the role explicitly) but only an app written against Forseti's shape can consume them. No off-the-shelf IdP emits `orgs`, and no generic app reads it.

One thing to keep in mind: `groups` and `org` come from the org an operator selects on the client (Default until then), while `orgs` spans all memberships, so for a multi-tenant app the two can look like they disagree. That's by design, not a bug: otherwise anyone could create an org with a team called `admins` and become admin in your apps. With all orgs selected, `groups` holds `org-slug/team-slug` instead. [Details →](docs/operator-guide.md#organization-for-the-groups-and-org-claims)

## OSS vs commercial

| | OSS (unlicensed) | Commercial (licensed) |
| --- | --- | --- |
| Identity portal | Full self-service portal, single default org | Same, plus named orgs beyond Default |
| Enterprise SAML SSO | Unavailable | Per-org connections at `/sso/{org-slug}` |
| Linux (POSIX) auth accounts | Up to the free seat cap | Higher seat cap |
| Observability | Unavailable | Prometheus `/metrics` on the internal listener, token-gated |
| Health checks, JSON logs | Full | Full |

See [Commercial features](docs/commercial/) for the licensing model, the grace period on expiry, and full detail on each feature.

## How Forseti compares

Here's the thing: Forseti isn't another from-scratch identity engine. Rauthy, Kanidm, Keycloak and FreeIPA each implement their own protocol stack and their own datastore — they *are* the engine. Forseti is the part Ory never shipped: a server-rendered UI, an admin console, multi-tenant orgs, and governance, sitting in front of [Ory Kratos](https://www.ory.sh/kratos/) and [Ory Hydra](https://www.ory.sh/hydra/) — engines that are already OpenID-certified and battle-tested in production. So the comparison below is a little apples-to-oranges, and that's rather the point.

Legend: **✓** built-in · **◐** partial / via add-on / consumes-not-serves · **✗** no · **†** commercial license

| | **Forseti** | **Rauthy** | **Kanidm** | **Keycloak** | **FreeIPA** |
| --- | :---: | :---: | :---: | :---: | :---: |
| **What it is** | UI + governance layer on Ory | Standalone OIDC provider | Passkey-first IdM | Full IAM server | Linux/Unix domain IdM |
| **Language** | Rust (Axum) | Rust | Rust | Java / Quarkus (JVM) | C + Python |
| **OIDC / OAuth2 provider** | ✓ (Hydra, or built in) | ✓ | ✓ | ✓ | ◐ inbound only |
| **SAML 2.0** | ✓ † | ✗ | ✗ | ✓ | ◐ via Keycloak |
| **TOTP + passkeys/WebAuthn** | ✓ (AAL2-enforced) | ◐ passkey-first | ✓ (passkey attestation) | ✓ | ✓ (+ smartcard) |
| **Multi-org / tenancy** | ✓ † | ✗ | ✗ | ✓ realms + orgs | ✗ |
| **Upstream IdP brokering / social login** | ✓ (Kratos, or native OIDC + GitHub) | ✓ | ✗ by design | ✓ | ◐ device-grant |
| **LDAP / RADIUS / Unix (POSIX) hosts** | ◐ POSIX/PAM ² | ◐ PAM/NSS | ✓ | ◐ federation | ✓ (core) |
| **Admin console (web)** | ✓ | ✓ | ◐ CLI-first | ✓ | ✓ |
| **End-user self-service UI** | ✓ (the whole point) | ✓ | ✓ | ✓ | ◐ limited |
| **Datastore** | SQLite / Postgres¹ | Embedded (Hiqlite) / Postgres | Own embedded DB | External RDBMS | 389 DS (LDAP) |
| **Footprint** | Binary + Ory services, or a single binary (standalone) | Single binary (~50 MB) | Single binary | JVM, ~0.75–2 GB RAM | Heavy, Linux/RPM only |
| **License** | AGPL-3.0 + commercial gate | Apache-2.0 | MPL-2.0 | Apache-2.0 | GPLv3 |
| **Maturity** | Young; built on mature Ory | Pre-1.0, audited | Stable 1.x | Very mature (CNCF/Red Hat) | Very mature (Red Hat) |

¹ Forseti's own data. Kratos and Hydra each bring their own Postgres, so a full deployment runs several services - more moving parts than a single-binary Rauthy or Kanidm. [Forseti standalone](#two-builds-with-ory-or-standalone) drops both. † Organizations, SAML SSO, and the Prometheus `/metrics` endpoint are commercial features; the AGPL core runs as a fully working single tenant. SCIM, SIEM streaming and bulk-admin are on the roadmap, not shipped. ² Linux host auth (POSIX accounts, NSS, SSH-key distribution, PAM device-auth + offline login) ships as a **preview** - it backs POSIX hosts, but it's not an LDAP/RADIUS/Kerberos directory.

**Where Forseti wins.** If you've already bet on Ory — or you want a certified OAuth2/OIDC engine rather than a bespoke one — nothing else gives Kratos and Hydra real screens *and* an admin console *and* first-class multi-tenant organizations (members, invites, per-org branding, `org`/`orgs` OIDC claims). Rauthy, Kanidm and FreeIPA have no organizations model at all; only Keycloak does, and it costs you a JVM and a couple of gigs of RAM. You also get governance the others don't bundle: an append-only audit log, CIMD client onboarding for MCP with a default-deny audience registry, and an account-deletion webhook saga that emits signed RISC events.

**Where it doesn't.** Forseti is not a full directory. It now *can* back Linux logins — POSIX accounts, SSH-key distribution, and interactive PAM login for a fleet of hosts (a preview feature) — but if you need an LDAP server, RADIUS, or Kerberos, that's still Kanidm or FreeIPA territory, not this. If you want the smallest footprint, Rauthy or Kanidm will be lighter to run than Forseti with Ory alongside; Forseti standalone is a single binary too, but its backends are newer than theirs. And if you need the full enterprise kitchen sink — UMA, fine-grained authz, every protocol under one roof — Keycloak still does more, at the cost of operating Keycloak. Do take the table with a grain of salt: these projects move, and the facts here are current as of mid-2026.

## Quickstart

Every [release](https://github.com/franzos/forseti/releases/latest) comes in [two builds](#two-builds-with-ory-or-standalone). This is the one with Ory; standalone is [further down](#standalone).

### With Kratos and Hydra

A compose file under [`deploy/compose/`](deploy/compose/) runs the whole stack: Postgres, Kratos, Hydra, Forseti, and Caddy for TLS and rate limits. You need a server with ports 80 and 443, a DNS record, an SMTP relay, and Docker or rootful podman.

```bash
mkdir forseti && cd forseti
curl -L https://github.com/franzos/forseti/archive/refs/heads/master.tar.gz \
  | tar -xz --strip-components=3 forseti-master/deploy/compose
mkdir -p config/kratos config/hydra config/forseti data/forseti
cp .env.example .env                    # then fill it in
docker compose run --rm setup           # writes the Kratos, Hydra and Forseti config
docker compose up -d --build
```

The [quickstart](docs/quickstart-ory.md) goes through each step, up to the first admin, backups and upgrades.

If you already run Kratos and Hydra, take Forseti on its own: tarballs for x86_64 and aarch64 Linux (glibc), `.deb` and `.rpm` packages for x86_64 with a systemd unit, or the [container image](https://github.com/franzos/forseti/pkgs/container/forseti).

```bash
sudo apt install ./forseti_0.2.45-1_amd64.deb      # Debian, Ubuntu
sudo dnf install ./forseti-0.2.45-1.x86_64.rpm     # Fedora, RHEL, openSUSE
podman pull ghcr.io/franzos/forseti:latest
```

`forseti-config init` writes matching config files for all three, and `forseti-config check` tells you what an existing `kratos.yml` and `hydra.yml` are missing; both are described in the [Kratos guide](docs/operator-guide-kratos.md#config-cli). Forseti reads `./config.toml` (override with `FORSETI_CONFIG_PATH`); web assets, translations and database migrations are compiled in, so there's nothing else to deploy alongside. In the container image only `/app/data` is writable, and `forseti-config` runs with `--entrypoint forseti-config`.

### Standalone

The same three routes, with `standalone` in the name:

```bash
# tarball
curl -L -o forseti.tar.gz https://github.com/franzos/forseti/releases/latest/download/forseti-standalone-x86_64-unknown-linux-gnu.tar.gz

# package
sudo apt install ./forseti-standalone_0.2.45-1_amd64.deb      # Debian, Ubuntu
sudo dnf install ./forseti-standalone-0.2.45-1.x86_64.rpm     # Fedora, RHEL, openSUSE

# container image
podman pull ghcr.io/franzos/forseti:standalone
```

There's no Kratos or Hydra to set up. `forseti-config init --standalone` writes the config; it needs your URL, a working mailer and the admin's address, and the first admin registers through the browser. The [standalone quickstart](docs/standalone.md) has the steps. The `forseti` and `forseti-standalone` packages install the same paths, so it's one or the other on a host. `forseti --version` tells you which build a binary is.

> **Runtime note:** the binary links dynamically against `libpq` (the Postgres client). On a bare host install `libpq5` (Debian/Ubuntu) or `libpq` (most other distros); the container image already includes it. SQLite is bundled, so it needs nothing extra.

### Verify the download

Every tarball and package ships a `.sha256` next to it, and each release carries SLSA build provenance (`multiple.intoto.jsonl`) signed keylessly through Sigstore covering all of them. Download both alongside the artifact, then:

```bash
sha256sum -c forseti-x86_64-unknown-linux-gnu.tar.gz.sha256

# needs slsa-verifier: https://github.com/slsa-framework/slsa-verifier
slsa-verifier verify-artifact forseti-x86_64-unknown-linux-gnu.tar.gz \
  --provenance-path multiple.intoto.jsonl \
  --source-uri github.com/franzos/forseti
```

That proves the artifact came out of this repository's release workflow at that tag, not off someone's laptop. The same command works on a `.deb` or `.rpm`, and on the standalone files — swap the filename.

## Status

**Pre-release / active development.** Core flows work end-to-end against the Ory playground; APIs, config, and schema are still moving. Pin a commit if you build on it.

## Build from source

```bash
# 1. Bring up the playground (Kratos, Hydra, Mailcrab, Postgres)
make stack-up

# 2. Seed a deterministic admin (password + TOTP)
make seed-admin

# 3. Run Forseti (debug build) at :3000
make run
```

Open <http://localhost:3000>. Register at `/registration`, grab the verification email from Mailcrab at <http://127.0.0.1:4436>, and you're in.

For the full OAuth2 dance — register a Hydra client, run an auth-code flow, exchange a token — see the [integration guide](docs/integration-guide.md).

## How it fits together

```
      Browser
         |
         v
+------------------+        admin (server-only)
|     Forseti      | --------------------------------+
|   Rust / Axum    |                                 |
|       :3000      | --+                             |
+------------------+   |                             |
         |             |                             |
         | browser     | browser                     |
         |             |                             v
   +------------+ +------------+             | Kratos admin   |
   |  Kratos    | |   Hydra    |             | Hydra admin    |
   |  public    | |  public    |             | (internal only)|
   +------------+ +------------+             +-----------------+
         |             |
         +------+------+
                |
                v
         +--------------+
         |  Database    |
         | Postgres /   |
         |   SQLite     |
         +--------------+
```

The diagram shows the build with Ory. On the standalone build the Kratos and Hydra boxes go away: Forseti serves the identity flows and the OAuth2 endpoints itself, from its own database.

## Documentation

Full documentation is published at **<https://franzos.github.io/forseti/>**.

- [User guide](docs/user-guide.md) — for people using an account: signing in, registration, recovery, MFA, account settings
- [Quickstart with Kratos and Hydra](docs/quickstart-ory.md) - the whole stack from one compose file, up to the first admin
- [Standalone quickstart](docs/standalone.md) - installing Forseti standalone and the first admin
- [Operator guide](docs/operator-guide.md) — deployment topology, admin access, Hydra, secrets, backups
- [Configuration reference](docs/operator-guide-configuration.md) - every section of `config.toml`
- [MCP](docs/operator-guide-mcp.md) - Hydra as the authorization server for MCP servers
- [Operator guide — identity: Kratos](docs/operator-guide-kratos.md) — Kratos config, 2FA enforcement, the `forseti-config` verbs
- [Operator guide — identity: native](docs/operator-guide-native.md) — building the native backend, upstream providers, sessions, mail
- [Operator guide - OAuth: built in](docs/operator-guide-native-oauth.md) - the build without Hydra: issuer, signing key and its rotation, clients, CIMD, device sign-in, logout, tokens, what isn't served
- [Operator guide — reverse proxy](docs/operator-guide-proxy.md) — proxy topology, cookies, CSRF, CORS
- [Integration guide](docs/integration-guide.md) — consuming Forseti as an OIDC provider
- [Protecting an MCP server](docs/integration-guide.md#protecting-an-mcp-server) — CIMD onboarding, the resource registry, token validation, and what your MCP server has to implement
- [Linux authentication](docs/operator-guide-linux.md) — enroll hosts, provision POSIX accounts + SSH keys, PAM device-auth login, and offline access (preview)
- [Commercial features](docs/commercial/) — licensing model, plus the [Organizations](docs/commercial/organizations.md), [Enterprise SAML SSO](docs/commercial/saml.md), and [Observability](docs/commercial/observability.md) guides

## License

Forseti is dual-licensed:

- **AGPL-3.0** for the open-source core (everything outside `src/commercial/`)
- **Commercial license** for paid features in `src/commercial/`

Built on [Ory Kratos](https://www.ory.sh/kratos/) and [Ory Hydra](https://www.ory.sh/hydra/).

---

Forseti — named for the Norse god of justice and reconciliation.
