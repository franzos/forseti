# Enterprise SAML SSO

> Commercial feature — requires a license that includes the `saml` capability. See [Commercial features](./index.md) for the licensing model.

Per-org SAML login at `/sso/{org-slug}`. Forseti doesn't speak SAML itself — it drives a [SAML Jackson / Ory Polis](https://www.ory.com/docs/polis) bridge that you deploy alongside it. Jackson handles assertion validation, signatures, and IdP quirks; Forseti talks plain OAuth2 to Jackson and owns identity resolution, org membership, and session establishment.

## Prerequisites

SAML works on both identity backends: the default build, which fronts Ory Kratos, and the native build, which keeps identities in Forseti's own database (see [Native identity backend](../operator-guide-native.md)).

- A commercial license that includes the `saml` feature (activate at `/admin/license`).
- A deployed Jackson / Ory Polis instance reachable by both browsers and the Forseti server.
- On the Kratos build only: the recovery `link` method enabled. There Forseti establishes the post-SSO session via an admin-minted recovery (magic) link, and Kratos refuses to mint one without:

```yaml
selfservice:
  methods:
    link:
      enabled: true
```

Without this, every SSO login on the Kratos build fails at the final step. The playground's `infra/kratos/kratos.yml` already has it. The native build issues the session itself and needs nothing here.

## `[saml]` configuration

```toml
[saml]
jackson_url = "https://sso.example.com"
jackson_internal_url = "http://jackson:5225"  # optional server-to-server override
jackson_api_key = "change-me"                 # one of Jackson's JACKSON_API_KEYS
client_secret_verifier = "change-me"          # Jackson's CLIENT_SECRET_VERIFIER
identity_schema_id = "default"                # Kratos schema for JIT identities (Kratos build only)
sp_entity_id = "https://saml.boxyhq.com"      # SP entity id; must match Jackson's samlAudience
```

- `jackson_url` — browser-facing base URL of the Jackson instance. Also used to derive the ACS URL shown on `/admin/saml`.
- `jackson_internal_url` — optional container-network address for server-to-server calls (token, userinfo, connection CRUD). Defaults to `jackson_url`.
- `jackson_api_key` — must match an entry in Jackson's `JACKSON_API_KEYS`; authorises connection create/delete against Jackson's admin API.
- `client_secret_verifier` — must match Jackson's `CLIENT_SECRET_VERIFIER`; it's the OAuth2 client secret paired with the dynamic per-org client id.
- `identity_schema_id` — the Kratos identity schema used for JIT-provisioned identities. Default `"default"`. The native build does not read it.
- `sp_entity_id` — optional; the SP entity id shown on `/admin/saml` and handed to the customer's IdP admin. Defaults to `https://saml.boxyhq.com`. Override it to match Jackson's `samlAudience` if you've changed that — otherwise the page shows a stale value and assertion-audience checks fail.

The table is strictly opt-in: leave it out and the `/sso/*` routes aren't even mounted.

## Deploying Jackson

The playground service in `infra/docker-compose.yml` (profile `saml`, brought up via `make stack-up-saml`, or `make stack-up-native-saml` for the native build) is the reference for the minimum env:

```yaml
environment:
  - EXTERNAL_URL=http://127.0.0.1:5225        # browser-facing URL — match [saml].jackson_url
  - JACKSON_API_KEYS=dev-jackson-api-key      # match [saml].jackson_api_key
  - CLIENT_SECRET_VERIFIER=dev-client-secret-verifier  # match [saml].client_secret_verifier
  - DB_ENGINE=sql
  - DB_TYPE=postgres
  - DB_URL=postgres://jackson:secret@postgres:5432/jackson?sslmode=disable
  - NEXTAUTH_SECRET=dev-nextauth-secret-32-chars-xx
  - NEXTAUTH_URL=http://127.0.0.1:5225
  - NEXTAUTH_ADMIN_CREDENTIALS=admin@example.com:secret
  - BOXYHQ_NO_ANALYTICS=1
```

For production hardening (TLS, DB choice, secrets), follow the [Ory Polis deployment docs](https://www.ory.com/docs/polis) — Forseti has no opinion beyond the URLs and the two shared secrets. One playground caveat: `make stack-down` does **not** remove the `saml`-profile containers; remove them explicitly if you need a truly clean slate.

## Creating a connection

Connections are operator-managed at `/admin/saml` (Forseti-tier admin only — org owners see a read-only status line on their org's overview page instead). One connection per org.

`/admin/saml/new` takes the org, a display name, and the IdP metadata as **either** a metadata URL **or** a raw XML paste. Forseti fetches a metadata URL itself and hands Jackson the XML. The URL must be `https` with a public host; redirects aren't followed and the document is capped at 1 MiB. For an IdP serving plain-HTTP or internal metadata, paste the XML.

Hand the customer's IdP admin the SP values shown on the `/admin/saml` list page:

- **ACS URL** — `{jackson_url}/api/oauth/saml`
- **SP entity id** — Jackson's `samlAudience`, default `https://saml.boxyhq.com`

## The per-org SSO URL

Each connected org gets `https://<forseti>/sso/{org-slug}` — that's the contract you give the customer. They wire it into their IdP portal, intranet bookmarks, or wherever their users start from. It's the only entry point: the flow is SP-initiated, and a login started at the IdP side won't land.

Any reason the URL can't start a login (unknown slug, no connection, connection disabled, license locked) renders one uniform "SSO unavailable" page — outsiders can't probe which orgs have SSO configured.

The **enable/disable toggle** on `/admin/saml` is an instant kill switch: disabled connections render that same neutral page. **Delete** removes the connection from Jackson first (IdP metadata included), then the local record and its email links.

## JIT provisioning and linking

Forseti resolves the assertion to an identity, in order:

0. **Durable subject link** — a prior SSO login recorded a link keyed on the stable SAML subject (NameID) for this org; reuse that identity. This is the primary key, so logins survive an email change at the IdP. Stale links (identity since deleted) are pruned automatically.
1. **Existing email link** — a legacy or bootstrap link for this (org, email) pair; reuse that identity and backfill its subject so step 0 carries it next time. A link already bound to a different subject is skipped, so the login continues with steps 2 and 3.
2. **Verified-email match** — an existing identity whose verified address matches is linked once the user confirms it by signing in to that identity with its own credential (the password, or an upstream provider linked to it), and used from then on.
3. **JIT create** — no match, and the address's domain is a verified domain of the org: a new identity is created with the email pre-verified (on the Kratos build through the Kratos admin API, under `[saml].identity_schema_id`).

Every link records the SAML subject alongside the email, so the (org, subject) pair becomes the durable key once a user has logged in at least once.

Three cases fail closed to a blocked page (no session is established):

- **Cross-org non-member** — a verified identity matches the asserted email but isn't yet a member of this org. Because identities and sessions are global, auto-linking would let one org's IdP assert another org's user's email and obtain a session as them. So a pre-existing verified identity is only linked when it's **already a member of this org**. To let an existing user sign in via a new org's SSO, pre-add them as a member first (invite or `/admin`); net-new users (no identity yet) are JIT-created and joined automatically.
- **Unverified match** — an existing identity holds the email but hasn't verified it. Linking would let an IdP assertion capture a squatted-but-unproven account. The user must verify the address (or you reap it via `unverified-prune`) before SSO works.
- **Email conflict** — the JIT create hits a 409 because an identity holds the address in a way the verified-lookup didn't surface (e.g. imported or passwordless identities). Resolve manually via `/admin/identities`.

Successful logins also ensure org membership: the identity is added to the org as `member` if not already a member.

Audit trail: `saml.login.succeeded` / `saml.login.failed` / `saml.login.blocked_unverified`, `saml.identity.jit_created` / `saml.identity.linked`, and `admin.saml.connection_created` / `_toggled` / `_deleted` for the admin surface.

## Session semantics

SSO logins get an ordinary session from the identity backend, with no parallel session machinery. On the Kratos build the browser redeems a short-lived (1-minute) Kratos recovery link and ends up with a Kratos session cookie (`ory_kratos_session`, or `__Host-ory_kratos_session` where the Kratos config sets it); on the native build Forseti issues its own session cookie directly, with no recovery link. Two consequences:

- **Sessions are AAL1.** MFA happens at the corporate IdP; Forseti doesn't see it and doesn't step the session up. AAL2-gated surfaces (the admin UI) still require a second factor enrolled in Forseti.
- Users land on the dashboard. On the Kratos build that means skipping the password-change page Kratos shows after recovery: Forseti intercepts that landing and bounces them home.

## Grace period

When the license is past expiry but inside the fixed 30-day grace window, SSO logins **keep working** — you don't lock a customer's workforce out over a lapsed renewal — but connection management (`/admin/saml` create/toggle/delete) goes read-only. Past grace, logins render the neutral unavailable page and the admin surface shows the upsell.

## Not in v1

- IdP-initiated logins (SP-initiated only). Jackson's `IDP_ENABLED` must stay off. Forseti refuses a login Jackson reports as IdP-initiated or as issued for another org, and the user lands on the SSO error page.
- SAML Single Logout — Forseti logout ends the Forseti session; the IdP session survives.
- More than one connection per org.
- Self-serve connection management for org owners — connections are operator-managed; org owners get a read-only status line.
- **Per-connection subject override.** Linking keys on the stable SAML subject (NameID) once a user has logged in once, so email changes at the IdP are handled transparently — the durable link survives. The caveat: IdPs configured to send a transient or email-format NameID give an unstable or email-derived subject, and those connections fall back to email keying (so an email change orphans the link, as before). Pinning linking to a per-connection immutable attribute (e.g. an IdP `objectGUID`) regardless of NameID format is a future enhancement, not in v1.

## Related

- [Organizations](./organizations.md) — orgs are the tenancy unit each SAML connection attaches to.
- [Flow internals](https://github.com/franzos/forseti/blob/master/docs/dev/flows.md#enterprise-saml-sso-commercial) — sequence diagrams and handler references.
- [Integration guide](../integration-guide.md#enterprise-sso-saml) — what SAML means for downstream apps (spoiler: nothing — they keep doing OIDC).
