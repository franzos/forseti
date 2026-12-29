# MCP support

This page is about the Hydra build. The built-in OAuth server reads `resource=` itself, uses the same resource registry and resolves CIMD clients at its own authorization endpoint, with no front proxy or path-insertion discovery (see [CIMD](./operator-guide-native-oauth.md#cimd) in its guide).

Hydra works as the authorization server for [Model Context Protocol](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) servers (Claude Desktop, Claude Code, claude.ai). Forseti supplies what Hydra lacks for MCP: CIMD client onboarding (Hydra has no native support, [ory/hydra#4061](https://github.com/ory/hydra/issues/4061)), the RFC 8707 `resource` → `aud` bridge at consent, and the augmented discovery documents that advertise both. This is the operator-side checklist.

The moving pieces, in the order a first connection touches them:

1. **Discovery** — the MCP client fetches AS metadata at the RFC 8414 path-insertion URL (`/.well-known/oauth-authorization-server/hydra` on the issuer host). Forseti serves it: Hydra's own document with `client_id_metadata_document_supported: true` added and `authorization_endpoint` pointed at the shim. See [Fronting the issuer](#fronting-the-issuer-front-proxy-vs-haproxy).
2. **Client onboarding** — the client identifies itself with a URL-shaped `client_id` (CIMD); Forseti's `/oauth2/authorize` shim fetches, validates and upserts it as a Hydra client on the fly. Zero operator involvement per connection. See [CIMD](#cimd-zero-config-client-onboarding).
3. **Audience** — the token's `aud` binds to the requested `resource=` only when the resource is enrolled at `/admin/resources`. One registry row per MCP server, no restart. See [The resource registry](#the-resource-registry-adminresources).

## Required Hydra config

`infra/hydra/hydra.yml` for the playground shows the full shape. The MCP-relevant bits:

```yaml
oauth2:
  pkce:
    # MCP MUSTs PKCE with S256 for every client (not just public). We
    # scope this to public — Hydra still requires PKCE whenever a client
    # has token_endpoint_auth_method=none, and confidential clients can
    # opt in per-client. Without this flag, a misconfigured client
    # (auth method `none`, no code_challenge) is silently weakened.
    enforced_for_public_clients: true

oidc:
  # DCR retired: CIMD clients are upserted through the Forseti shim, so no
  # anonymous registration endpoint exists anywhere. (The old "Claude Code
  # refuses an AS without /oauth2/register" claim was falsified once
  # client_id_metadata_document_supported was advertised.)
  dynamic_client_registration:
    enabled: false
```

## Token validation: JWT access tokens (default and recommended)

The playground ships with **JWT access tokens and a 5-minute TTL**, pinned in `infra/hydra/hydra.yml`:

```yaml
strategies:
  access_token: jwt
  scope: exact

ttl:
  access_token: 5m
```

Resource servers (MCP servers, downstream APIs) validate tokens **locally** against Hydra's JWKS at `https://hydra.example.com/.well-known/jwks.json` — same key material as id_tokens, same verification shape. No admin-API reachability needed; no introspection round-trip on the hot path.

Why this is the default:

- **Resource servers can live anywhere.** Serverless, third-party VPC, customer-managed infra — they need the public JWKS URL and nothing else.
- **Revocation lag is bounded to 5 minutes.** The `ttl.access_token: 5m` cap is the whole point — once a user revokes a grant from `/settings`, the next refresh fails and the worst-case window before a stolen/revoked token stops working is the access-token TTL. Refresh tokens are revoked at `/oauth2/token` exchange time, which is the natural choke-point.
- **Refresh-token rotation is on by default** (Hydra default). A replayed refresh token trips reuse detection and revokes the whole chain.

**RFC 9068 conformance.** Hydra v26 emits JWT access tokens with `typ: JWT`, not the `typ: at+jwt` that RFC 9068 requires. Strict RFC 9068 validators will reject. Options: (a) relax the validator on `typ`, (b) stay on opaque access tokens + introspection until Hydra ships the profile, (c) track Hydra's RFC 9068 issue and switch when it lands. Mandatory claims (`iss`, `exp`, `aud`, `sub`, `client_id`, `iat`, `jti`) are all present in current Hydra output.

**If you need true immediate revocation, switch to opaque tokens — but be clear about the tradeoff.**

## Token validation: opaque + introspection (alternative, private-network only)

Set `strategies.access_token: opaque` in `hydra.yml` to switch. The catch — and this is the tradeoff we want you to be **completely clear-eyed about**:

> **Opaque tokens require introspection on Hydra's admin API (`/admin/oauth2/introspect` on `:4445`). The admin API is private. It MUST NOT be exposed to the public internet.** Every resource server that needs to validate a token must have a route into your internal network to reach Hydra's admin port.

This works fine when:

- All your resource servers run on the same internal network as Hydra.
- You operate a service mesh or private-link transport between RSes and Hydra.
- You're willing to stand up an authenticated introspection proxy (no such proxy ships with Forseti today — you'd build it).

This **doesn't** work when:

- Your MCP server runs on a third-party platform (Cloudflare Workers, Vercel, a customer's VPC) without a route to your admin network.
- You're shipping the MCP server to integrators who can't be expected to set up private connectivity.
- You want third parties to validate tokens without granting them admin-network access.

If any of those apply, stay on the JWT default. The 5-minute revocation window is the price you pay for reachability, and for most use cases it's the right trade.

If you do flip to opaque, the response shape from `/admin/oauth2/introspect` is RFC 7662 standard plus a custom `ext` field (whatever Forseti stuffed in at consent time). See `src/oauth/consent.rs:build_id_token_claims` for the contents.

## Audience binding (RFC 8707 `resource` and Hydra's non-standard `audience`)

Hydra binds audiences at the auth-request level — clients pass `audience=<url>` on the authorization request, and Hydra issues a token with `aud: ["<url>"]`, but **only for values pre-registered on the client**; anything else refuses the whole authorize request. Hydra does not implement [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) `resource=` at all as of v26.2.0. So `audience=` can't bring a new resource to a client: `resource=` is the carrier for that, and consent writes the granted value onto the client.

Forseti's consent handler is where the actual audience decision happens (see [RFC 8707 `resource` → access-token audience](./operator-guide-configuration.md#rfc-8707-resource--access-token-audience) above): it unions both carriers and default-denies anything that is neither an enabled [resource registry](#the-resource-registry-adminresources) row nor the registered `audience` of an admin-created client. The registered `audience` counts as policy only for a client created through the admin UI (`oauth_client_metadata.source = 'admin'`); a CIMD client's record content is never policy — its `audience` array is written only by the consent-time refresh heal.

So the two enrolment paths for an MCP server's audience:

- **Registry row** (`/admin/resources`) — works for every client, including CIMD clients you've never seen. This is the normal path for MCP.
- **Client audience textarea** (admin UI's MCP preset on a pre-registered client) — binds the audience to that one client only.

Track the upstream: [`ory/hydra` RFC 8707 issues](https://github.com/ory/hydra/issues?q=RFC+8707). When shipped, the registry keeps working as the policy layer on top.

## CIMD: zero-config client onboarding

CIMD ([Client ID Metadata Documents](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/)) is the MCP spec's replacement for Dynamic Client Registration: the `client_id` **is** an HTTPS URL, and the authorization server fetches that URL to learn the client's metadata (name, redirect URIs, grant types). No registration endpoint, no per-connection operator work, and the client's identity is a URL whose host its operator provably controls. Claude Code and claude.ai implement it; Hydra doesn't ([ory/hydra#4061](https://github.com/ory/hydra/issues/4061)), so Forseti provides it as a shim in front of Hydra.

**The shim: `GET /oauth2/authorize`.** Forseti's augmented discovery advertises this route as the `authorization_endpoint`. On each request:

1. A `client_id` that is **not** an `https://` URL passes straight through — 302 to Hydra's real `/oauth2/auth` with the query string byte-identical. Pre-registered clients are unaffected.
2. An `https://` URL `client_id` takes the CIMD path: fetch the document through the SSRF guard (https only, public IPs only re-checked at DNS resolution, no redirects, 5 s timeout, 64 KiB cap, 512-byte URL cap, no credentials/fragment in the URL), validate it (its `client_id` member must equal the request's `client_id` byte-for-byte; the client must be public: `token_endpoint_auth_methods_supported` is an array that lists `"none"`, or, when that property is absent or not an array of strings, `token_endpoint_auth_method` is `"none"` or absent; an array without `"none"` is refused whatever the singular says; `grant_types` must include `authorization_code`, and only `authorization_code` and `refresh_token` are carried onto the Hydra client (claude.ai also lists `jwt-bearer`, which is ignored); `response_types` must include `code`, and the Hydra client gets `["code"]` only; at most 20 `redirect_uris` entries, each `https://` or loopback `http://`, without a fragment (RFC 6749 section 3.1.2) and at most 512 bytes; `client_name` is cut to 128 characters), match the request's `redirect_uri` against the document (exact, except loopback URIs match on any port per RFC 8252 §7.3, a `localhost` entry only when it names none), then create or update the matching Hydra client row and 302 into Hydra. Validation failures render a plain 400 naming the reason — never a redirect, because the redirect URI isn't trusted yet.

Documents that pass validation are cached in-process (1024 entries, keyed by the request's `client_id`, TTL from `Cache-Control: max-age` clamped to [60 s, 24 h], 300 s default, single-flight per `client_id`). Only a `200` response is a document. When a refetch fails with a network error, a timeout or any other status, the last valid copy is served for up to 1 h past its TTL; a document that fails validation is never cached or served stale. Such a document is fetched again on every authorization request that names it. For a client Forseti hasn't seen, the `[oauth.cimd]` per-IP and global limits bound how often; for a registered client, each rejected request counts against the per-IP limit, so once it's spent the caller gets a `429` (the document is still fetched first, since a request that resolves is never refused). The fetches themselves, for a rejected request and for one served from the stale copy, are bounded only by what sits in front of the authorization endpoint: your reverse proxy, and on the built-in OAuth build `[oauth].authorize_rate_per_*`. A warm path skips the Hydra admin writes when the document hash is unchanged and the redirect URI is already registered — the common repeat visit is cache hit, one admin read, redirect.

**The `localhost` compensation.** Hydra's loopback redirect matching is IP-literal-only: a registered port-less `http://127.0.0.1/callback` matches any port, but `http://localhost/callback` does not — and Claude Code builds `http://localhost:{ephemeral}/callback` at runtime. The shim compensates by upserting a requested `localhost` literal onto the Hydra row when it matched a document entry only via the any-port rule. A `127.0.0.1` or `[::1]` request is left to Hydra and stores nothing. A `localhost` request is refused as a redirect mismatch when its `redirect_uri` carries a fragment or userinfo, is longer than 512 bytes, or carries a query other than that of the document entry it matched (byte for byte; an entry without a query admits none). Each one would be stored on the Hydra row as sent, so the row only takes what the document vouches for. An IP literal matches on any port even when the document names one, as RFC 8252 section 7.3 requires: VS Code lists `http://127.0.0.1:33418/` and takes a random port when that one is busy. A `localhost` entry that names a port matches only that port.

A literal requested in the last 30 minutes may belong to a sign-in that's still waiting at the login or consent step, and evicting it makes Hydra refuse that sign-in when it resumes. So Forseti tracks when each literal was last requested and which client IP (IPv6 by its /64) first requested it; that IP owns the literal while it's live, and a repeat request from anyone keeps it live. The row is trimmed in this order:

- Past 5 literals, the first one on the row not requested in the last 30 minutes goes.
- One IP owns at most 8 live literals per client; its ninth port evicts its own least recently requested one, uncharged. Behind a large NAT that's the ninth concurrent `localhost` sign-in to one client from that address.
- The row holds at most 32 literals. When it's full of live ones, a new port evicts the least recently requested literal of the IP that owns the most, and that request is charged against the per-IP limit (`ip_rate_per_*`); once the bucket is spent it gets a `429` and the row is left as it was.

What this buys, and what it doesn't:

- One client IP that isn't the victim's can't push out anyone else's pending sign-in: it only churns its own eight.
- Several IPs can. Pushing out a pending sign-in whose IP owns a single live literal takes about 25 distinct client IPs and 32 requests, one of them charged; the more live literals the victim's IP owns, the fewer it takes (4 IPs for an address that owns eight). Over IPv6 each /64 counts as one IP, so a host with a routed /56 or /48 has that many on its own.
- Requests from the victim's own address share its quota: eight fresh ports from the same NAT, VPN exit or untrusted-proxy address (`[proxy].trust_forwarded_for` off behind a proxy keys every request to the proxy) evict the oldest pending one, uncharged.
- A client that always uses the same port shares one literal across everyone. If another IP requested that port first, that IP owns it and can evict it through its own quota.
- Once 32 literals are live, which a client with more than 32 signing-in IPs per 30 minutes reaches by itself, every sign-in on a new port is charged to its own IP and gets a `429` past the per-IP limit, on the bucket shared with unseen client ids and rejections.
- Sign-ins on a new port to one client are written to Hydra one at a time, so a stream of them from one address delays the others; rate-limit `/oauth2/authorize` at your reverse proxy.

The 30 minutes are Hydra's default `ttl.login_consent_request`; Forseti doesn't read Hydra's value, so if you raise it, a sign-in paused longer than 30 minutes loses this protection. The request times live in the memory of one Forseti process. After a restart, and with more than one replica unless `/oauth2/authorize` is routed by `client_id`, a literal's age is unknown, only the cap of 5 applies and nothing is charged: about six unauthenticated requests can then break a paused `localhost` sign-in for up to 30 minutes. Document URIs are never evicted, and a literal the document no longer covers is dropped at the next upsert.

**Scope ceiling.** The Hydra row's `scope` is the union, in this order, of the row's existing entries (never removed), the built-in `openid offline offline_access`, `[oauth.cimd].client_scope_extra`, the document's own `scope`, and the request's allowlisted `scope` values. It's capped at 256 entries with a warning when the cap truncates; request scopes come last, so they never push out operator or document entries. The resource registry contributes at most 128 distinct scopes across all rows, oldest rows first (by creation time), so config sources plus registry scopes stay well under the cap. This is a ceiling, never a grant: the consent screen and the resource server's own role intersection remain the actual authorization.

**Scope allowlist.** A request scope reaches the ceiling only when it's on the allowlist. The global sources: the built-in `openid offline offline_access`, the consent screen's own `email profile org orgs groups extended_profile`, the keys of [`[oauth.scope_descriptions]`](./operator-guide-configuration.md#oauthscope_descriptions), the entries of `client_scope_extra`, and the client document's `scope`. The per-resource source: the stored `scopes_supported` of each enabled, counted [registry row](#the-resource-registry-adminresources) that one of the request's `resource=` values names (matched verbatim, then canonically; the first 5 values count). A request without a matching `resource=` gets the global sources only, which is what the MCP spec expects anyway: clients must send `resource=`.

When scopes are still dropped after the stored lists, and a `resource=` names a registry row with a fetchable URI, Forseti re-fetches that row's RFC 9728 document once, stores the result and filters again. One re-fetch per resource per 60 s, per process; the URL comes from the stored row, never from the request. A throttled or failed re-fetch keeps the stored list. So an MCP server release that adds a scope to `scopes_supported` works on the next request, with no Forseti change.

Any token containing `*` is dropped from every source and from the request: Hydra's default `wildcard` scope strategy would treat it as a pattern (see [`strategies.scope: exact`](./operator-guide-kratos.md#configuration-rationale)). Any other request scope stays off the Hydra row; Forseti passes the request to Hydra unchanged, Hydra answers `invalid_scope`, and Forseti logs one warning per request naming up to 5 of the dropped scopes. The global sources aren't per client: any listed scope can reach any CIMD client's ceiling, and consent gates the grant.

**Upgrade requirement: list step-up scopes in config.** A CIMD client that asks for a scope its Hydra row doesn't carry yet, and that no source allows, gets `invalid_scope` and can't connect. Scopes an MCP server publishes in its RFC 9728 `scopes_supported` are discovered per resource, as long as the server is enrolled in the registry and the client sends `resource=`. Two kinds still need config: step-up scopes a server deliberately leaves out of `scopes_supported`, and every scope of a server that publishes no RFC 9728 document. List those under `[oauth.scope_descriptions]` (or `client_scope_extra`); config scopes apply to every resource. `openid` and `offline_access` are built in and need no entry. Set Hydra's `strategies.scope: exact` as well. For Stackpit and Formshive, the step-up scopes:

```toml
[oauth.scope_descriptions]
"stackpit:admin"                = "Create and archive your Stackpit projects"
"formshive:forms:write"         = "Create and modify your forms"
"formshive:integrations:write"  = "Create and modify your form integrations"
"formshive:admin"               = "Delete your forms, submissions and integrations"
```

Descriptions for the discovered scopes are optional; without one, the consent screen shows the raw scope name.

**What CIMD clients can never do:**

- A `source='cimd'` metadata row never satisfies the operator-written-audience arm of consent — the client record is not policy (its `audience` is written only by the consent-time refresh heal).
- The shim refuses (400) any `client_id` that collides with an existing non-CIMD client — a CIMD flow can never mutate an admin-created client.
- It also refuses (400) a client that exists on Hydra under a URL-shaped `client_id` without a metadata row, since nothing says who created it. The message says an operator has to delete the client: do that on `/admin/clients`, and the next request registers it afresh.
- The shim never sets `skip_consent`, `metadata.forseti.*`, or `audience` from document content.
- No RFC 7592 surface exists: admin-API-created rows carry no usable registration access token, and Hydra's `/oauth2/register/{id}` endpoints are disabled with DCR.
- Consent is always rendered — the auto-grant guard excludes `source = 'cimd'` rows outright, so neither a remembered consent, `skip_consent`, nor even an operator-verified row bypasses the screen. A verified CIMD row is never offered "remember my decision" and is not vouched for the `/handoff` return banner or the sign-in card's app name.

**Consent display.** For a CIMD client, the consent screen shows the client_id URL's **host** (e.g. `claude.ai`) as the primary identity with the document's self-asserted `client_name` demoted to a secondary line — names inside the document are self-asserted; the host is what the operator of that URL provably controls. An unverified CIMD client gets the caution banner; once an operator verifies it, the "Reviewed by your administrator" checkmark replaces the banner and the host stays the primary label.

**Host policy and rate limits.** `[oauth.cimd].allowed_client_hosts` closes the fleet to named client vendors (exact host match); empty means open, consent-gated. A `client_id` Forseti hasn't seen is charged against a per-IP and a global limit (see the [`[oauth.cimd]`](./operator-guide-configuration.md#oauthcimd--cimd-shim-knobs) table); a known client is charged against the per-IP limit only when its request is rejected or would evict another IP's recent `localhost` redirect URI, so many users behind one NAT can keep signing in to it, while a failing loop from one IP ends in `429`. On the Hydra build nothing else in Forseti limits a known client's successful authorization requests, the document fetch a failing one costs before its `429`, or the Hydra admin read and the update a new `localhost` port costs (the list it writes is capped at 32 literals, and evicting another IP's recent one is charged, see [The `localhost` compensation](#cimd-zero-config-client-onboarding)); rate-limit `/oauth2/authorize` at your reverse proxy for that bound.

**Client ceilings.** Rate limits bound how fast an unauthenticated caller can register clients, not how many end up existing — each distinct client_id URL leaves a permanent Hydra client and `oauth_client_metadata` row behind, so a patient caller still fills the tables. `max_clients` (500) and `max_clients_per_host` (250) bound the standing count. The per-host number is that high because of ChatGPT: with a server whose authorization response carries no `iss` (RFC 9207), which is the Hydra build, it uses a separate document for each connector (`https://chatgpt.com/oauth/{callback_id}/client.json`), all on one host. Only a client_id Forseti has never seen is refused, with `oauth.client.cimd_rejected` naming which ceiling was hit; everything already registered keeps authorizing. The row is written before the client, so a registration cut in the middle (a dropped connection, Hydra down) holds its slot; the next request for the same `client_id` finishes it, and counts against the rate limits like a first one. A deployment that legitimately needs more should raise the numbers rather than set them to `0`.

**Auditing.** Every completed shim pass emits `oauth.client.cimd_seen` (target = the client_id URL); every rejection emits `oauth.client.cimd_rejected` at WARNING with the reason.

**What happened to DCR?** Retired. The RFC 7591 proxy, the Initial Access Token machinery (`/admin/dcr-tokens`), the `dcr_*` config keys and the reserved-name denylist for client names are all gone; Hydra's `dynamic_client_registration` is `enabled: false` and no `registration_endpoint` is advertised anywhere. The old claim that Claude Code refuses an AS without `/oauth2/register` was falsified once `client_id_metadata_document_supported: true` was advertised — Claude Code 2.1.220 selects CIMD and never attempts DCR. Existing `oauth_client_metadata` rows with `source='dcr'` are kept (history + still-live refresh tokens), but nothing can create new ones. DCR-only clients (Cursor, as of mid-2026) will not work until they ship CIMD.

## The resource registry (`/admin/resources`)

The registry is the consent-time audience allow-list: one row per resource server (MCP server, downstream API) whose URI consent may bind into an access token's `aud`. Enrolment is a web-UI action — a row, not a config edit, no restart. It replaces the deprecated `[oauth].allowed_resource_audiences` key (still imported at startup; see the [`[oauth]`](./operator-guide-configuration.md#oauth--audience-policy) table).

Each row carries:

- **`resource`** — the canonical resource URI (canonicalised on create; matched across a trailing slash or fragment), or a verbatim non-URI identifier for legacy audiences like `stackpit-web`.
- **`display_name`**, **`org_id`**, **`enabled`** (the toggle consent actually checks), **`created_by`**, **`created_at`**.
- **`access_token_claims`** — `metadata_admin` keys copied into tokens for this resource; Forseti-wide admins only. See [Access-token claims from `metadata_admin`](./operator-guide-configuration.md#access-token-claims-from-metadata_admin).
- **Self-service** (claim, issuer URL, client ID, value template, ID token algorithm): lets users link the value of one of those claims themselves; Forseti-wide admins only. See [Self-service resource claims](./operator-guide-configuration.md#self-service-resource-claims).
- **Corroboration badge** — an advisory RFC 9728 check, run on create and via the per-row "re-check" button: Forseti fetches `https://{host}/.well-known/oauth-protected-resource{path}`, with the resource's query kept, through the same SSRF guard as the CIMD fetcher and compares the document's `resource` and `authorization_servers` against the row and the configured issuer. Statuses: `unchecked` / `corroborated` / `unreachable` / `mismatch`. It **never gates** creation (the app may not be deployed yet) and never binds an audience; non-URI identifiers have nothing to fetch and stay `unchecked`.
- **Stored scopes** - the document's `scopes_supported`, kept on the row and refreshed on create, on re-check and by the CIMD shim's on-demand re-fetch. Only a `corroborated` document replaces the list; a corroborated document that drops a scope shrinks it, a missing or non-array `scopes_supported` leaves it as it is. On `mismatch` or `unreachable` the stored list stays, so an MCP server outage doesn't refuse scopes that worked a minute ago; disable the row to cut it off. Entries must be RFC 6749 scope tokens without `*`, at most 128 characters, at most 30 per row; anything else is skipped. Every change writes a `resource.scopes_changed` audit row with the added and removed names.

**Which rows count.** A row's stored scopes count when the row is enabled and either sits in the default org or its URI host is still a verified domain of its org. Losing or removing that verification stops its scopes counting (audience binding is unaffected). Put org-independent rows in the default org.

**Consent downscoping.** Per RFC 8707 section 2.2, a scope that comes only from registry rows (not built in, not a `scope_descriptions` key, not in `client_scope_extra`) is granted only when the token's audience includes a counted row that lists it; otherwise consent leaves it out of the grant, and the consent screen doesn't show it. This applies to every client: a registry scope can sit on a shared client's ceiling after one request for resource A, and Hydra then accepts it on a request for resource B, but the token for B won't carry it. A client's own scope (pre-registered, or from a CIMD document's `scope`) that some registry row also lists is held to the same rule; add it to config if it should apply everywhere. Scopes in no source at all pass through untouched.

**Org scoping.** A Forseti-wide admin can register any resource into any org. An org-scoped admin (`?org=<slug>`) sees only rows stamped with their org and may only create resources whose URI host is a **verified domain** of that org (fail closed) — domain-ownership proof via the existing org domains verification. Deleting an org deletes its rows.

Disabling a row denies the audience on the next consent; deleting it does the same permanently. What was granted before keeps working:

- Issued access tokens keep their `aud` until they expire (5-minute JWTs by default).
- Refresh tokens keep returning access tokens for the resource. On the Hydra build that stops when you remove the value from the client's `audience`. The built-in OAuth server holds the audience on the grant, so there it stops when the grant is revoked, the client is deleted or `[oauth].refresh_token_max_age_secs` (90 days by default) has passed since the consent.
- An admin-created client with the value in its own `audience` still gets it on new consents, until you remove it there.

Audit rows: `admin.resource.created`, `admin.resource.toggled`, `admin.resource.claims_updated`, `admin.resource.deleted` (the last two at critical severity) and `resource.scopes_changed` (from the admin or the CIMD shim).

## Fronting the issuer (front proxy vs haproxy)

CIMD-capable clients discover the AS via RFC 8414 **path insertion**: for issuer `https://accounts.example.com/hydra` they fetch `/.well-known/oauth-authorization-server/hydra` (and the OIDC variant `/.well-known/openid-configuration/hydra`) on the issuer host. Forseti serves both routes with Hydra's own discovery document, changed where it would mislead a client: `client_id_metadata_document_supported: true`, `authorization_endpoint` → Forseti's `/oauth2/authorize` shim, `registration_endpoint` removed, `private_key_jwt` left out of the client authentication methods and the signing algorithms for it added, and the response types, grants, PKCE methods, `prompt` and `acr` values cut to what this deployment supports. Everything else — `issuer` above all, since it's the `iss` in every token — passes through byte-identical. The response carries `Access-Control-Allow-Origin: *` (browser-based clients like claude.ai read it cross-origin).

For all of this to work, the issuer's origin must route three things to the right place:

- The two path-insertion well-known URLs **and** `/oauth2/authorize` → **Forseti**.
- `/hydra/*` (Hydra's real endpoints: `/hydra/oauth2/auth`, `/hydra/oauth2/token`, JWKS, userinfo) → **Hydra**.

Two ways to arrange that:

- **External proxy (haproxy, prod).** haproxy routes `path_beg /hydra/` to Hydra (stripping the prefix) and everything else — including the well-knowns and the shim — to Forseti. Forseti needs `[hydra].issuer` set to the browser-facing issuer and `[hydra].public_url` pointed at Hydra directly, not through haproxy, because haproxy routes the issuer's discovery URL back to Forseti. See [`operator-guide-proxy.md`](./operator-guide-proxy.md).
- **Front proxy (`[hydra].front_proxy = true`, single binary / dev).** Forseti itself reverse-proxies `GET/POST /hydra/{path}` to `[hydra].public_url`, so Forseti owns the whole issuer origin. The passthrough forwards `Cookie` and multi-valued `Set-Cookie` both ways (Hydra's login/consent CSRF cookies) and never follows Hydra's redirects — those belong to the browser. Bodies are buffered under a 2 MiB cap. `GET /hydra/.well-known/openid-configuration` through the passthrough is served augmented too, never verbatim.

Set `[hydra].issuer` to the browser-facing issuer in both cases. It drives three things: the path segment the well-known routes mount under, the CIMD shim's redirect base (a *relative* `/hydra/oauth2/auth` redirect, so the browser stays on the issuer origin and Hydra's host-scoped CSRF cookies survive), and the CSP `form-action` origin.

> **The CSP `form-action` requirement.** Forseti's CSP allows form POSTs to end only at known origins, and Chrome and Safari enforce `form-action` across every hop of the submission's redirect chain, not just the form's own action. Submitting the sign-in form runs Kratos → `/oauth/login` → Hydra before the chain ends on a Forseti page, so the issuer's browser-facing origin has to be right. It comes from `[hydra].issuer` (falling back to `[posix].hydra_issuer`, then `[hydra].public_url`). If that value is stale — pointing at an origin the browser never actually visits — the hop into Hydra is **silently blocked**: the server logs a clean 303, the browser sits on an unchanged page, and nothing errors. If sign-in "does nothing", check `[hydra].issuer` before anything else. OAuth client origins are not involved; Forseti ends the submission on its own origin before handing back to Hydra.

**Reviewing clients (Verified / Unverified).** Every OAuth2 client carries a verification state in the Forseti-owned `oauth_client_metadata` table (Forseti-owned so no client-held credential can ever rewrite it):

- **`"verified"`** — green badge on the admin list + show page. The consent screen renders a subtle "Reviewed by your administrator" checkmark. Operator-created clients (anyone hitting `New client` on `/admin/clients`) are stamped verified at create time, since the act of an operator creating the client is the vouching. The `verified_by` and `verified_at` columns record who and when.
- **`"unverified"`** — yellow/red badge in the admin UI. The consent screen renders a prominent caution banner: **"This application has not been reviewed by an administrator. Only proceed if you trust it."** CIMD clients arrive in this state, and Forseti does not auto-promote — explicit admin action is required.

To review a client: open `/admin/clients?verification=unverified`, click into the client, eyeball the redirect URIs and `client_name`, and either:

- Click **Mark as verified** — POSTs to `/admin/clients/{id}/verify`, sets `verification = 'verified'`, `verified_by`, `verified_at`, and emits an `oauth.client.verified` audit row.
- Click **Delete** if the client is illegitimate.

**Mark as verified** doesn't turn a client an org created into an operator's. In a named org it gives the org's members the "Added by your organization" label, and everyone else still gets the caution banner (see [Admin access model](./operator-guide.md#admin-access-model)). For an app people outside the org sign in to, create the client yourself on `/admin/clients`, without `?org=`.

Verifying a CIMD client changes what it displays, not how consent behaves: the admin list and show page read Verified with a Revoke button, the checkmark replaces the caution banner, and consent still renders on every flow with no auto-grant and no remember. The review attaches to the client_id URL, so it survives a change to the document behind it; revoke it if the document turns into something you didn't review. Only a Forseti operator can verify or unverify a CIMD client: CIMD rows sit in the Default org, and a request from an org scope (`?org=default`) gets an error page, since the checkmark credits the review to the administrator.

To revoke a previously granted verification (e.g. the client started behaving badly), click **Revoke verification** on the show page. POSTs to `/admin/clients/{id}/unverify`, flips Forseti row back to `'unverified'`, records `verification_revoked_by` / `verification_revoked_at`, and emits a `critical`-severity `oauth.client.unverified` audit row. The consent screen reverts to the caution banner on the next consent request. An org owner's edit of an operator-created client revokes it the same way (see [Admin access model](./operator-guide.md#admin-access-model)).

Clients that exist on Hydra without a matching `oauth_client_metadata` row are unverified: the caution banner shows and consent is never skipped, since a client created outside Forseti (`hydra create client`) could be anyone's. **Mark as verified** creates the row. To vouch for all of them at once, run `forseti reconcile-client-metadata`: it marks every client it finds without a row as created and verified by the operator, so check the list on `/admin/clients` first. It skips URL-shaped ids, which belong to CIMD.

**Consent screen logo.** The client show page carries a **Consent screen logo** card. Upload a PNG, JPEG or WebP (256 KB max) and it replaces the generic icon at the top of that client's consent screen, so the user sees who they're handing data to. The surrounding chrome stays operator- or org-branded, and `/login` never shows it: apart from the name of an app you or the Default org vouched for, the sign-in page doesn't vary per app, which is what keeps "my IdP login always looks the same" usable as a phishing check.

Whoever can administer the client can upload — Forseti admins for any client, org-scoped admins for clients in their own org. The image is stored in Forseti's `client_logos` table and served from `/clients/{client_id}/logo` to signed-in callers only; anonymous requests get a 404 whether or not the client exists. The file type comes from the leading bytes, never the declared `Content-Type` or the filename, and SVG is rejected outright (it's script-capable and would be served from your own origin). Uploads and removals emit `oauth.client.logo_uploaded` / `oauth.client.logo_removed` audit rows.

The client's own `logo_uri` is deliberately *not* used here. It's client-controlled (a CIMD document carries it onto the Hydra row), and rendering a remote URL would make every user's browser hit the relying party's server from your consent page — leaking IP, user-agent and timing before the user has agreed to anything. Unverified clients still show their logo; the caution banner is the trust signal, and hiding the logo would only make "no logo" ambiguous between "not reviewed" and "never uploaded one".

**Redirect target.** Under the client's name (below a CIMD client's host and its self-asserted name), the consent screen names where the user is sent back to: the origin of the request's `redirect_uri`, or the client's only registered one when the request sends none (`https://app.example.com`, host in its punycode form), "an app on this device" for `localhost`, `127.0.0.1` and `[::1]`, or the scheme of a private-use redirect (`com.example.app`). A logo or a name can be copied; the origin is where the code actually goes. The line is left out on a device flow and where the authorize URL doesn't settle the target: several registered URIs and none sent, a repeated `redirect_uri`, and on the Hydra build a request object or a form-POST authorization request, whose `redirect_uri` Hydra reads from elsewhere.

**Rate-limit mechanics.** The CIMD per-IP windows share the deployment-wide behaviour of every other public limiter: in-memory, per-process (no cross-replica coordination), keyed on the TCP peer IP (IPv6 by its /64) unless `[proxy].trust_forwarded_for = true` behind an appending proxy (see [`[proxy]`](./operator-guide-configuration.md#proxy--reverse-proxy-trust) and the haproxy sketches in [`operator-guide-proxy.md`](./operator-guide-proxy.md)). Both the per-IP and the global windows count a `client_id` with no metadata row, or with one whose registration never finished, checked in the handler after the metadata lookup and before the document fetch, the per-IP ones before the host policy and the global ones after it. A known `client_id` is charged against the per-IP windows only when its request is rejected (including a `client_id` whose row isn't a CIMD one), at the point of rejection; once they're spent the rejection is a `429` with no audit event. On the Hydra build it's also charged when its `localhost` port would evict a literal another IP requested in the last 30 minutes, after the Hydra admin read and before the Hydra update. A failed metadata lookup (`503`) or Hydra admin call (`502`) isn't charged, except that a request charged for an eviction keeps the charge when the Hydra update then fails. The global windows bound how fast unknown clients cost a fetch even when a spoofed `X-Forwarded-For` defeats the per-IP ones. A request that would be charged and has no client IP is refused while the per-IP limit is on. A throttled request gets a plain-text `429` with `Retry-After`.

## RFC 9728 — Protected Resource Metadata

MCP servers advertise their authorization server via [RFC 9728](https://datatracker.ietf.org/doc/html/rfc9728). The chain:

1. Client hits MCP server unauthenticated → `401` with `WWW-Authenticate: Bearer resource_metadata="<url>"`.
2. Client fetches `<url>` (path-aware: `/.well-known/oauth-protected-resource{path}` on the MCP server's origin) → JSON pointing at the issuer.
3. Client resolves the issuer's AS metadata via RFC 8414 path insertion first — which lands on Forseti's augmented document (see [Fronting the issuer](#fronting-the-issuer-front-proxy-vs-haproxy)).

The document itself is MCP-server-side; Forseti's [corroboration check](#the-resource-registry-adminresources) fetches it when the resource is enrolled, on re-check and when a CIMD request needs a scope the stored list doesn't have. Forseti reads three fields: `resource` (must match the row, verbatim or canonically), `authorization_servers` (must list the issuer) and `scopes_supported` (stored per resource when the first two hold). Sample (the MCP-server author publishes this):

```json
{
  "resource": "https://mcp.example.com",
  "authorization_servers": ["https://accounts.example.com/hydra"],
  "scopes_supported": ["app:tool:invoke"],
  "bearer_methods_supported": ["header"]
}
```

`authorization_servers` must list the issuer exactly (`[hydra].issuer`); the corroboration badge compares against it trailing-slash-insensitively.

## Workflow: enrolling an MCP server

1. `/admin/resources/new` → enter the MCP server's canonical resource URI (e.g. `https://mcp.example.com/mcp`) and a display name. Org-scoped admins can only use hosts on a verified org domain.
2. Submit. The corroboration check runs immediately; an `unreachable` badge is normal when the app isn't deployed yet — use **Re-check** later.
3. Scopes the MCP server publishes in `scopes_supported` need nothing more: they're stored on the row and allowed for requests naming this resource. List step-up scopes the server leaves out of `scopes_supported`, and every scope of a server without an RFC 9728 document, under `[oauth.scope_descriptions]` in `config.toml` (`<app>:<resource>:<verb>` convention). Add a description for any scope whose raw name shouldn't be what the consent screen shows.
4. Done — CIMD clients (Claude Code, claude.ai) connect with no further operator work.

Pre-registering a client is only needed for non-CIMD clients: `/admin/clients/new` → the **MCP server** card pre-fills `authorization_code` + `refresh_token`, `none` auth method, PKCE, the audience textarea and redirect-URI hints. A client created this way is `verified`, and its registered audience counts as consent policy on its own.

## Verifying the discovery document

After bringing the stack up, confirm the augmented discovery doc at the path-insertion URL carries everything MCP clients read (issuer `https://accounts.example.com/hydra` shown; adjust the path segment to your issuer's):

```bash
curl -s https://accounts.example.com/.well-known/oauth-authorization-server/hydra | jq '{
  issuer,
  authorization_endpoint,
  client_id_metadata_document_supported,
  registration_endpoint,
  code_challenge_methods_supported,
  token_endpoint_auth_methods_supported
}'
```

Expected:

- `issuer` byte-identical to Hydra's own (`urls.self.issuer`).
- `authorization_endpoint` pointing at Forseti's `/oauth2/authorize` on the issuer origin (the CIMD shim).
- `client_id_metadata_document_supported: true`.
- `registration_endpoint` **absent** (DCR retired).
- `code_challenge_methods_supported` includes `"S256"`; `token_endpoint_auth_methods_supported` includes `"none"` and not `"private_key_jwt"`: ChatGPT would pick that one, and a CIMD client is registered as `none`.

The same document must come back from `/.well-known/openid-configuration/hydra` and from `{issuer}/.well-known/openid-configuration`. With `front_proxy = true` Forseti serves both; behind haproxy the proxy has to rewrite `/hydra/.well-known/openid-configuration` to Forseti's path-insertion route (see [`operator-guide-proxy.md`](./operator-guide-proxy.md)). Hydra does not advertise `resource_indicators_supported` (no RFC 8707 yet); spec-strict MCP clients haven't been observed to reject it for that omission.

## State parameter

Even with PKCE, the [Ory MCP guide](https://www.ory.com/blog/mcp-server-oauth-with-ory-hydra-authentication-ai-agent-integration-guide) recommends MCP clients still send `state`. Belt-and-braces: PKCE prevents code-injection, `state` prevents CSRF on the redirect. Forseti doesn't enforce this; it's a client-side recommendation worth surfacing to MCP-server authors.

## At-rest hashing for refresh tokens and introspection caches

If the MCP server caches introspection responses (defensible up to ~30s) or stores refresh tokens it received on behalf of the user, hash them at rest with SHA-256+ rather than storing raw values. Note this in the MCP-server's own deployment docs — Hydra and Forseti don't enforce it.
