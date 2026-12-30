# Integration Guide

For application developers integrating with an `forseti` deployment (e.g. `accounts.example.com`) as an OIDC Provider for single sign-on.

For operators deploying `forseti` itself, see [`operator-guide.md`](./operator-guide.md). For project status, see [`../README.md`](https://github.com/franzos/forseti/blob/master/README.md).

## What this is

`forseti` is a self-service UI and OAuth2 bridge over Ory Kratos and Ory Hydra. From a downstream application's perspective:

- The **OAuth2 / OIDC Provider** is Hydra, reachable at the operator's public Hydra URL (e.g. `https://hydra.example.com` or, more commonly, the same hostname as Forseti under `/oauth2/*` depending on the operator's routing).
- The **login / consent UI** is Forseti at `https://accounts.example.com`. Hydra delegates user interaction to it via `/oauth/login`, `/oauth/consent`, `/oauth/logout`.
- Your app does not talk to Forseti directly. It talks to Hydra's OAuth2 endpoints and OIDC discovery document.

Integration follows the standard OIDC authorization-code flow. Forseti is a normal OIDC Provider as far as your OAuth2 library is concerned.

Some installs run Forseti's built-in OAuth server instead of Hydra. Then Forseti is the provider itself, at its own origin, and a few things differ: see [The built-in OAuth server](#the-built-in-oauth-server). The rest of this guide describes the Hydra build unless it says otherwise.

## Spec alignment (OAuth 2.1 / RFC 9700)

Where the playground sits relative to current OAuth / OIDC normative work (as of December 2026):

| Spec / behaviour | Status in this stack |
|---|---|
| OAuth 2.1 draft-18 — PKCE on every code flow (S256) | Enforced for public clients via Hydra `oauth2.pkce.enforced_for_public_clients: true` (`infra/hydra/hydra.yml:71`) |
| OAuth 2.1 — Implicit grant removed | Not enabled on the playground; do not add `response_type=token` clients |
| OAuth 2.1 — ROPC removed | Not enabled |
| OAuth 2.1 — Exact-string redirect matching | Hydra default; no wildcard / prefix matching |
| OAuth 2.1 — Refresh tokens sender-constrained OR rotated | Rotated (Hydra default; one-shot with reuse detection) |
| RFC 9068 JWT Access Token profile (`typ=at+jwt`) | Partial — Hydra v26 emits JWT access tokens with `typ: JWT`. Strict RFC 9068 validators that require `typ=at+jwt` will reject. Either relax your validator or stay on opaque tokens + introspection until Hydra ships the profile |
| RFC 8707 Resource Indicators (`resource=` parameter) | Hydra ignores `resource=`; Forseti's consent handler bridges it — a requested `resource` is bound into the access token's `aud` when the operator has enrolled that resource in the registry (`/admin/resources`). Default deny for everything else |
| CIMD (draft-ietf-oauth-client-id-metadata-document) | Implemented by Forseti (Hydra has none): URL-shaped `client_id`s are resolved by the `/oauth2/authorize` shim, public clients (`none`) only; a document without an auth method is public. The Hydra build sends no `iss` on the authorization response, so it doesn't meet draft-03 section 7; the built-in OAuth server sends it (RFC 9207). RFC 7591 DCR is retired — no `registration_endpoint` exists |
| RFC 9207 `iss` in the authorization response | Not sent: Hydra's authorization response carries no `iss`, and its discovery document does not set `authorization_response_iss_parameter_supported` |
| RFC 9449 DPoP | **Not implemented.** Tokens are bearer-only |
| RFC 8705 mTLS client auth + cert-bound tokens | Not configured |
| RFC 9126 PAR (Pushed Authorization Requests) | Not served by either build: Hydra has no PAR endpoint, and neither does the built-in server |
| RFC 9101 JAR (signed request objects) | Supported by Hydra; no Forseti-side enforcement |
| RFC 9396 RAR (Rich Authorization Requests) | Not used |
| RFC 9700 OAuth Security BCP (Jan 2025) | Reference document — the items above cover the BCP's MUST-level requirements except DPoP/mTLS |

If you're building an MCP server, see also [Protecting an MCP server](#protecting-an-mcp-server) — Forseti does not host RFC 9728 Protected Resource Metadata on your behalf.

The table describes the Hydra build. The built-in server differs on RFC 9068 (`typ: at+jwt`), RFC 9207 (`iss` on every authorization response) and JAR (signed request objects, RFC 9101 rules with a JAR `typ` and OIDC Core's merge rules without, `none` refused); see the next section.

## The built-in OAuth server

On an install built with Forseti's built-in OAuth server there is no Hydra. You can tell from discovery: the `issuer` is Forseti's own origin with no path (`https://accounts.example.com`). Everything in this guide about the flow, the id_token claims, scopes and consent applies; the differences are below.

### Issuer and endpoints

The issuer is the operator's Forseti URL, without a path or trailing slash. The endpoints keep Hydra's paths on that origin:

| What | URL |
|---|---|
| Discovery | `https://accounts.example.com/.well-known/openid-configuration`, also at `/.well-known/oauth-authorization-server` |
| Authorization | `https://accounts.example.com/oauth2/authorize` (advertised); `/oauth2/auth` works too |
| Token | `https://accounts.example.com/oauth2/token` |
| Device authorization | `https://accounts.example.com/oauth2/device/auth` |
| Revocation | `https://accounts.example.com/oauth2/revoke` |
| End session | `https://accounts.example.com/oauth2/sessions/logout` |
| Userinfo | `https://accounts.example.com/userinfo` |
| JWKS | `https://accounts.example.com/.well-known/jwks.json` |

Point your library at the discovery URL and pin `iss` to the `issuer` it returns. Introspection exists only on the operator's internal listener and isn't in discovery (see [Logout, revocation, introspection, device grant, CIMD](#logout-revocation-introspection-device-grant-cimd)).

A browser app can call the token, device authorization, revocation and userinfo endpoints directly. They answer every origin with `Access-Control-Allow-Origin: *` and no `Access-Control-Allow-Credentials`, errors included, and a preflight allows `GET` and `POST` with the `Authorization` and `Content-Type` headers. Discovery and the JWKS send `Access-Control-Allow-Origin: *` as well. None of them reads a cookie, so send credentials in the request, and `allowed_cors_origins` on your client has no effect. Past the per-IP rate limit they answer `429`, and `503` when the server is too busy to check a client secret, both with `Retry-After` and a JSON body that has `error_description` and no `error` member.

The JWKS answers `Cache-Control: public, max-age=300` and is rate limited per IP (by default 300 per minute and 3000 per hour; the operator can change both). Cache it and refetch when a token names a `kid` you don't have; fetching it on every validation, or from many processes behind one address, gets `429`. A new key appears in the JWKS 364 seconds before it signs anything, so a set fetched since then, or a cached copy that respects the `max-age`, already holds it. Retired keys stay in it after a rotation for the absolute refresh lifetime plus a day (91 days by default).

The JWKS holds an RSA key (`alg: RS256`) and a P-256 key (`kty: EC`, `crv: P-256`, `alg: ES256`), plus upcoming and retired ones of either kind; a JWKS parser that only reads RSA keys must skip the EC entries rather than fail. Discovery lists `id_token_signing_alg_values_supported: ["RS256", "ES256"]`. Access tokens are always RS256. Your client's ID tokens are RS256 unless it's registered with `id_token_signed_response_alg: ES256`.

### Client registration

- **Redirect URIs match exactly**, byte for byte. The only exception is `http` on `localhost`, `127.0.0.1` or `[::1]`, where any port matches the registered one, for native apps that pick a port per login (a `localhost` URI that names a port in a client ID metadata document matches only that port).
- **`http` redirect URIs** are only accepted on `localhost`, `127.0.0.1` or `[::1]` (RFC 9700 section 2.6); register `https` for anything else. Post-logout redirect URIs follow the same rule.
- **PKCE** is `S256` only, and required for public clients (`token_endpoint_auth_method: none`); a public client's request without `code_challenge` is answered with `invalid_request`. Confidential clients may use it and should.
- **Client authentication** is `none`, `client_secret_basic` (the default), `client_secret_post` or `private_key_jwt` (see [Client assertions](#client-assertions-private_key_jwt)), exactly the registered one. A public client sends its `client_id` in the body, or as Basic with an empty secret. The operator sees the secret once, on create or rotate; ask again for a rotation if it's lost.
- **Refresh tokens** need `refresh_token` among the client's grant types and `offline_access` (or `offline`) in the granted scope.
- **Grant types** are `authorization_code`, `refresh_token`, `client_credentials`, the device code grant and the JWT bearer grant. `client_credentials` and the JWT bearer grant need a confidential client (see [Machine-to-machine](#machine-to-machine-client_credentials) and [JWT bearer grant](#jwt-bearer-grant)). **Response types** may list `code` and `id_token`; the authorization endpoint serves `code` only.
- **`backchannel_logout_uri`, `client_uri` and `logo_uri`** must be absolute `http` or `https` URIs without fragment or userinfo. An `http` back-channel logout URI needs a confidential client; a public client (`none`) with one is refused. A back-channel logout URI must be `https` on a public address, without fragment; `http`, loopback and private addresses are refused unless the operator runs a development install (see [Logout, revocation, introspection, device grant, CIMD](#logout-revocation-introspection-device-grant-cimd)).
- **`frontchannel_logout_uri`** is empty, or an `https` URI, or `http` on `localhost`, `127.0.0.1` or `[::1]`, without fragment or userinfo, on the scheme, host and port of one of your redirect URIs. It may carry a query.
- **`id_token_signed_response_alg`** is `RS256` (the default) or `ES256`, and applies to your client's ID and back-channel logout tokens. Access tokens are RS256 regardless (RFC 9068 section 2.1). Any other value is refused.
- **`audience`** values in the request must be registered on the client. `resource` (RFC 8707) is read and goes through the resource registry at consent, as on the Hydra build. Both may repeat. For `client_credentials` and the JWT bearer grant, see [Machine-to-machine](#machine-to-machine-client_credentials).

### Authorization requests and responses

- `response_type=code` only, with `response_mode` `query` (default) or `form_post`. No implicit or hybrid flows. Signed request objects work (see [Request objects](#request-objects)).
- `prompt` takes `none`, `login`, `consent` and `create`; any other value, `select_account` included, is `invalid_request`. `prompt=none` combined with another value is `invalid_request`. While the operator has closed self-registration on the native identity build, `create` is `invalid_request` on the built-in server and discovery doesn't list it; on the Hydra build it stays advertised and a `prompt=create` request ends on the error page.
- Every response to your `redirect_uri` carries `iss` (RFC 9207), on success and on error. Check it against the issuer if your library supports that.
- An unknown `client_id`, a missing or unregistered `redirect_uri`, or a repeated `client_id` or `redirect_uri` ends on Forseti's error page, which names the reason, not at your callback. The one exception: a request without the `openid` scope from a client with exactly one registered redirect URI may leave `redirect_uri` out, and that URI is used.
- `id_token_hint` must be an ID token Forseti issued to your client: its signature and issuer are checked, and its single `aud` must be your `client_id`. `exp` isn't checked, so an expired one works. Anything else is `invalid_request` at your callback. If the user who signs in, or whose existing session answers the request, isn't the hint's `sub`, you get `login_required`. When the browser holds a remembered sign-in of another user than the one signed in, the request starts over with a sign-in page instead of an error, unless it carries `prompt=none` or a hint for that remembered user; on the Hydra build a request with any `id_token_hint`, a request object or form-POST parameters gets `login_required` there.
- `claims` (OIDC Core section 5.5) asks for single claims by name, and discovery says `claims_parameter_supported: true`. Send a JSON object; anything else is `invalid_request`. Only `userinfo` and `id_token` are read, and in them the names in `claims_supported` that a scope releases, plus `sub` and `acr` under `id_token`; other members and names are ignored, and so is a name whose scope isn't on your client's `scope`. A requested claim is released alone, not with the rest of its scope: `scope=openid` with `{"userinfo":{"name":null}}` gets you `name` at `/userinfo` and no other `profile` claim. The consent screen shows the claim names under their scope's row, and the user can untick it. `essential` changes nothing: a claim the user didn't grant, or the identity doesn't have, is left out without an error, so check what you got. `value` and `values` leave a requested claim out when it doesn't match them. `id_token` claims are in the ID token, refreshed ones included; `userinfo` claims are at `/userinfo` whatever the access token's scope. An `id_token.sub` with a `value` or `values` that isn't the signed-in user gets `login_required`. An essential `id_token.acr` with `value` or `values` replaces `acr_values` and gets `access_denied` when the session meets none of them; a voluntary one is added to `acr_values`. A remembered consent is reused only when it covers the names you ask for.
- `auth_time` is when the user's Forseti session authenticated, the same time `max_age` is measured against, not when your authorization request was accepted.
- The `form_post` page lets the browser submit to your redirect URI's origin only. If your callback answers the POST with a redirect to another origin, Chrome and Safari can block that hop; finish the callback on its own origin.
- At the token endpoint, send `redirect_uri` exactly as in the authorization request, and leave it out when the authorization request did.

### Tokens

| Token | Format | Lifetime |
|---|---|---|
| Authorization code | opaque, one use | 10 minutes |
| Access token | RS256 JWT, header `typ: at+jwt` | 5 minutes by default |
| ID token | RS256 or ES256 JWT (your client's `id_token_signed_response_alg`), header `typ: JWT` | 1 hour by default |
| Refresh token | opaque | 30 days by default, from its issue, and never past the absolute refresh lifetime |

The operator sets the defaults, and a client registration can override them per grant with Hydra's lifespan fields (at most 24 hours for ID and access tokens). Read `expires_in` and `exp` rather than assuming 5 minutes. The absolute refresh lifetime, 90 days by default, counts from the consent that started the authorization: a refresh token expires by then at the latest, rotation doesn't extend it, and a refresh after it answers `invalid_grant`, so send the user through the authorization endpoint again. `sub` is the identity id for every client; there are no pairwise subjects.

**Access tokens follow RFC 9068.** The header `typ` is `at+jwt`. A validator that pins `typ` to `JWT` (the right setting for the Hydra build) rejects every token here, so accept `at+jwt`. The payload has `iss`, `sub`, `aud` (an array), `client_id`, `iat`, `nbf`, `exp`, `jti` and the granted scopes twice: RFC 9068's space-separated `scope` and Hydra's `scp` array. `ext` carries the consent-time access-token claims as on the Hydra build, `acr` is set when known, and `gid` is a private claim naming the consent grant. A validator written for the Hydra build works unchanged once it accepts `at+jwt`.

**`aud` is never empty.** It holds the audience granted at consent (a `resource` or `audience` the operator allows), and when nothing was granted it holds the issuer, `["https://accounts.example.com"]`, as RFC 9068 section 3 requires. On the Hydra build such a token has `aud: []`. For an app that signs in through this server and never asks for an audience, Sortello among them, that is the one difference in the access token; a resource server that checks `aud` against its own resource URI is unaffected, and one that expected an empty `aud` has to accept the issuer.

```json
{
  "iss": "https://accounts.example.com",
  "sub": "f8c9d0e1-...",
  "aud": ["https://mcp.yourapp.com/mcp"],
  "client_id": "my-mcp-client",
  "scope": "formshive:forms:read formshive:forms:write",
  "scp": ["formshive:forms:read", "formshive:forms:write"],
  "iat": 1700000000,
  "nbf": 1700000000,
  "exp": 1700000300,
  "jti": "5d7c3a91-2f04-4d8b-9e2c-a3b1d6f0e842",
  "acr": "aal1",
  "ext": {},
  "gid": "0b6f1a52-..."
}
```

**Refresh tokens rotate on every use.** Each refresh returns a new `refresh_token`; store it and drop the old one. Presenting a refresh token a second time is treated as theft: every refresh token descended from the same authorization code is deleted, the access tokens of that authorization stop working at `/userinfo` and introspection, and the answer is `invalid_grant`, so the next step is a new authorization. Redeeming a code twice does the same. There is no grace period, so serialize refreshes across processes and tabs. A resource server that validates access tokens locally accepts the ones already issued until they expire. A refresh may ask for a narrower `scope` or `resource` for that one response; the new refresh token still carries the full grant. When the operator removes a scope of your grant from your client, a refresh answers `invalid_scope` and the refresh token stays unused; it works again once the scope is back.

**Userinfo** returns `sub` and the consent-time claims that the access token's `scope` releases, the same scope-to-claim mapping the ID token uses, plus the `userinfo` claims of a `claims` request the user granted. A token from a refresh or code exchange that asked for a narrower `scope` gets fewer claims than the grant holds: without `email` there is no `email` or `email_verified`, and without `profile` no `name`, `picture` or the other profile claims. The `claims` request's `userinfo` claims stay. Once the user revokes your app, or your client revokes the grant's refresh token or the access token itself, `/userinfo` answers `401 invalid_token` for those tokens, and a revoked refresh token stops working. A request without an access token gets `401` with a bare `WWW-Authenticate: Bearer` and no body (RFC 6750 section 3.1). `/userinfo` accepts an access token whatever its `aud`, as Hydra does, so a resource server that receives a token with `openid` can read the claims that token's scope releases.

### Request objects

You can send the authorization parameters as a signed JWT (OIDC Core section 6), by value in `request` or by reference in `request_uri`. Your client needs registered keys (`jwks` or `jwks_uri`, as for [client assertions](#client-assertions-private_key_jwt)); a `request_uri` must also be registered on the client in `request_uris`, exactly as you send it.

- **Header**: `alg` `RS256` or `ES256` with a key from your set, `kid` naming it. `typ` may be absent, `JWT`, `oauth-authz-req+jwt` or `application/oauth-authz-req+jwt`; the last two make it a JAR object (RFC 9101). `none`, HMAC and encrypted objects (JWE) are refused.
- **Claims**: with a JAR `typ`, `client_id` and `response_type` are required and `client_id` must equal the query's. Without one, both are optional, and each one present must equal the query's (OIDC Core 6.1). `iss` (your `client_id`), `aud` (the issuer, as a string or one entry of an array) and `exp` are optional and checked when present, with 60 seconds of skew; so is `nbf`.
- **Parameters**: `redirect_uri`, `scope`, `state`, `nonce`, `prompt`, `max_age`, `login_hint`, `id_token_hint`, `acr_values`, `ui_locales`, `display`, `code_challenge`, `code_challenge_method`, `response_mode`, `resource`, `audience`, `idp_hint`, `organization_id` and `claims` in the object are used. With a JAR `typ`, the query contributes `client_id` and nothing else (RFC 9101 section 6.3): a parameter the object doesn't carry is absent, even when the query has it. Without one, the object's parameters replace the query's one by one, and a parameter the object doesn't carry is taken from the query as sent, unsigned (OIDC Core 6.1), so put every parameter you rely on in the object. Send them as strings, `max_age` as a non-negative integer or a string, `resource` and `audience` as a string or an array of strings, `claims` as a JSON object (anything else is `invalid_request_object`). Other claims are ignored. The object may not carry `request` or `request_uri`.
- **The query** carries `client_id`; without a JAR `typ` also `response_type`, and for an OpenID request `scope` with `openid` (OIDC Core 6.1). Keep `redirect_uri` and `state` in the query as well: an object that fails is answered at the query's `redirect_uri` with the query's `state`.
- **Size**: the object is at most 8 KiB, by value or by reference. A `request_uri` is served over `https` with no redirect, answered within 5 seconds, with a body of at most 16 KiB; surrounding whitespace is ignored and the content type isn't checked. Forseti fetches it on every request and caches nothing, at most 10 times per minute per client and user IP and 600 times per minute per client.
- **Not required**: a request without an object is still accepted from your client, so the signature protects a request only when you send one.
- **On the Hydra build** `organization_id`, `idp_hint` and `resource` inside the object are not read.

Sign a payload like this one with your JWT library, header `{"alg":"RS256","kid":"my-key","typ":"oauth-authz-req+jwt"}`:

```json
{
  "client_id": "my-app",
  "response_type": "code",
  "aud": "https://accounts.example.com",
  "exp": 1700000300,
  "redirect_uri": "https://app.example.com/callback",
  "scope": "openid email",
  "state": "af0ifjsldkj",
  "nonce": "n-0S6_WzA2Mj",
  "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
  "code_challenge_method": "S256"
}
```

and send it in the query next to the parameters the query must carry:

```
https://accounts.example.com/oauth2/authorize?client_id=my-app&response_type=code&scope=openid
  &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&state=af0ifjsldkj&request=<JWT>
```

By reference, publish the same JWT at a registered URI and send `request_uri=https%3A%2F%2Fapp.example.com%2Frequest.jwt` instead of `request`.

**Errors**: a bad object is `invalid_request_object`, a `request_uri` that isn't registered, can't be fetched or serves an object over 8 KiB is `invalid_request_uri`, and `request` together with `request_uri` is `invalid_request`, each at your callback. A failed fetch or signature has a generic description; a claim that fails once the signature verifies is named in it. Errors in the merged parameters, such as a scope the client may not request, are answered as for a plain request, with the object's `state`. A `redirect_uri` in the object must be registered like one in the query.

### Machine-to-machine (`client_credentials`)

A backend service that acts as itself asks the operator for a client with the `client_credentials` grant (the machine-to-machine type in the admin UI) and authenticates with `client_secret_basic`, `client_secret_post` or `private_key_jwt`. A public client (`none`) can't register the grant.

```bash
curl -u "$CLIENT_ID:$CLIENT_SECRET" https://accounts.example.com/oauth2/token \
  -d grant_type=client_credentials -d scope=billing:read \
  -d resource=https://billing.example.com
```

- **Response**: `access_token`, `token_type: bearer`, `expires_in` and `scope`. There is no refresh token and no ID token; ask for a new access token when it expires.
- **Scope** is the requested part of the client's registered `scope`, and empty when the request sends none. `openid`, `offline_access` and `offline` are `invalid_scope`, as is any scope the client doesn't have.
- **Token**: an RS256 `at+jwt` access token with `iss`, `sub` (your `client_id`), `aud`, `client_id`, `iat`, `nbf`, `exp`, `jti`, `scope`, `scp` and an empty `ext`. `aud` holds the `resource` and `audience` values you send, each repeatable and each one of the client's registered `audience` (one outside it is `invalid_target`). Without either it is the issuer, not the client's registered `audience`, as on Hydra, which grants only requested audiences. There is no `gid`, `sid`, `acr`, `auth_time` or user claim.
- **Errors**: a wrong or missing secret, or a public client, is `401 invalid_client`; a client without the grant is `400 unauthorized_client`.
- **Userinfo** refuses the token with `401 invalid_token`: it has no user.
- **Introspection** reports it `active` while it is unexpired, its client exists and it hasn't been revoked, with `sub` and `client_id` equal to your `client_id`. Deleting the client ends it there.
- **Revocation**: your client revokes the token at `/oauth2/revoke` like any access token; its `jti` is denied until it expires. A resource server that validates the JWT locally accepts it until `exp`.

### Client assertions (`private_key_jwt`)

Instead of a secret, a confidential client can sign a short JWT with its own key (RFC 7523 section 2.2, OIDC Core section 9). The operator registers the client with `token_endpoint_auth_method: private_key_jwt` and either your public JWK Set (`jwks`) or the `https` URL that serves it (`jwks_uri`). Send a fresh assertion on every request that authenticates your client: the token endpoint, revocation, introspection and device authorization.

```bash
curl https://accounts.example.com/oauth2/token \
  -d grant_type=client_credentials \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d client_assertion="$ASSERTION"
```

- **Header**: `alg` is `RS256` with an RSA key of at least 2048 bits, or `ES256` with a P-256 key; `kid` names the key in your set. Without `kid` the set must hold exactly one key of that type. `none` and the HMAC algorithms are refused.
- **Claims**: `iss` and `sub` are your `client_id`. `aud` is the issuer (`https://accounts.example.com`) and nothing else: a string, or an array holding only the issuer, compared exactly, at all four endpoints (RFC 10070 section 4). The token endpoint URL (`https://accounts.example.com/oauth2/token`), which OIDC Core section 9 suggests, is refused, alone or next to the issuer; a client library that fills `aud` with the token endpoint URL has to be set to the issuer. `exp` is required and at most 5 minutes ahead. `jti` is required and at most 256 bytes. `iat` and `nbf` are optional and must not lie in the future. Forseti allows 60 seconds of clock skew on each time.
- **Single use**: each `jti` is accepted once for your client; reusing one is `invalid_client`. Mint one assertion per request.
- **Size**: an assertion is at most 8 KiB.
- **One method per request**: an assertion next to `client_secret` or an `Authorization: Basic` header is `400 invalid_request`. A `client_id` equal to `sub` may be sent; one naming another client is `401 invalid_client` (RFC 7521 section 4.2.1).
- **Errors**: every other failure, a bad signature, an unknown `kid`, an `aud` other than the issuer alone, an expired or reused assertion, or a client registered with another method, is `401 invalid_client` with no detail.
- **Key rotation** with `jwks_uri`: publish the new key at least 5 minutes before signing with it, and keep the old one published until no assertion signed with it is in flight. Forseti caches your set for 5 minutes and refetches on an unknown `kid` at most once per 30 seconds, so a key used the moment it appears can be refused for up to 30 seconds. With an inline `jwks`, ask the operator to update it.
- **On the Hydra build** Hydra checks the assertion, and the admin form registers keys as an inline `jwks` only. `aud` is the `token_endpoint` from discovery (`https://accounts.example.com/hydra/oauth2/token`), compared exactly; the issuer is refused. `alg` is `RS256` unless the operator sets the client's `token_endpoint_auth_signing_alg` through Hydra's admin API.

Discovery doesn't list `private_key_jwt` in `token_endpoint_auth_methods_supported` or `revocation_endpoint_auth_methods_supported`, because only a client the operator has set up with a key can use it; an MCP client that onboards itself ([CIMD](#the-two-client-paths-cimd-and-pre-registered)) is always public. Set the method in your client library instead of letting it pick from discovery. The algorithms are listed in `token_endpoint_auth_signing_alg_values_supported` and `revocation_endpoint_auth_signing_alg_values_supported`: `RS256` and `ES256`, or on the Hydra build `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384` and `ES512`.

### JWT bearer grant

A client can exchange an assertion signed by another party for an access token (RFC 7523 section 2.1), for example a token from your workload identity system or a partner IdP. The operator adds that party as a trusted issuer: its `iss`, one public key with its `kid`, the subject it may speak for (or any subject), the scope it may grant and an expiry. Your client needs the `urn:ietf:params:oauth:grant-type:jwt-bearer` grant and must be confidential. Discovery lists the grant in `grant_types_supported`.

```bash
curl -u "$CLIENT_ID:$CLIENT_SECRET" https://accounts.example.com/oauth2/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  -d assertion="$ASSERTION" -d scope=billing:read
```

- **Client authentication** is required: a secret or a `private_key_jwt` client assertion. With `private_key_jwt` the request carries both `client_assertion` (signed by your client, `iss` and `sub` your `client_id`) and `assertion` (signed by the trusted issuer); each needs its own fresh `jti`, and the two are tracked apart. When the operator also trusts your client's key as an issuer under your `client_id`, one JWT may serve as both; resending it is then `invalid_client`.
- **Header**: `alg` is `RS256` for an RSA key or `ES256` for an EC P-256 key, and `kid` is required: it names the key the operator registered. `iss`, `sub` and `kid` with control characters, and `iss` or `sub` with spaces at either end, are `invalid_grant`.
- **Claims**: `iss` is the trusted issuer exactly as registered, `sub` the subject the token is for (it must equal the registered subject unless the row allows any). `aud` is the issuer (`https://accounts.example.com`) or the token endpoint URL, as a string or one entry of an array; unlike a client assertion, either is accepted here. `exp` is required and at most 5 minutes ahead by default (the operator's `[oauth].jwt_bearer_assertion_max_age_secs`), `jti` is required, at most 256 bytes and accepted once per issuer, and `iat` and `nbf` are optional and must not lie in the future, with 60 seconds of skew. At most 8 KiB.
- **Scope** is the requested `scope` within the trusted issuer's allowed scope and your client's `scope`; without `scope` the token has no scope. When they share none, every request is `invalid_scope`, with or without `scope`; so is a request none of whose scopes is allowed, or one with `openid`, `offline_access` or `offline`. `resource` and `audience` set `aud` as for `client_credentials`.
- **Response**: `access_token`, `token_type: bearer`, `expires_in` and `scope`. No refresh token and no ID token.
- **Token**: shaped like a `client_credentials` token, but `sub` is the assertion's `sub`, as sent, and `client_id` is your client. It also carries the private claim `tiid`, the id of the trusted-issuer row it was minted on. There is no `gid`, `sid`, `acr`, `auth_time` or user claim: Forseti doesn't look the subject up, so treat `sub` as the issuer's identifier, not as a Forseti user. The lifetime is your client's `jwt_bearer_grant_access_token_lifespan` or the server default, at most 24 hours and never past the trusted issuer's expiry.
- **Errors**: client authentication failures are `401 invalid_client`, a client without the grant `400 unauthorized_client`, a missing `assertion` `400 invalid_request`. Every assertion failure, an unknown issuer or `kid`, a bad signature, a subject the issuer isn't trusted for, an expired trusted issuer, a reused `jti`, a wrong `aud` or `exp`, is `400 invalid_grant` with no detail.
- **Telling token kinds apart**: introspection returns the RFC 7662 fields (`scope`, `client_id`, `sub`, `exp`, `iat`, `nbf`, `aud`, `iss`, `jti`), `ext` and `token_use`, not the private claims `gid` or `tiid`, so its answer looks the same for a user token, a `client_credentials` token and a JWT bearer token. A resource server that needs to know reads the verified JWT: `gid` marks a token of a user's consent, whose `sub` is a Forseti identity id; `tiid` marks a JWT bearer token, whose `sub` is the trusted issuer's subject; neither marks a `client_credentials` token, whose `sub` is the `client_id`. Use introspection for whether a token is active and the JWT for what kind it is.
- **Lifetime of the grant**: the token belongs to no user session and no consent. A password change, account deletion or session revocation doesn't end it. It ends at `exp`, or at introspection once the operator deletes the trusted issuer or your client. `/userinfo` refuses it, and your client can revoke it at `/oauth2/revoke`. A resource server that only checks the signature accepts it until `exp`; introspect where deletion has to take effect at once.

### Logout, revocation, introspection, device grant, CIMD

- **RP-initiated logout** works as in [Global logout via RP-initiated logout](#global-logout-via-rp-initiated-logout), at `/oauth2/sessions/logout` on Forseti's origin. Send `id_token_hint`, or your `client_id` when you no longer have the ID token: a `post_logout_redirect_uri` with neither is refused. Forseti asks the user to confirm in both cases. With a hint, the hint's session ends; with `client_id` alone, the session the browser is signed in to does. Every other session the user signed in to from that browser ends as well. `post_logout_redirect_uri` must be an `http` or `https` URI registered on your client, byte for byte, and `state` may be up to 2048 bytes. A request without a hint from a browser with no live Forseti session has nothing to end and lands on Forseti's `/signed-out` page, not at your redirect URI. When the hint's user has already signed out of Forseti and the browser is signed in as someone else, nothing ends and the browser still returns to your redirect URI with `state`, or to Forseti's `/` when the request named none or your client no longer registers it. Anything wrong with the request ends on Forseti's error page; neither goes to your redirect URI. Your grants survive, so refresh tokens keep working.
- **Back-channel logout** reaches your `backchannel_logout_uri` when a login session that holds a grant of yours ends by `sid`: RP-initiated logout, the user signing out of Forseti, or a session ended on the sessions pages. It is one `POST` of `logout_token=<jwt>` with a 3 second timeout and no retry; answer `2xx`. The token has header `typ: logout+jwt` and claims `iss`, `aud` (your `client_id`), `iat`, `exp` (120 seconds after `iat`), `jti`, `sub`, `sid` and the `events` member, never `nonce`. Hydra's token has no `exp` and `typ: JWT`, so accept both if you face either build. An admin disable or an account deletion ends each recorded session by `sid` first, which sends tokens as above; the subject-wide revoke that follows as a backstop sends none. Delivery goes to `https` URIs on public addresses only, unless the operator runs a development install.
- **Front-channel logout** loads your `frontchannel_logout_uri` in a hidden iframe on the page Forseti shows after an RP-initiated logout, for the hint's session and the browser's current one if they hold a grant of yours, and continues 3 seconds later. Older sessions of the same browser that end with them send back-channel logout only. `iss` and `sid` are always appended to your URI's query, with or without `frontchannel_logout_session_required`. Browsers that block third-party cookies don't send your cookies to that frame, so don't rely on it alone. Session ends without a browser page (the user signing out of Forseti, a session ended on the sessions pages, an admin disable, a password change) send back-channel logout only.
- **Revocation** at `/oauth2/revoke` (RFC 7009) authenticates your client as the token endpoint does; discovery lists the methods in `revocation_endpoint_auth_methods_supported`, except [`private_key_jwt`](#client-assertions-private_key_jwt), which works here too. A public client sends its `client_id`. Unknown tokens and other clients' tokens answer `200` and change nothing. Revoking a refresh token ends it, every refresh token of the same authorization, and the grant's access tokens at `/userinfo` and introspection. Revoking an access token ends it there too and deletes every refresh token of its authorization; the authorization's other access tokens stay active. Since a public client authenticates with its `client_id` alone, anyone holding one of its access tokens can end that authorization's refresh tokens (RFC 7009 section 5). A resource server that validates JWTs locally against the JWKS still accepts those access tokens until `exp`, by default at most 5 minutes.
- **Introspection** (RFC 7662) is `POST /oauth2/introspect` on the operator's internal listener, for confidential clients only, and any of them may introspect any token. It reports a revoked or denylisted access token as `active: false`. An active answer carries `token_use`: `access_token` or `refresh_token`. An access token's answer also carries `ext`, the consent's access token claims for a user token and `{}` for a `client_credentials` or JWT bearer token; a refresh token's answer has no `ext`. The `scope` request parameter isn't read. With a secret your operator set rather than one Forseti generated, each call costs an Argon2 check of it and shares capacity with the token endpoint. Either way, validate JWTs locally on the hot path and introspect only where the 5-minute window matters.
- **Device grant** (RFC 8628) at `/oauth2/device/auth` and the token endpoint, for a client registered with the device code grant. Show the user `verification_uri` and `user_code`, or `verification_uri_complete`, and poll the token endpoint at `interval`. The built-in server refuses `audience` and `resource` on the device authorization request with `invalid_target`. The user signs in at `/oauth/device`, confirms the code and approves on the consent screen, which names your client, says a device is being authorized and always shows, whatever `skip_consent` or an earlier grant says. User codes are `XXXX-XXXX`; case, spaces and dashes don't matter when one is typed. On the Hydra build show the `verification_uri` Hydra returns: it sends the user on to `/oauth/device` with the challenge Hydra needs, and a code entered at `/oauth/device` without one is refused.
- **CIMD** works as on the Hydra build (see [The two client paths](#the-two-client-paths-cimd-and-pre-registered)): a URL-shaped `client_id` at the authorization endpoint is fetched, validated and registered. Point `authorization_servers` in your RFC 9728 document at the issuer, `https://accounts.example.com`.
- **Dynamic client registration** is retired, as on the Hydra build.

## Registering your app

Your app is an OAuth2 client of Hydra. Forseti operator registers it; you tell them what to register. Ask for a client with the following:

**Required:**

- **Name** — human label, shown on consent screens and in the operator's admin UI.
- **Grant types** — typically `authorization_code`, plus `refresh_token` if you need offline access.
- **Response types** — typically `code`.
- **Scopes** — start with `openid` (required for OIDC); add `email`, `profile`, `offline_access` as you need them. See [Scope reference](#scope-reference).
- **Redirect URI(s)** — every URL Hydra is allowed to send the user back to after authentication. Exact match, no wildcards. `https`, or `http` on `localhost`, `127.0.0.1` or `[::1]` only.
- **Token-endpoint auth method** — one of:
  - `client_secret_post` — credentials in the form body. Most common.
  - `client_secret_basic` — HTTP Basic header.
  - `none` — public client (SPAs, mobile). Pair with PKCE.

**Optional:**

- **Backchannel logout URI** — server-to-server endpoint Hydra POSTs to when the user signs out elsewhere. See [Logout](#logout).
- **Post-logout redirect URI(s)** — where Hydra sends the user after RP-initiated logout. `http` only on `localhost`, `127.0.0.1` or `[::1]`, as for redirect URIs.
- **`skip_consent: true`** — first-party apps where the operator pre-authorizes consent. Forseti skips the consent screen entirely, except on a device flow, where the user always sees it. On the built-in server, which reads the `claims` parameter, a `claims` request (OIDC Core sections 3.1.2.4 and 5.5) is granted without a screen as well, and it releases only the claims it names: an RP that wants `email_verified` names it beside `email`. (This is a top-level client field, not a `metadata` key.) On the Hydra build, a user's first `prompt=none` request to the client answers `consent_required`, since Hydra skips consent only on a remembered one; the first interactive authorization remembers it.
- **`metadata.forseti.skip_username_prompt: true`** — new users go on to your app without being asked to choose a username first. For apps that don't need `preferred_username`; without the prompt the claim is missing until the user sets one in their profile.
- **`metadata.forseti.account_deletion_url`** — HTTPS webhook target Forseti POSTs to when one of your users self-deletes. See [Account deletion webhooks](#account-deletion-webhooks).
- **Audience** — restrict tokens to a specific resource server `aud`.
- **Custom scopes** — app-specific permission grants beyond the standard OIDC set.

From the operator, capture:

- `client_id`
- `client_secret` (confidential clients only)

Config changes later go back through the operator (admin UI, or Hydra's admin API on the Hydra build) — there is no client-held management credential.

For the operator-side CLI invocation, see [`operator-guide.md`](./operator-guide.md#client-registration). On the built-in OAuth server, public clients must use PKCE, `client_credentials` needs a confidential client, and the logout and web URIs must be absolute http(s); see [Client registration](#client-registration) there.

## The auth code flow

> **Use a library.** Any conformant OIDC client (`openid-client` for Node, `go-oidc` for Go, `authlib` for Python, `nimbus-jose-jwt`/`oauth2-oidc-sdk` for Java) handles every step in this section — discovery, the redirect dance, code exchange, id_token validation, refresh. Point it at `https://hydra.example.com/.well-known/openid-configuration` and you're done. The rest of this section is what's happening under the hood — read it if you're debugging, writing your own client, or just curious.

```
                         +-----------+
                         | Your App  |
                         |           |
                         | 1. User   |
                         |    clicks |
                         | "Sign in" |
                         +-----+-----+
                               |
                               | 2. 302 to /oauth2/auth?... on Hydra
                               v
                       +---------------+
                       |     Hydra     |
                       | (OAuth2 srvr) |
                       +-------+-------+
                               |
                               | 3. 302 to /oauth/login?login_challenge=...
                               v
                     +-------------------+
                     |    forseti     |
                     |  login + consent  |
                     +---------+---------+
                               |
                               | 4. user authenticates, Forseti accepts
                               |    challenges with Hydra admin
                               v
                       +---------------+
                       |     Hydra     |
                       +-------+-------+
                               |
                               | 5. 302 to https://yourapp.com/auth/callback?code=...&state=...
                               v
                         +-----------+
                         | Your App  |
                         |           |
                         | 6. POST   |
                         |    /token |
                         |    code   |
                         +-----+-----+
                               |
                               | 7. {access_token, id_token, refresh_token}
                               v
                         +-----------+
                         | Your App  |
                         | session   |
                         +-----------+
```

### 1. Start the flow

Redirect the user from your app to Hydra's authorization endpoint:

```
https://hydra.example.com/oauth2/auth
  ?client_id=<your client_id>
  &response_type=code
  &scope=openid+email+profile+offline_access
  &redirect_uri=https://yourapp.com/auth/callback
  &state=<random, >= 8 chars>
  &nonce=<random, recommended>
```

- `state` is mandatory and must be cryptographically random per attempt. Store it in your app's pre-session (server-side or signed cookie) and compare on callback. Defends against CSRF on the redirect.
- `nonce` is optional but recommended; binds the id_token to this specific flow. Store and compare on callback.
- `prompt=login` forces re-authentication even if the user has an active Forseti session. Forseti sends the user through a Kratos login with `refresh=true` and only continues once they have actually presented a credential; it does not treat an existing session as sufficient.
- `prompt=none` never shows a page. If one would be needed you get an error at your callback: `login_required`, `consent_required` or `interaction_required`.
- `resource=<uri>` (RFC 8707) or Hydra's `audience=<value>` asks for a token addressed to that audience. A remembered consent covers only the audiences the user approved, so the first request for a new one shows the consent screen again, or answers `consent_required` under `prompt=none`. The screen doesn't show for a client with `skip_consent`, and on the Hydra build also not for an audience the operator wrote on the client that isn't a registry resource.
- `acr_values=aal2` requests a second-factor step-up (see [AAL step-up](#aal-step-up)).
- `idp_hint=<provider id>` sends a signed-out user straight to that upstream provider (see [Upstream provider buttons](#upstream-provider-buttons-idp_hint)).
- `max_age=<seconds>` requires the user to have authenticated within the window; otherwise Forseti re-prompts. The window is measured against the Kratos session's own authentication time, not against when the token happens to be issued — so a long-lived session does not satisfy a short `max_age`. `max_age=0` always re-authenticates.

Both are enforced by Forseti rather than by Hydra. Hydra stamps `auth_time` at the moment the login is accepted, so an authorization server that simply forwarded these parameters would hand you a token claiming a fresh authentication that never happened. If your app relies on `auth_time` for a step-up decision, that is the behaviour you want. On Hydra, Forseti reads `prompt`, `max_age` and `id_token_hint` from the query or from a `request` object; one sent by reference in `request_uri` isn't read, so send these three in the query or by value when you use `request_uri`.

### 2. Handle the callback

Hydra redirects the browser to `redirect_uri`:

```
https://yourapp.com/auth/callback?code=<authorization code>&state=<your state>
```

Verify `state` matches what your app sent. If it does not, abort with a 400.

If the consent page, the consent decision or the account switch on it comes from a browser signed in as someone other than the user the request belongs to, Forseti shows its error page and your callback gets nothing, on both builds. The request stays pending for its owner; on the Hydra build it expires at Hydra if the owner never decides, and you receive no `access_denied` for it. A consent submission whose request Forseti can't read ends on the error page the same way.

### 3. Exchange the code for tokens

```http
POST /oauth2/token HTTP/1.1
Host: hydra.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code
&code=<the code>
&redirect_uri=https://yourapp.com/auth/callback
&client_id=<your client_id>
&client_secret=<your client_secret>
```

Response:

```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIs...",
  "id_token": "eyJhbGciOiJSUzI1NiIs...",
  "refresh_token": "ory_rt_...",
  "expires_in": 300,
  "scope": "openid email profile offline_access",
  "token_type": "bearer"
}
```

### 4. Validate the id_token

See [Validating the id_token](#validating-the-id_token) below. After validation, create a local session in your app and redirect the user to their destination.

## The id_token

The id_token is a JWT signed with RS256 by Hydra's signing key. The claims depend on requested scopes. On the built-in OAuth server a `claims` request can add single claims of a scope you didn't request (see [Authorization requests and responses](#authorization-requests-and-responses)).

### Always present

| Claim       | Type    | Description                                                                                  |
|-------------|---------|----------------------------------------------------------------------------------------------|
| `iss`       | string  | Issuer. Matches `urls.self.issuer` from Hydra's config.                                      |
| `aud`       | string[]/string | Audience. Contains your `client_id`.                                                |
| `sub`       | string  | The Kratos identity UUID. Stable for the life of the user account.                           |
| `auth_time` | number  | Unix seconds when the user authenticated.                                                    |
| `iat`       | number  | Unix seconds when the token was issued.                                                      |
| `exp`       | number  | Unix seconds when the token expires.                                                         |
| `sid`       | string  | Session ID. Used to scope back-channel logouts to a specific session.                        |
| `acr`       | string  | Authenticator context class reference. Typically `aal1` or `aal2`.                           |
| `amr`       | string[]| RFC 8176 authentication methods, e.g. `["pwd"]`, `["pwd","otp","mfa"]`. Absent for an upstream-provider sign-in. |
| `jti`       | string  | Unique token ID. Use for replay defence on backchannel logout tokens.                        |
| `at_hash`   | string  | Hash of the access_token (first half of `SHA-256(at)`, base64url). Bind id_token to at.      |
| `nonce`     | string  | Echoed from your auth request if you sent one.                                               |

### With `email` scope

| Claim            | Type    | Description                                                          |
|------------------|---------|----------------------------------------------------------------------|
| `email`          | string  | The user's primary email address.                                    |
| `email_verified` | boolean | Whether the address is verified: either the user completed Forseti's own verification flow, or they signed in with a provider whose verification the operator trusts (Google, Apple). |

#### Membership and verification are not the same

Forseti will issue a token for a user whose email is **not** verified (`email_verified: false`), and that user can already be a member of an org: everyone belongs to at least the Default home org, and on the Kratos build a member who changes their address keeps their orgs while the new one is unverified. So:

- **Never authorize on `email` without checking `email_verified == true`.** An unverified `email` claim only says "the user typed this address", not "the user controls it".
- **`email_verified: true` means Forseti's operator vouches for the address, not that Forseti mailed it.** For social sign-ins it may originate upstream (Google, Apple), so the assurance is that provider's, inherited. Treat it the way you'd treat any federated assertion: good enough to key a profile on, not a substitute for your own step-up if you're guarding something sensitive. Use `sub` — never `email` — as the stable user identifier.
- **A membership claim is not identity proof.** Do not treat an `org` claim — least of all `org.id = "default"` — as evidence of who the user is or that they belong to your organization in a trusted sense. Membership of the Default home org is not gated on verification, and anyone with a verified address can join an open external org.
- Membership that *is* email-gated (domain auto-join, invite acceptance, public self-serve) requires a verified address at the moment of joining, but you cannot tell from the token which door a user came through, so apply the two rules above uniformly.

### With `profile` scope

| Claim         | Type   | Description                                                |
|---------------|--------|------------------------------------------------------------|
| `name`        | string | Full name, if present in the identity schema.              |
| `given_name`  | string | First name, if present.                                    |
| `family_name` | string | Surname, if present.                                       |
| `preferred_username` | string | The handle the user chose under Settings → Profile. Omitted when they haven't set one. |
| `updated_at`  | number | Seconds since the epoch, last time the user's portal profile changed. |

These come from the identity's `traits.*` fields as configured by the operator's identity schema. Absent fields are omitted from the token.

#### `preferred_username`

Forseti omits this claim entirely when the user hasn't chosen a handle. It never falls back to the email address: that would leak the address to apps that asked for `profile` but not `email`, and hand you an email-shaped value you'd be tempted to key accounts on. Plan for it to be absent.

**Do not use it as an account identifier.** OIDC Core §5.7 is explicit: `sub` and `iss` together are the only stable, unique identifier, and `preferred_username`, like `email` and `name`, "MUST NOT be used as unique identifiers for the End-User". Key your local records on `sub`; treat this claim as a display string or a signup suggestion. Mapping accounts by username is the [nOAuth](https://www.descope.com/blog/post/noauth) bug class, and it bypasses every control on the IdP side.

Forseti applies restrictions the spec doesn't require, because apps key on the value anyway:

- 2 to 39 characters, ASCII letters, digits, `.`, `_` and `-`, starting and ending alphanumeric. No `@`, so a handle can never be mistaken for an email address.
- Unique, case-insensitively, across the deployment.
- **Never reassigned.** A handle released by a rename stays reserved, and only its previous holder can take it back. A deleted account's handles stay reserved for everyone, so someone who signs up again needs a new one. The exception is an account that never verified an address: when it's pruned or its address is reclaimed, its handle is free again.
- Changeable at most once every 30 days, with a `profile.username_changed` audit row recording the old and new value.

`updated_at` moves whenever any portal-owned profile field changes, so it is a drift signal rather than a username-change signal. Both claims are snapshotted into the consent session, so a change only reaches you at the next authorization — see [Freshness cheatsheet](#freshness-cheatsheet).

### With `groups` scope

| Claim              | Type     | Description                                                                                       |
|--------------------|----------|---------------------------------------------------------------------------------------------------|
| `groups`           | string[] | Slugs of the user's teams in the org the operator selected for your client, Default until they select one, or `org-slug/team-slug` when they selected all orgs. Empty array when the user has no teams there or isn't a member. Always present when the scope is granted: if Forseti can't read the memberships or the selected org, the authorization fails with `temporarily_unavailable` rather than issuing an empty list. |
| `groups_truncated` | boolean  | Present and `true` only when the user is in more than 200 teams and the list was capped.          |

`groups` doesn't depend on the user's active org or on `organization_id` (see [Which org the claims come from](#which-org-the-org-and-groups-claims-come-from)). It reflects state as of the user's last authorization and is not re-resolved on a refresh-token grant. See the [scope reference](#scope-reference).

### Example decoded payload

```json
{
  "iss": "https://hydra.example.com",
  "aud": ["a1b2c3d4-e5f6-7890-abcd-ef0123456789"],
  "sub": "f8c9d0e1-2345-6789-abcd-ef0123456789",
  "iat": 1700000000,
  "exp": 1700003600,
  "auth_time": 1700000000,
  "sid": "0a1b2c3d-4e5f-6789-abcd-ef0123456789",
  "acr": "aal1",
  "amr": ["pwd"],
  "jti": "9f8e7d6c-5b4a-3210-fedc-ba9876543210",
  "at_hash": "wfgvdfP3qS6mPq3jeKxYHA",
  "email": "user@example.com",
  "email_verified": true,
  "name": "User Example"
}
```

## Validating the id_token

> **Use a library.** Every mainstream OIDC client does these eight steps correctly, including JWKS caching and `kid` rotation. Hand-rolling validation is how you get CVEs. The steps below exist so you know what your library is doing — and so you can spot it doing the wrong thing.

Validation steps:

1. Fetch the JWKS from `https://hydra.example.com/.well-known/jwks.json`. Cache with a TTL (~24h). When you see a `kid` not in your cache, refetch immediately.
2. Look up the public key by the token's `kid` header. Verify the signature with that key's algorithm, and refuse a token whose header `alg` differs from it. Access tokens are RS256. ID tokens are RS256 unless your client is registered with `id_token_signed_response_alg: ES256`, which the built-in OAuth server honours.
3. Verify `iss == https://hydra.example.com` (exact match).
4. Verify `aud` contains your `client_id`.
5. Verify `exp > now` (allow a small clock skew, e.g. 60 seconds).
6. Verify `iat <= now + skew`.
7. If you sent a `nonce`, verify it matches.
8. If you also received an `access_token`, verify `at_hash` matches:
   `at_hash == base64url(SHA-256(access_token)[0:16])`.

### Rust (jsonwebtoken)

```rust
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Claims {
    iss: String,
    aud: Vec<String>,
    sub: String,
    exp: i64,
    iat: i64,
    nonce: Option<String>,
    email: Option<String>,
    email_verified: Option<bool>,
}

fn verify_id_token(id_token: &str, jwks: &Jwks, expected_nonce: &str) -> anyhow::Result<Claims> {
    let header = decode_header(id_token)?;
    let kid = header.kid.ok_or_else(|| anyhow::anyhow!("id_token missing kid"))?;
    let jwk = jwks.find(&kid).ok_or_else(|| anyhow::anyhow!("unknown kid"))?;
    let key = DecodingKey::from_rsa_components(&jwk.n, &jwk.e)?;

    let mut v = Validation::new(Algorithm::RS256);
    v.set_issuer(&["https://hydra.example.com"]);
    v.set_audience(&[std::env::var("OIDC_CLIENT_ID")?]);
    v.leeway = 60;

    let data = decode::<Claims>(id_token, &key, &v)?;
    if data.claims.nonce.as_deref() != Some(expected_nonce) {
        anyhow::bail!("nonce mismatch");
    }
    Ok(data.claims)
}
```

### Other languages

- **Go**: [`github.com/coreos/go-oidc/v3/oidc`](https://github.com/coreos/go-oidc) handles JWKS caching, discovery, and validation.
- **Python**: `authlib` or `python-jose`. Use Authlib's `OAuth2Session` for the full flow.
- **Node.js**: `openid-client` (the maintained successor to `node-openid-client`).
- **Java**: `nimbus-jose-jwt` plus `oauth2-oidc-sdk`.

All of these consume the OIDC discovery document at `https://hydra.example.com/.well-known/openid-configuration`. Prefer discovery over hardcoded endpoints; it surfaces JWKS URI, supported algorithms, and endpoint URLs. On the built-in OAuth server the issuer and the discovery document are on Forseti's own origin (see [Issuer and endpoints](#issuer-and-endpoints)); the validation steps are the same.

## Refresh tokens

> **Use a library.** OIDC clients handle refresh-token rotation, retry on transient errors, and surface `invalid_grant` as a "re-authenticate" signal. The Hydra-specific quirks below are for when you need to reason about behavior — your library has already done the right thing in 95% of cases.

If your initial scope included `offline_access`, the token response includes `refresh_token`. Exchange it for fresh tokens:

```http
POST /oauth2/token HTTP/1.1
Host: hydra.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token
&refresh_token=<the refresh token>
&client_id=<your client_id>
&client_secret=<your client_secret>
```

### What you get back

The `refresh_token` field is an opaque string (`ory_rt_...`) — **always opaque, regardless of whether access tokens are JWT or opaque** (opaque access tokens are Hydra build only). That's deliberate: refresh tokens have to be immediately revocable, and JWT-style local validation can't honor a revocation until the token expires. The format stays opaque even in the JWT access-token configuration.

The token response also does not include an `expires_in` for the refresh token itself. RFC 6749 doesn't define one, and Hydra doesn't surface a lifetime in the response — the only ways to know if a refresh token is still alive are (a) try to use it and handle `invalid_grant`, or (b) introspect it (see below). Hydra's default refresh-token TTL is 720h (30 days); if your operator hasn't tuned it, that's what you've got.

### Rotation behavior in the playground

The playground config (`infra/hydra/hydra.yml`) uses Hydra's defaults: **strict one-shot rotation**. A refresh token can be redeemed exactly once — the successful response carries a new `refresh_token`, and the old one is dead the instant it lands at the token endpoint. Always overwrite your stored value.

Reuse — replaying a token Hydra has already seen — is a security signal. Hydra invalidates the entire token chain (current refresh token + every access token issued from it) and returns `invalid_grant`. The next call has to be a fresh auth flow.

The built-in OAuth server rotates the same way, with no grace period; see [Tokens](#tokens) under the built-in server.

Hydra also offers a **graceful rotation** mode (`oauth2.grant.refresh_token.rotation_grace_period`, off by default) that keeps the old token usable for a short overlap window. Useful if your app makes concurrent refresh attempts from multiple processes or tabs. Without it, a process that refreshes with a token another one already used gets `invalid_grant`, and the reuse ends the first process's new tokens too. Two refreshes that overlap can even both succeed, but only the refresh token of the later one is alive, and using the other ends the chain. So serialize refreshes, or ask your operator to enable the mode; the cost is a slightly larger reuse-detection blind spot.

### Handling `invalid_grant`

A 400 with `error: invalid_grant` means the refresh token has been used, revoked, expired, or never existed. The default response is to force re-authentication.

One nuance with strict rotation: a network retry on a refresh request Hydra already processed lands as `invalid_grant` even though the user's grant is fine — your retry looks like a replay. If you implement retries on transient errors, a single backoff-then-retry is defensible, but treat the *second* `invalid_grant` as authoritative and re-auth. Don't loop.

On the Hydra build only, operators can also wire `oauth2.refresh_token_hook` to deny refresh based on out-of-band signals (account flagged, device revoked, step-up required). To the client, that surfaces as the same `invalid_grant`. Same handling: re-auth.

### Checking validity without consuming the token

On the Hydra build, if you have a route into the operator's admin network — service mesh, private link, anything reaching Hydra's admin port — you can introspect a refresh token to check it's still valid without redeeming it:

```http
POST /admin/oauth2/introspect HTTP/1.1
Host: hydra-admin.internal:4445
Content-Type: application/x-www-form-urlencoded

token=<the refresh token>
&token_type_hint=refresh_token
```

Same caveat as the opaque access-token case (see [Alternative: opaque + introspection](#alternative-opaque--introspection-private-network-only)): **Hydra's admin API is private**, and it exists on the Hydra build only. If your app runs on Cloudflare Workers, Vercel, or anywhere without a tunnel into the operator's network, introspection is not an option — you check validity by trying to refresh and handling `invalid_grant`.

`active: true` confirms the token is currently redeemable. `active: false` means dead — skip the redemption round trip and go straight to re-auth.

On the built-in OAuth server the same request goes to `POST /oauth2/introspect` on Forseti's internal listener, with your confidential client's credentials as at the token endpoint; a public client can't introspect.

### Refresh cadence

Refresh ahead of the access token's `expires_in`. A common pattern is to refresh at 80% of the lifetime (~4 minutes in for a 5-minute access token). Don't refresh on every request — that defeats the JWT-local-validation win and turns Hydra's token endpoint into a hot path.

### Revoking a refresh token

For explicit logout — or when a user disconnects an integration on your side — revoke the token rather than just dropping it:

```http
POST /oauth2/revoke HTTP/1.1
Host: hydra.example.com
Content-Type: application/x-www-form-urlencoded
Authorization: Basic <base64(client_id:client_secret)>

token=<the refresh token>
```

RFC 7009. Revoking a refresh token kills it and every access token minted from it. Confidential clients authenticate on this endpoint; public clients pass `client_id` in the body without credentials. Always best-effort — the spec says return 200 even if the token was already invalid, so don't trust the response code for diagnostics. On the built-in OAuth server, "every access token" means at `/userinfo` and introspection; a resource server validating the JWT locally accepts it until `exp` (see [Logout, revocation, introspection, device grant, CIMD](#logout-revocation-introspection-device-grant-cimd)).

### Patterns by client type

**Confidential clients (server-rendered web apps, backend services).** Store the refresh token in your session store, encrypted at rest. Hand client credentials to every refresh call. Handle `invalid_grant` by clearing the session and 302'ing the user to `/oauth2/auth`. No special storage gymnastics — your server is the trust boundary.

**Browser SPAs.** Don't store refresh tokens in the browser. The modern recommendation (codified in [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017), section 6.1) is the **Backend-for-Frontend (BFF)** pattern: a thin server colocated with your SPA holds the refresh token, exchanges it for fresh access tokens on the SPA's behalf, and proxies API calls. The SPA holds nothing more than a session cookie scoped to the BFF. LocalStorage / SessionStorage / IndexedDB are all XSS-reachable; treat them as unsafe for any token that outlives a tab.

**Native mobile apps.** Refresh tokens live in the OS-provided secure store — Keychain on iOS (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` or stricter), `EncryptedSharedPreferences` or Keystore on Android. Use PKCE, rotate on every refresh, and treat reuse-detection invalidation as a hard signal: your token was lifted from the device.

**MCP clients.** See [Protecting an MCP server](#protecting-an-mcp-server) for the full picture. Short version: same rotation rules apply, store the refresh token in an OS-appropriate keychain (or a passphrase-encrypted file on Linux), and request `offline_access` if you want the agent to keep working past the 5-minute access-token TTL.

## Reading user info

Two questions get conflated. The answers diverge, so they're worth separating up front:

1. **What did the user look like when they signed in?** — anything in your id_token stays valid for the life of the grant. Decode it locally, or call `/userinfo`. Both return the same thing for the same scope.
2. **What does the user look like *right now*?** — there's no live "read identity" endpoint exposed to relying parties. You re-run the auth flow. See [Getting fresh user info](#getting-fresh-user-info).

The reason is structural. User info lives in two places:

- **Kratos** owns the identity record — email, `email_verified`, and whatever traits the operator's identity schema declares (typically `name.first`, `name.last`).
- **Forseti's own database** owns everything else surfaced as claims — the extended profile (avatar, website, bio, pronouns, links) and org memberships.

Hydra owns none of it. At consent time, Forseti reads from both stores, folds the result into a claims object, and hands it to Hydra as the consent session payload (`src/oauth/consent.rs`, `build_id_token_claims`). Hydra caches that snapshot alongside the grant and replays it for every id_token and `/userinfo` call until the user consents again. The snapshot doesn't update when the user edits their profile in Forseti — that's the whole crux of the freshness question.

### Reading the consent-time snapshot

The data is already in two places by the time your app holds tokens: in the id_token you got at login, and behind Hydra's `/userinfo` endpoint. Pick based on what token you hold:

| You hold                            | Use                                       | Why                                                              |
| ----------------------------------- | ----------------------------------------- | ---------------------------------------------------------------- |
| id_token (JWT)                      | Decode it locally.                        | Already signed, already validated, no network call.              |
| JWT access token (default)          | Decode it. Same JWKS as the id_token.     | Same trust path; `/userinfo` is redundant.                       |
| Opaque access token (operator opt-in, Hydra build only) | `GET /userinfo` with the bearer token.  | The token is opaque to you — `/userinfo` is the read-out.        |

`/userinfo` shape:

```http
GET /userinfo HTTP/1.1
Host: hydra.example.com
Authorization: Bearer <access_token>
```

Response is a JSON document with the same scope-gated claims as the id_token (`sub`, `email`, `email_verified`, `name`, `picture`, `org`, `groups`, …). Discovery surfaces the endpoint as `userinfo_endpoint`; libraries find it automatically. On the built-in OAuth server the claims follow the access token's `scope`, so a token narrowed at refresh gets fewer of them than the id_token from consent. The `userinfo` claims of a `claims` request are taken at consent too, stored with the grant, and come back whatever the token's scope; its `id_token` claims are in the id_token only.

No freshness difference between the two paths. They're both the consent-time snapshot.

### Getting fresh user info

If the user updated their email, name, or profile in Forseti *after* consenting, none of the snapshot paths see it. You trigger a new consent acceptance — that's what re-reads Kratos and Forseti DB.

Three patterns, ranked by user-visible friction:

1. **Silent re-auth (SSO).** Redirect to `/oauth2/auth` again, no `prompt=login`. If the user still has a live Forseti session — which they almost always do for the lifetime of the cookie — Hydra round-trips through Forseti silently and hands you a freshly-built id_token. With `skip_consent: true` on your client (first-party apps), the user sees nothing but a brief redirect chain. This is the right pattern when you want fresh claims on a specific page load (account settings, billing, anything that displays the user's own info back to them).
2. **`prompt=login`.** Forces a full re-auth (password, 2FA if enrolled). Use when you actually want the user to reauthenticate for a sensitive operation, not when you just want fresh claims — the friction is significant.
3. **Refresh-token exchange.** **Does not refresh claims** in the playground config. Hydra reuses the cached consent session payload, so the new id_token carries the same `email_verified` / `name` / `picture` as the old one, with only `iat` / `exp` advanced. Hydra exposes an `oauth2.refresh_token_hook` (Hydra build only) that lets Forseti repopulate claims on every refresh, but `infra/hydra/hydra.yml` doesn't wire it. If your operator has configured one (ask them), refresh becomes the cleanest path; otherwise treat refresh as token-lifetime extension only.

### Freshness cheatsheet

| Token / call         | What you get                                            | Reflects Forseti edits?                          |
| -------------------- | ------------------------------------------------------- | ----------------------------------------------- |
| `id_token` (held)    | Claims from when the user consented.                    | No.                                             |
| `/userinfo` call     | Claims from when the user consented.                    | No.                                             |
| Refresh-token grant  | New id_token; same claims as the old one.               | No (unless operator wired a refresh hook, Hydra build only). |
| Silent re-auth (SSO) | New id_token built from a fresh Kratos + Forseti read.  | Yes.                                            |
| `prompt=login`       | Same, but interactive.                                  | Yes.                                            |

### What about push notifications on profile change?

Nothing exists today. Forseti only pushes RISC `account-purged` (see [Account deletion webhooks](#account-deletion-webhooks)) — not `profile.updated` or `email.verified`. If your app needs near-real-time sync, poll `/userinfo` on a cadence that matters to you, or run a silent re-auth whenever the user lands on a page that displays their own info.

## Logout

Two patterns. Use one or both. Both builds serve RP-initiated and back-channel logout; the built-in OAuth server's differences are under [Logout, revocation, introspection, device grant, CIMD](#logout-revocation-introspection-device-grant-cimd).

### Local logout

Destroy your app's local session. Do nothing with the IdP. The user remains signed in at `accounts.example.com` and can return to your app via SSO without re-authenticating.

Appropriate when the user is logging out of *your app specifically* and you do not want to terminate their other federated sessions.

### Global logout via RP-initiated logout

Redirect the user to Hydra's end-session endpoint:

```
https://hydra.example.com/oauth2/sessions/logout
  ?id_token_hint=<the id_token from login>
  &post_logout_redirect_uri=https://yourapp.com/
  &state=<random>
```

Hydra forwards the user to Forseti's `/oauth/logout`, which destroys the Kratos session, then redirects back to your `post_logout_redirect_uri`. The URL must be registered on the client at creation time (see [Registering your app](#registering-your-app)).

Hydra refuses a `post_logout_redirect_uri` without `id_token_hint`, and the user ends on Forseti's error page, so keep the ID token for as long as the user can sign out of your app. On the built-in OAuth server `client_id` works in place of the hint. A logout that sends no `post_logout_redirect_uri` ends on Forseti's `/signed-out` page, which sends a browser that is still signed in on to the portal.

If the hint's user has already signed out of Forseti and the browser is now signed in as someone else, confirming ends nothing: that user stays signed in, no client is notified, and the browser still comes back to your `post_logout_redirect_uri` with `state`. Without that URI, or with one not registered on your client byte for byte, the browser lands on Forseti's `/` instead. Forseti reads the URI and `state` from the query string of the logout request, so a logout started with a POST form also lands on `/` in this case. A hint whose user is still signed in sends another user's browser to Forseti's error page. A browser that is signed in but still owes its second factor is signed out by confirming, also when it ends on that page.

### Global logout via back-channel

When the user signs out at `accounts.example.com`, or confirms a logout an app started, the apps they signed in to from that browser get a logout token at their registered `backchannel_logout_uri`, one per session. Sessions in another browser that is still signed in to Forseti stay, and their apps get nothing. If the browser's own Forseti session has already ended when it confirms, only the session the request names ends. A browser signed out while its second factor was missing tells its other apps only when it confirmed a logout request for its own user and Forseti accepted it.

Request shape:

```http
POST /auth/backchannel-logout HTTP/1.1
Host: yourapp.com
Content-Type: application/x-www-form-urlencoded

logout_token=eyJhbGciOiJSUzI1NiIs...
```

The `logout_token` is a JWT signed by Hydra. Required claims (per [OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)):

| Claim    | Required | Notes                                                                              |
|----------|----------|------------------------------------------------------------------------------------|
| `iss`    | yes      | Must match Hydra's issuer URL.                                                     |
| `aud`    | yes      | Must contain your `client_id`.                                                     |
| `iat`    | yes      | Reject if older than your accepted window (60s is typical).                        |
| `jti`    | yes      | Unique token ID. Deduplicate against a short-lived cache to prevent replay.        |
| `events` | yes      | Must contain the key `http://schemas.openid.net/event/backchannel-logout` mapping to an empty JSON object. |
| `sub`    | one of   | The user's stable subject ID.                                                      |
| `sid`    | one of   | The specific session ID. At least one of `sub`/`sid` must be present.              |

Critically, the logout token must NOT contain a `nonce` claim — the spec forbids it.

> **Library support is patchy here.** `openid-client` (Node) has first-class back-channel logout support; `go-oidc` exposes the primitives but you wire the handler yourself; `authlib` has helpers; many smaller libraries don't cover it at all. If yours doesn't, the validation below is what you need to implement.

Validation pseudocode (Rust shape):

```rust
async fn handle_backchannel_logout(form: Form<LogoutForm>) -> Response {
    let token = &form.logout_token;

    // 1. Decode header, find kid, fetch JWKS from Hydra, verify signature (RS256).
    let claims = match verify_logout_token_signature(token).await {
        Ok(c) => c,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };

    // 2. Validate claims.
    if claims.iss != "https://hydra.example.com" { return StatusCode::BAD_REQUEST.into_response(); }
    if !claims.aud.contains(&client_id()) { return StatusCode::BAD_REQUEST.into_response(); }
    if (now() - claims.iat).abs() > 60 { return StatusCode::BAD_REQUEST.into_response(); }
    if !claims.events.contains_key("http://schemas.openid.net/event/backchannel-logout") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if claims.sub.is_none() && claims.sid.is_none() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if claims.nonce.is_some() { return StatusCode::BAD_REQUEST.into_response(); }

    // 3. Replay defence.
    if seen_jti(&claims.jti).await {
        return StatusCode::BAD_REQUEST.into_response();
    }
    remember_jti(&claims.jti, Duration::from_secs(600)).await;

    // 4. Destroy matching local sessions.
    if let Some(sid) = claims.sid {
        destroy_sessions_by_sid(&sid).await;
    } else if let Some(sub) = claims.sub {
        destroy_sessions_by_sub(&sub).await;
    }

    // 5. Respond.
    (StatusCode::OK, [(header::CACHE_CONTROL, "no-store")]).into_response()
}
```

Implementation notes:

- The handler is invoked server-to-server, with no user cookies. Do not depend on session state in this endpoint.
- Prefer `sid` over `sub` when present. A user can be signed in from multiple devices; `sid` lets you destroy one without affecting the others.
- Return 200 on success, 400 on any validation failure. The spec discourages 5xx for validation errors.
- Cache JWKS but be prepared to refetch on `kid` miss; Hydra rotates signing keys.

## AAL step-up

When your app exposes operations that warrant a second factor (delete account, change billing, manage API keys), force a step-up at the OIDC layer:

```
https://hydra.example.com/oauth2/auth
  ?client_id=<your client_id>
  &response_type=code
  &scope=openid+email
  &redirect_uri=https://yourapp.com/auth/callback
  &state=<random>
  &acr_values=aal2
```

`acr_values` is a space-separated preference list, and Forseti treats it as one: a session that already meets any listed value is accepted as is, so `acr_values=aal1 aal2` never prompts. Only a list that names `aal2` and that the session meets nowhere, in practice `acr_values=aal2` alone, triggers the step-up. Values Forseti doesn't know are ignored. With `acr_values=aal2`:

- If the session is already `aal2`, accepts immediately.
- If the session is `aal1` and the user has a second factor enrolled, prompts for the second factor before accepting.
- If the user has no second factor, the step-up login cannot complete; under `prompt=none` the request fails with `login_required`.

Your app must inspect the returned id_token's `acr` claim and reject `aal1` for the sensitive operation. Do not assume `acr_values=aal2` was honored; verify.

**Note on enrolled users.** When the operator enforces 2FA (the recommended config — `session.whoami.required_aal: highest_available` in Kratos), any user who has a second factor enrolled is forced through the step-up on *every* login through Forseti, even when your app didn't send `acr_values=aal2`. So for those users the returned `acr` is `aal2` regardless. You can't rely on the *absence* of a step-up to mean a user has no second factor — only that they hadn't enrolled one, or the operator hasn't enabled enforcement. Still verify the `acr` claim when you need AAL2; don't infer it from the flow's behavior.

## Upstream provider buttons (`idp_hint`)

If your sign-in page wants its own "Continue with GitHub" button, send the upstream provider's id on the authorization request:

```
https://hydra.example.com/oauth2/auth
  ?client_id=<your client_id>
  &response_type=code
  &scope=openid+email
  &redirect_uri=https://yourapp.com/auth/callback
  &state=<random>
  &idp_hint=github
```

A user without a Forseti session skips Forseti's sign-in page. With the native identity backend they are redirected straight to GitHub; with Kratos they see a short "Continuing to GitHub" page that submits itself first. `prompt=create&idp_hint=github` does the same from the sign-up flow. The name is Forseti's own, modelled on Keycloak's `kc_idp_hint`; there's no standard OIDC parameter for this.

The hint is ignored, and the user gets the usual pages, when:

- the user already has a Forseti session (normal SSO, no provider round trip);
- the request is a re-authentication (`prompt=login` with a session, `max_age`) or an AAL2 step-up, so a known user is never sent upstream to sign in as someone else;
- `prompt=none` is set (no page is ever shown);
- the provider isn't enabled. The user sees Forseti's normal sign-in page and Forseti logs a warning.

Start the request from a link or a script. If a form on your page starts it and your page sends a `form-action` policy, browsers check every redirect against that policy, so it has to list the provider's origin too.

The user can still see a Forseti page on the way back: the consent screen (unless your client has `skip_consent`), the username prompt when you request `profile` (unless it has `skip_username_prompt`), the verification page when you request `email` and the provider's address doesn't count as verified, and the sign-in page when the address already belongs to an account that isn't linked to the provider.

Which ids are valid? Forseti lists them in its OpenID discovery document:

```json
"idp_hints_supported": [
  { "id": "github", "name": "GitHub" },
  { "id": "google", "name": "Google" }
]
```

The key is left out when no upstream provider is enabled. Render one button per entry, using `name` as the label, and check a hint against this list before you put it in the authorize URL. Forseti refreshes the list from its Kratos config hourly, so a provider the operator just enabled or disabled can take up to an hour to appear or disappear here (Forseti itself honours a newly enabled provider straight away). `oidc-relying-party` 0.3 parses it into `Discovery::idp_hints_supported` and checks a hint with `Discovery::supports_idp_hint`.

## Enterprise SSO (SAML)

If the operator has enabled Enterprise SAML SSO (a commercial feature), some users sign in through their company's corporate IdP instead of with a Forseti password. **This is transparent to your app.** You keep doing plain OIDC against Forseti — an SSO'd user arrives as an ordinary session and `id_token`, with the same claims as any other user. There's nothing SAML-specific to handle on your side.

A few things worth knowing:

- **"Sign in with your company" links.** SAML is per-org, and each connected org has a deep-link of the form `https://<forseti>/sso/{org-slug}`. If you want to offer a company-branded entry point, you can link users straight to it — the operator gives each org its URL. Otherwise users just sign in normally and Forseti routes them.
- **Org-aware authz is the `orgs` claim, same as always.** SSO doesn't introduce a new authz mechanism: an SSO'd user is a member of the org they signed in through, and that membership shows up in the `org` / `orgs` claims exactly like any other member's. Use those for tenant scoping — see the [scope reference](#scope-reference) and [Organizations](./commercial/organizations.md).
- **SSO sessions are AAL1.** The second factor happens at the corporate IdP; Forseti doesn't see it and doesn't reflect it in `acr`. If your app gates a sensitive operation on `acr`/AAL2 (see [AAL step-up](#aal-step-up)), an SSO'd user will need a second factor enrolled in Kratos to clear it — the IdP's MFA doesn't count.

The operator-side setup, JIT provisioning, and linking semantics live in [`commercial/saml.md`](./commercial/saml.md).

## Forseti discovery document

Everything OAuth/OIDC-shaped lives on Hydra's `/.well-known/openid-configuration`. Forseti-specific surfaces — deep-link entry, account-management URI, the JWKS that signs outbound webhooks — are advertised on a separate document Forseti serves itself:

```
GET https://accounts.example.com/.well-known/forseti-configuration
```

```json
{
  "issuer": "https://accounts.example.com",
  "forseti_version": "0.x.y",
  "account_management_uri": "https://accounts.example.com/settings",
  "handoff_endpoint": "https://accounts.example.com/handoff",
  "handoff_actions_supported": [
    "2fa", "password", "profile", "sessions",
    "linked-providers", "authorized-apps"
  ],
  "webhook_jwks_uri": "https://accounts.example.com/.well-known/webhook-jwks.json",
  "webhook_events_supported": [
    "https://schemas.openid.net/secevent/risc/event-type/account-purged"
  ]
}
```

Cached for an hour at the receiver. Use it to:

- Drive a "manage account" link without hardcoding `/settings` (read `account_management_uri`).
- Build handoff URLs without hardcoding the action whitelist (read `handoff_actions_supported`, fall back gracefully if a verb your code expects isn't listed).
- Locate the SET-signing JWKS for [Account deletion webhooks](#account-deletion-webhooks) (read `webhook_jwks_uri`).
- Decide which RISC events your receiver should expect (read `webhook_events_supported`).

The document is deliberately *not* spliced into Hydra's OIDC discovery doc — mixing the two muddles the contract and ties Forseti discoverability to Hydra's response shape. RPs fetch this URL by convention.

## Account self-service deep-links

When your app wants to send the user into Forseti to perform identity self-service — set up two-factor auth, change their password, manage active sessions — link them at `/handoff` rather than reverse-engineering Forseti's internal routes. Forseti validates the request, sets a short-lived banner cookie, and lands the user on the right page with a "Return to <your app>" banner above the navigation so they don't feel stranded.

```
https://idp.example.com/handoff
  ?referrer=<your client_id>
  &referrer_uri=<absolute URL to return the user to>
  &action=<verb>
```

Drop this in an anchor on your account page:

```html
<a href="https://idp.example.com/handoff?referrer=bankapp&referrer_uri=https://bank.app/account&action=2fa">
  Set up two-factor auth
</a>
```

### Parameters

| Param          | Required        | Notes                                                                                              |
| -------------- | --------------- | -------------------------------------------------------------------------------------------------- |
| `referrer`     | with `referrer_uri` | Your OAuth `client_id`. Must be a real Hydra client; Forseti looks it up to read `client_name` and `logo_uri` for the banner. |
| `referrer_uri` | with `referrer`     | Absolute URL the "Return to <App>" button targets. Its **origin** (scheme + host + port) must match one of the client's registered `redirect_uris` or its `client_uri`. Origin-binding is the trust gate — it confines the banner's exit URL to URIs your client legitimately controls. |
| `action`       | optional        | Public verb mapped to an internal route (see below). Missing / unknown → `/settings` (the hub). |

`referrer` and `referrer_uri` are co-required. If both are absent, the endpoint still works as a stable deep-link target (action → settings route) but no banner is shown. Useful for Forseti-internal emails ("verify your address" links).

### Action whitelist

| `action`                              | Forseti route                 |
| ------------------------------------- | ----------------------------- |
| `2fa` / `totp` / `mfa`                | `/settings/2fa`               |
| `password`                            | `/settings/password`          |
| `profile`                             | `/settings/profile`           |
| `sessions`                            | `/settings/sessions`          |
| `linked_providers` / `linked-providers` | `/settings/linked-providers`  |
| `authorized_apps` / `authorized-apps` | `/settings/authorized-apps`   |
| anything else (or omitted)            | `/settings`                   |

Account deletion is **intentionally** not in the whitelist — users navigate there from inside Forseti's settings nav, in a context they chose. Sending a user there from an external app would be a confusing UX at best and a social-engineering vector at worst.

The verb → path mapping is the public contract. Internal routes can be renamed without breaking your integration; the action names won't change. The current verb list is also machine-readable as `handoff_actions_supported` on the [Forseti discovery document](#forseti-discovery-document).

### What the user sees

A bar above Forseti's navigation:

> 🏦  Continuing from **Bank**.  &nbsp;&nbsp; \[Return to Bank ↗\] \[×\]

The banner persists on every settings page they navigate to during the session (cookie TTL: 1 hour). Clicking **Return to <App>** clears the cookie and 302s back to the `referrer_uri`. The **×** dismisses globally (cookie is dropped — banner doesn't come back unless the user re-enters via `/handoff`).

### Validation errors

The endpoint returns `400 Bad Request` with a plain-text message in these cases:

- `referrer` doesn't resolve to a Hydra client.
- `referrer_uri`'s origin doesn't appear in the client's `redirect_uris` or `client_uri`.
- `referrer_uri` contains a control character (CR, LF, TAB, NUL, ...).
- `referrer` is set without `referrer_uri`.

A refused `referrer_uri` origin, or a client that neither the operator nor an org has verified, is audited (`app.referrer.entered` at `warning` severity with the reason) so operators can spot misconfigured integrations on `/admin/audit`. A `referrer` that isn't a registered client only leaves a line in Forseti's log, as `handoff: unknown referrer client`. A successful "Return to <App>" click emits `app.referrer.returned` on the same trail.

### What about `verify_email`?

Email verification lives on a different surface (`/verification`) that uses the unauthenticated card layout, so the banner doesn't render there in v1. If your app needs the user to verify an email, send them through the standard OAuth flow with `prompt=login` — Forseti nags about unverified addresses during sign-in, and Kratos's `default_browser_return_url` already brings them back to you on completion.

## Protecting an MCP server

If you expose a Model Context Protocol server (so Claude Desktop, Claude Code, or claude.ai can call your tools), Hydra is a natural fit as its authorization server. The MCP 2026-07-28 spec aligns with OAuth 2.1 + OIDC — most of this guide already applies; only the resource-server bits and a handful of client settings are MCP-specific.

### Roles

- Your **MCP server** is the OAuth2 *resource server*. It accepts a bearer access token on each request and enforces scopes per tool.
- **Hydra** is the *authorization server*. It mints access tokens after the user signs in at Forseti and consents.
- **The MCP client** (Claude Desktop, Claude Code, claude.ai) is a public OAuth2 client. It runs the auth-code + PKCE flow against Hydra exactly like a browser app would.

Nothing Forseti-specific in the topology — this is just OAuth with an MCP-shaped resource server on the end.

### How many Hydra clients do I need?

Short answer: **one Hydra client per MCP server**, regardless of how many Claude hosts (Desktop, Code, claude.ai) connect to it.

Worked examples:

| What you're building                              | Hydra clients | Notes                                                                  |
|---------------------------------------------------|---------------|------------------------------------------------------------------------|
| App A with a web UI, no MCP                       | 1             | The web client. Confidential, `client_secret_post`.                    |
| App A with a web UI **and** an MCP server         | 2             | Web client + MCP client. Different auth methods, scopes, audiences.    |
| Apps A and B, each with web UI + MCP              | 4             | One per surface. Don't share an MCP client between apps.               |
| App A, MCP only (no web UI)                       | 1             | Just the MCP client.                                                   |

The MCP **server** is a resource server, not a Hydra client — it doesn't need its own registration.

Two reasons not to share one MCP client across multiple apps:

- **Consent leaks.** One client = one consent grant. The user would grant App A's and App B's scopes together; revoking access to one revokes both.
- **Audience leaks.** A token Claude minted for App A's MCP server could be re-requested for App B's without re-consent, because both audiences live on one client.

Multiple Claude hosts (Desktop, Code, claude.ai) hitting **the same** MCP server don't even need that: each Claude surface identifies itself by its own CIMD URL (see below), so its client comes into existence on first use and you pre-create nothing. The table above is about clients **you** ship, not about Claude.

### Enrolling your MCP server: one registry row

Your MCP server needs two things from the operator: its scopes in config (below) and a row in Forseti's **resource registry** (`/admin/resources`) naming your canonical resource URI, e.g. `https://mcp.yourapp.com/mcp`. That row is what lets consent bind your URI into access tokens' `aud` — without it, every token comes back with `aud: []` no matter what the client requests, because Hydra ignores RFC 8707 `resource=` and Forseti default-denies unregistered audiences.

Details that matter:

- **Exact string.** The `aud` your server validates must match the registry row (URI rows tolerate a trailing-slash difference; the no-slash canonical form is what lands in the token). Agree on the canonical form with the operator and use it everywhere: registry row, your `resource` value in the RFC 9728 document, your server's expected audience.
- **`resource=`, not `audience=`.** Clients should name your server with RFC 8707 `resource=`, the standard carrier and the one that can bring your resource to a client through consent. Hydra's `audience=` works only for values already registered on the client and refuses the authorize request otherwise.
- **No restart.** The row takes effect on the next consent. The operator can disable it (new consents stop granting your audience, unless an admin-created client carries it in its own `audience`; refresh tokens already issued keep it) or delete it.
- **Corroboration badge.** On create and re-check, Forseti fetches your `/.well-known/oauth-protected-resource` document and compares `resource` + `authorization_servers` against the row and its issuer. It's advisory — an `unreachable` badge before you've deployed is normal — but a green `corroborated` badge is a cheap sanity check that both sides agree.
- **Org scoping.** If your operator contact is an org-scoped admin (not a Forseti-wide one), they can only register resources on a domain their org has verified.
- **Scopes** - define a custom set scoped to your MCP server, convention `<app>:<resource>:<verb>` (e.g. `formshive:forms:read`). Publish the non-step-up ones in your RFC 9728 `scopes_supported`: once the operator has enrolled your resource, Forseti stores that list on the registry row and allows those scopes for requests that name your resource with `resource=`. A release that adds a scope to `scopes_supported` works on the next request, with no Forseti change (Forseti re-fetches the document at most once a minute). Step-up scopes you keep out of `scopes_supported` go to the operator's config (`[oauth.scope_descriptions]` or `[oauth.cimd].client_scope_extra`), which is a config edit and a restart. A CIMD client's ceiling has three sources: the registry row, the operator's config, and the `scope` field of the client's own metadata document. A scope in none of them never reaches the ceiling, and Hydra answers `invalid_scope`.
- **Per-audience grants** - a scope learned from your `scopes_supported` lands in a token only when that token's audience is your resource (RFC 8707 section 2.2 downscoping). A token for another resource, or one requested without `resource=`, won't carry it, even if the same client asked for it.

### The two client paths: CIMD and pre-registered

Clients reach Hydra one of two ways. Neither involves a registration endpoint — RFC 7591 Dynamic Client Registration is retired (no `registration_endpoint` is advertised, Hydra's `/oauth2/register` is disabled).

**Path 1 — CIMD (Claude Code, claude.ai, any CIMD-capable client; zero coordination).** The client's `client_id` is an HTTPS URL pointing at a JSON metadata document the client's vendor hosts (Claude Code uses `https://claude.ai/oauth/claude-code-client-metadata`). Forseti advertises `client_id_metadata_document_supported: true` in the AS discovery document and serves the `authorization_endpoint` itself: on each authorize request with a URL-shaped `client_id`, it fetches the document (SSRF-guarded, cached once valid), validates it (the document's `client_id` must equal the request's `client_id` byte for byte; auth method `none`: `"none"` in the `token_endpoint_auth_methods_supported` array, or, without a well-formed array, `token_endpoint_auth_method: "none"` or neither property; `response_types` must include `code`, and the client gets `["code"]` only; at most 20 https or loopback redirect URIs of at most 512 bytes each, none with a fragment; `client_name` cut to 128 characters), upserts the matching Hydra client, and forwards into Hydra's `/oauth2/auth`. Nobody registers anything; the client exists because its metadata URL answered.

What this means for you as an MCP-server author: **there is no client-side setup step**. A user runs `claude mcp add yourapp https://mcp.yourapp.com/mcp --transport http`, authenticates, and the flow works — provided your registry row (above) and RFC 9728 document (below) are in place.

Properties worth knowing:

- CIMD clients are public clients with PKCE, always. Confidential CIMD (`private_key_jwt`) is not supported; a document whose `token_endpoint_auth_methods_supported` contains `none` registers as a public client, whatever else the list holds and whatever `token_endpoint_auth_method` says. A list without `none` is refused, even next to `token_endpoint_auth_method: "none"`; the singular counts only when the list is absent or not an array of strings (draft section 5).
- The consent screen shows the client URL's **host** (e.g. `claude.ai`) as the primary identity — the document's self-asserted `client_name` is secondary — and consent is always rendered, never skipped.
- A CIMD client's record is never audience policy: your registry row is the only thing that grants your `aud`. A malicious CIMD document cannot mint itself an audience.
- Ephemeral loopback callback ports (Claude Code picks one per login) are handled server-side. On the Hydra build each `localhost` port is added to the client and kept while a sign-in on it can still finish (30 minutes), up to 8 at a time per client IP; a `localhost` redirect URI may carry a query there only when it's the query of the registered entry. A document that registers `http://127.0.0.1/callback` needs no stored port at all.

**Path 2 — Pre-registered client (everything else).** For clients that aren't CIMD-capable, or that you ship yourself: the operator creates a Hydra client via the admin UI's **MCP server** preset on `/admin/clients/new` — `authorization_code` + `refresh_token`, auth method `none`, PKCE enforced, your redirect URIs, your scopes, and optionally your audience directly on the client (an admin-created client's registered `audience` counts as consent policy on its own). Claude Code also supports this shape (`claude mcp add ... --client-id <id> --callback-port 8080`, ≥ v2.1.30), but with CIMD available there's rarely a reason.

### What end users see

Every OAuth2 client carries a verification state the operator manages in a Forseti-owned table (`oauth_client_metadata`) — deliberately out of any client's own reach.

- **CIMD clients** start `unverified` and the consent screen leads with the client host (`claude.ai`) as the identity line, plus the caution banner. Once a Forseti operator reviews the client, the "Reviewed by your administrator" checkmark replaces the banner; the host stays the identity line, and the user still sees the consent screen on every authorization. The host is the trust signal: it's what the operator of that URL provably controls, unlike the self-asserted display name.
- **Pre-registered clients** (admin-created) land **Verified**: a subtle green checkmark, no banner. The operator can revoke verification later (**Revoke verification** on the client's show page), which flips the consent screen back to the caution banner.
- **Every client's** consent screen names where the user is sent back to, under the client's name (a CIMD client's host stays the lead line): the origin of the request's `redirect_uri` (`https://app.example.com`, the port only when it isn't the default), "an app on this device" for a loopback one, or the scheme of a private-use one (`com.example.app`). Without a `redirect_uri` in the request, your client's only registered one counts. The line is left out on a device flow and where the authorize URL doesn't settle the target: several registered URIs and none sent, a repeated `redirect_uri`, and on the Hydra build a request object (`request`, `request_uri`) or a form-POST authorization request.

Users consent to your scopes either way; scope descriptions from `[oauth.scope_descriptions]` are what they actually read. Keep your advertised `scopes_supported` minimal (see below) so the first consent doesn't ask for admin.

### What your MCP server needs to implement

Two HTTP endpoints + one header. That's the entire OAuth surface; everything else is MCP protocol.

**1. `GET /.well-known/oauth-protected-resource`** — a static JSON document advertising your authorization server and the scopes you accept. Detail and sample document in [Resource discovery](#resource-discovery) below. Two things worth getting right on first try:

- **Publish `offline_access` in `scopes_supported`** (the OIDC Core 1.0 §11 standard name), not Hydra's legacy `offline` alias. Claude Code requests exactly what this list contains (it does not add `openid` on its own) and the requested scopes are unioned into the CIMD client's scope ceiling; publishing the wrong name earns you `invalid_scope` from Hydra. MCP 2026-07-28 says a server SHOULD NOT list `offline_access`: a client that wants refresh tokens adds it from the authorization server's own `scopes_supported`. Leave it out if all your clients do that. Keep the list minimal — read scopes only; clients that see no scope hint request everything in it, so an advertised admin scope makes every first connect an admin prompt. We hit both of these in our end-to-end tests — costs nothing to get right up front.
- **`bearer_methods_supported: ["header"]`** — `Authorization: Bearer <token>` is the only method modern clients use. The other RFC 6750 methods (query param, form body) are deprecated and discouraged.

**2. Your MCP endpoint** (path is yours; the convention is `POST /mcp`). On every request:

- **No `Authorization` header → 401** with `WWW-Authenticate: Bearer realm="<your-realm>", resource_metadata="<absolute URL to your /.well-known/oauth-protected-resource>"`. The client reads this to find your AS and start the OAuth dance.
- **Bearer token present → validate it locally** by verifying the JWT signature against Hydra's JWKS (see [Token validation](#token-validation-in-the-mcp-server) below for the full checklist: signature, `aud`, `exp`, `scope`). Invalid token → 401 with the same `WWW-Authenticate` header. Insufficient scope → 403 with `WWW-Authenticate: Bearer error="insufficient_scope", scope="<required>"`.
- **Valid → process the MCP request** (`initialize`, `tools/list`, `tools/call`, etc).

**3. MCP protocol over the same endpoint.** Use whichever MCP SDK fits your language (TypeScript, Python — Anthropic ships both) or implement the JSON-RPC subset directly. The OAuth layer is independent of the protocol layer; they just share the endpoint.

That's the full implementation footprint. A working reference exists — we built one in ~150 lines of stdlib Python during this project's testing (`POST /mcp` + the well-known doc + JWKS-based bearer validation + one echo tool). Production servers add observability, real tools, and persistence on top, but the OAuth/discovery surface stays exactly this size.

### Resource discovery

Claude needs to find the authorization server. The MCP spec uses Protected Resource Metadata (RFC 9728): when an unauthenticated request hits your MCP server, respond with `401` and a `WWW-Authenticate: Bearer resource_metadata="https://mcp.yourapp.com/.well-known/oauth-protected-resource/mcp"` header.

Two RFC 9728 details that bite in practice: the well-known path is **path-aware** — for a resource identifier with a path (`https://mcp.yourapp.com/mcp`) the document lives at `/.well-known/oauth-protected-resource/mcp`, and a conformant client discards a document whose `resource` doesn't match the URL it was fetched from. And the document must be readable **cross-origin** (`Access-Control-Allow-Origin: *`) — claude.ai fetches it from the browser.

That metadata document points at the issuer:

```json
{
  "resource": "https://mcp.yourapp.com/mcp",
  "authorization_servers": ["https://accounts.example.com/hydra"],
  "scopes_supported": ["formshive:forms:read", "formshive:forms:write"],
  "bearer_methods_supported": ["header"]
}
```

The client resolves the issuer's AS metadata via RFC 8414 path insertion (`/.well-known/oauth-authorization-server/hydra` on the issuer host) — which Forseti serves, augmented with the CIMD flag and its shim `authorization_endpoint` — and runs the standard auth-code + PKCE flow from there, sending your resource URI as RFC 8707 `resource=`.

### Token validation in the MCP server

**Hydra issues JWT access tokens by default, with a 5-minute TTL.** You validate them locally by verifying the JWT signature against Hydra's JWKS — no network call to the AS on the hot path, no admin-API reachability needed.

Why JWT + local validation is the recommended path:

- **Resource servers can live anywhere.** All you need is a public reach to `https://hydra.example.com/.well-known/jwks.json`. Serverless, third-party VPC, customer-hosted — doesn't matter.
- **Revocation lag is bounded to 5 minutes.** The short TTL is the whole point. Once a user revokes Claude's grant at Forseti, the refresh exchange fails and the worst-case window before the agent stops working is the access-token TTL.
- **Same validation shape as the id_token** — fetch JWKS, cache by `kid`, verify RS256, validate `iss` / `aud` / `exp` / `nbf`. If you've already implemented [Validating the id_token](#validating-the-id_token), you've already implemented this.

Verification checklist:

1. **Signature** — verify against Hydra's JWKS (`<issuer>/.well-known/jwks.json`). Cache the keyset with a ~24h TTL; refetch on unknown `kid`.
2. **`iss`** — equals the `issuer` configured in `hydra.yml` (`urls.self.issuer`). Pin this value; don't trust the JWT body to tell you who signed it.
3. **`aud`** — contains your MCP server URL (the audience bound at consent from your registry row; see [Audience binding](./operator-guide-mcp.md#audience-binding-rfc-8707-resource-and-hydras-non-standard-audience) in the operator guide).
4. **`exp`** — not in the past (with a few seconds of clock skew).
5. **Scopes** — cover what the tool requires. Mind the spelling: Hydra emits the granted scopes as a **`scp` claim holding a JSON array**, not RFC 9068's space-delimited `scope` string. Accept either name in either shape, or every scoped tool 403s while the token looks valid.

Reject with `401` and `WWW-Authenticate: Bearer error="invalid_token"` on signature / aud / exp failures; reject with `403` and `error="insufficient_scope", scope="<required>"` on scope failures. Claude reads these and either refreshes or prompts the user to re-consent.

Hydra emits `typ: JWT` today, not RFC 9068's `typ: at+jwt`. If you use a strict validator, configure it to accept `JWT` here. The built-in OAuth server emits `typ: at+jwt` and a space-separated `scope` next to `scp`; a validator that pins `typ` to `JWT` rejects its tokens, so accept both values if your server may face either build (see [Tokens](#tokens) under the built-in server).

A typical Hydra-issued JWT access token payload:

```json
{
  "iss": "https://accounts.example.com/hydra",
  "sub": "f8c9d0e1-...",
  "aud": ["https://mcp.yourapp.com/mcp"],
  "scp": ["formshive:forms:read", "formshive:forms:write"],
  "exp": 1700000300,
  "iat": 1700000000,
  "jti": "5d7c3a91-2f04-4d8b-9e2c-a3b1d6f0e842",
  "client_id": "https://claude.ai/oauth/claude-code-client-metadata",
  "acr": "aal1",
  "ext": { /* portal-injected extras, if any */ }
}
```

Cache `jti` for the token's lifetime on high-value endpoints — RFC 9068 mandates `jti` precisely so resource servers can detect replay of a captured token (defence beyond just `exp`).

#### Alternative: opaque + introspection (private-network only)

Hydra build only: the built-in OAuth server always issues JWT access tokens. If you need true sub-minute revocation — e.g. a regulated environment where a 5-minute revocation lag is unacceptable — ask the operator to flip `strategies.access_token: opaque` in `hydra.yml`. Be clear-eyed about what you're signing up for:

> **Opaque token validation requires calling Hydra's introspection endpoint on the admin API (`/admin/oauth2/introspect` on `:4445`). The admin API is private and MUST NOT be exposed to the public internet.** Your MCP server therefore needs a route into the operator's internal network — service mesh, private link, VPC peering, whichever your platform calls it.

That constraint is the reason JWT is the default. If your MCP server runs on Cloudflare Workers, Vercel, a third-party SaaS, or anywhere else without a tunnel into the operator's admin network, opaque tokens **are not an option for you** — and the operator can't just "open up the admin API" to fix it, because that endpoint isn't authenticated at the application layer; the private network IS the auth boundary.

If you do have admin-network access, the introspection call looks like this:

```http
POST /admin/oauth2/introspect HTTP/1.1
Host: hydra-admin.internal:4445
Content-Type: application/x-www-form-urlencoded

token=<the access token>
```

Response is RFC 7662 standard; checklist is the same as for JWT but you replace "verify signature + iss" with "verify `active == true`". Cache positive responses for 5–30 seconds if you need throughput, but be conservative — caching defeats the immediate-revocation benefit that's the entire reason to pick opaque in the first place.

### Step-up for high-risk tools (experimental)

> **Best-effort, not verified.** As of January 2026, none of the major MCP clients (Claude Desktop, Claude Code, claude.ai, ChatGPT) publicly document RFC 9470 challenge handling. The pattern below is what the spec asks for; whether *your* client honours it is the open question. Implement it as defense-in-depth, but don't assume it'll trigger a fresh auth flow without testing against the specific client.

For destructive or irreversible MCP tools (delete data, transfer funds, manage credentials), pair the scope check with an AAL check. If the token's `acr` is `aal1`, reject with `401` and a [RFC 9470](https://datatracker.ietf.org/doc/html/rfc9470)-shaped challenge:

```
WWW-Authenticate: Bearer error="insufficient_user_authentication",
  error_description="A second factor is required for this tool",
  acr_values="aal2"
```

A spec-compliant client reads `acr_values` from the challenge and re-runs the auth-code flow with `acr_values=aal2`, which Forseti honors per [AAL step-up](#aal-step-up). The returned token's `acr` is now `aal2` and the tool call succeeds. A non-compliant client treats the 401 as a generic auth failure and may simply give up — fall back to a clear `error_description` that an end user can act on.

### Things not to do

- **Don't accept opaque secrets in headers** as a substitute for OAuth tokens. If your MCP server takes an API key, you've opted out of the user's portal identity and lost every benefit (revocation, audit, consent, AAL).
- **Don't trust `sub` for authorization** beyond identity. The user's *current* permissions belong in scopes; `sub` is just the stable identifier.
- **Don't skip `aud` validation.** Without it, any Hydra-issued access token works at your MCP server, including tokens minted for unrelated resources.
- **Don't filter `tools/list` by the token's granted scopes.** It deadlocks incremental consent: the first consent grants read scopes, a filtered list hides the write tools, the client never calls one, so it never receives the `403` + `insufficient_scope` challenge that would prompt the step-up. List every tool, note the required scope in the description of the ones the token can't use yet, and refuse at call time with the HTTP-level challenge.

### Known issues and further reading

- **Scope names come straight from your `scopes_supported`.** Claude Code requests exactly what your RFC 9728 document advertises (no `openid` added on its own). Publish `offline_access` (the OIDC standard name), not Hydra's legacy `offline` alias, or Hydra rejects with `invalid_scope` ([anthropics/claude-code#4540](https://github.com/anthropics/claude-code/issues/4540) — same Hydra-backed AS as ours). If your server can validate tokens against other IdPs too, advertising `openid` keeps those portable.
- **DCR-only clients don't work.** Cursor and other MCP clients that only implement RFC 7591 can't onboard — there is no registration endpoint. They'll work when they ship CIMD.
- **`FAST_JWT_MALFORMED` (or any "not a valid JWT") on token validation.** Hydra build only. Means the operator has switched Hydra to opaque access tokens (`strategies.access_token: opaque`) but your MCP server is still trying to verify them as JWTs. Either switch your server to use Hydra's admin introspection endpoint (private network only — see [the opaque alternative above](#alternative-opaque--introspection-private-network-only)), or ask the operator to revert to the JWT default.
- **`active: false` on introspection of every token.** Hydra build only. The inverse: operator is on the JWT default but your MCP server is calling introspection. Stop introspecting; verify the JWT against `<issuer>/.well-known/jwks.json` instead.
- **Testing without a browser.** Hydra build only. Hydra's admin API lets you accept login and consent challenges programmatically (`PUT /admin/oauth2/auth/requests/login/accept` and `PUT /admin/oauth2/auth/requests/consent/accept`) with a synthetic subject. Useful for end-to-end tests of your MCP server's token flow without standing up a real Kratos identity.

Further reading:

- [Ory: Securing AI Agents with Ory Hydra and MCP](https://www.ory.com/blog/mcp-server-oauth-with-ory-hydra-authentication-ai-agent-integration-guide) — the canonical integration walkthrough from Ory.
- [getlarge.eu: Securing MCP Servers with OAuth2 — Ory Hydra + Claude Code + ChatGPT](https://getlarge.eu/blog/securing-mcp-servers-with-oauth2-ory-hydra-claude-code-chatgpt/) — community deep-dive with debugging tips for Claude Code and ChatGPT clients.
- [MCP Authorization spec (2026-07-28)](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) — the spec the section above implements.

## Account deletion webhooks

If you store a local copy of user data keyed by the `sub` claim, Forseti will tell you when an account is deleted so you can clear your copy.

### How it works

When an account is deleted, by its user at `/settings/account/delete` or by an operator, Forseti:

1. Lists every OAuth2 client the user has authorized and not revoked. A client stays on the list when its grants ended for another reason, such as an operator disabling the account first.
2. For each client whose `metadata.forseti.account_deletion_url` is set, Forseti POSTs an RFC 8417 [Security Event Token](https://datatracker.ietf.org/doc/html/rfc8417) (a signed JWT, EdDSA / Ed25519 per [RFC 8037](https://datatracker.ietf.org/doc/html/rfc8037) by default, or ES384 / P-384 when the operator sets `[webhook].signing_alg = "ES384"`) carrying a single RISC `account-purged` event to that URL.
3. Retries on failure with exponential backoff (`1m × 2^attempt`, ±25 % jitter, capped at 6 h). Up to 12 attempts or 72 h total — whichever fires first marks the row dead-lettered.

Direction is one-way: portal → app. Apps cannot initiate identity deletion; only the user (from Forseti) or an operator (via `/admin/identities`) can.

The event type is from RISC 1.0, the subject follows SSF 1.0 section 3.1 (a top-level `sub_id`, RFC 9493), and delivery follows [RFC 8935](https://www.rfc-editor.org/rfc/rfc8935.html). A handler written for Google's [Cross-Account Protection](https://developers.google.com/identity/protocols/risc) doesn't fit: Google puts the `subject` inside the event and has no `account-purged`. Here the event is an empty object and the subject is in `sub_id`, so a handler that looks for `subject` finds nothing.

For a Rust app, `oidc-relying-party` 0.6 has the receiver in its `security_event` module: it fetches the keys, runs the checks below and returns the error body to answer with.

### Registering a deletion endpoint

1. Ask the operator to set `account_deletion_url` on your OAuth2 client at `/admin/clients/{id}`. The field accepts an HTTPS URL — that's the only knob.
2. Stand up an HTTPS endpoint that:
   - Accepts POSTs from Forseti's egress address. Forseti validates `account_deletion_url` at save time — `http://`, hostnames that resolve to loopback / link-local / RFC1918 / IMDS addresses, and anything reachable only via redirect through such ranges are rejected.
   - Reads the body as a compact JWS (`Content-Type: application/secevent+jwt`), verifies the signature against Forseti's JWKS, and validates the claims (see below).
   - Answers within 10 seconds, as described under [Answering](#answering). 3xx responses are not followed — the worker disables redirects.

There's no shared secret to mint or exchange. Forseti owns one signing key per installation (Ed25519, or P-384 with ES384); receivers verify with the matching public JWK, exactly like Hydra-issued id_tokens. Accept both `EdDSA` and `ES384` so an algorithm change on the operator's side needs nothing from you.

### Payload shape

The body is a compact JWS. Header:

```json
{ "alg": "EdDSA", "typ": "secevent+jwt", "kid": "<stable per-portal>" }
```

With `[webhook].signing_alg = "ES384"` the header's `alg` is `ES384`.

Decoded claims:

```json
{
  "iss": "https://portal.example.com",
  "aud": "<receiver client_id>",
  "iat": 1747824225,
  "jti": "f0c8a9e2-3b5d-4e1c-8f9a-1234567890ab",
  "sub_id": {
    "format": "iss_sub",
    "iss": "https://portal.example.com/hydra",
    "sub": "f8c9d0e1-2345-6789-abcd-ef0123456789"
  },
  "events": {
    "https://schemas.openid.net/secevent/risc/event-type/account-purged": {}
  }
}
```

Two issuers appear here, and on the Hydra build they are not the same value. The top-level `iss` is Forseti's own externally reachable URL without a trailing slash, the `issuer` of the [Forseti discovery document](#forseti-discovery-document), because Forseti issued the SET and that is the identity you pin when verifying the signature. `sub_id.iss` is your OIDC issuer, the one on your id_tokens with or without its trailing slash, because it names who minted the `sub`. `sub_id.iss` and `sub_id.sub` are the `(iss, sub)` pair you already store for a user, so you can look the account up directly. On the built-in OAuth server both issuers are Forseti's URL.

`aud` is your client_id, so you can validate it with the same value you already pin for token verification.

There is no `exp`. A retry sends the same token hours or days after its `iat`, so don't refuse an old `iat`.

### Validating the SET

On each delivery:

1. Fetch Forseti's signing JWKS from `https://portal.example.com/.well-known/webhook-jwks.json` (also advertised as `webhook_jwks_uri` on the [Forseti discovery document](#forseti-discovery-document)). The endpoint advertises `Cache-Control: max-age=86400`; cache locally by `kid` and refetch on miss.
2. Read the `kid` from the incoming JWT header, look it up in your cached JWKS, and verify the signature with the algorithm that key's `alg` names: `EdDSA` (Ed25519) or `ES384` (P-384). Refuse any other `alg`, and a header `alg` that differs from the key's.
3. Check claims:
   - `iss` equals Forseti's URL you've configured (pin this string; don't trust the JWT body to tell you who it's from).
   - `aud` equals your OAuth2 client_id.
   - `events` carries the key `https://schemas.openid.net/secevent/risc/event-type/account-purged`.
   - `sub_id.format` is `iss_sub`, `sub_id.iss` equals your OIDC issuer byte for byte, and `sub_id.sub` is the subject you want to purge. Match on the pair, not on `sub` alone, and never on an email address.
4. Dedupe on `jti` — it's the event id, stable across retries.

### Answering

| Answer | When | What Forseti does |
|---|---|---|
| `202`, empty body | The account is gone, was never there, or the `jti` was handled before | Marks the notice delivered. Any `2xx` counts |
| `400` with a JSON body | You refuse the notice | Records the `err` code and retries |
| `503` | You can't decide yet: Forseti's keys or your database are out of reach | Retries |

A `400` carries `err` and `description` (RFC 8935 section 2.3):

```http
HTTP/1.1 400 Bad Request
Content-Type: application/json
Content-Language: en

{"err": "invalid_audience", "description": "aud is not this client"}
```

| `err` | Use it when |
|---|---|
| `invalid_request` | The body isn't a SET, or `typ`, `jti`, `events` or `sub_id` is missing or malformed |
| `invalid_key` | The `alg` isn't one of the two, or the `kid` isn't in Forseti's JWKS |
| `authentication_failed` | The signature doesn't verify |
| `invalid_issuer` | `iss` isn't Forseti's URL |
| `invalid_audience` | `aud` isn't your client_id |
| `access_denied` | `sub_id.iss` isn't your OIDC issuer |

The operator sees the code next to the HTTP status on `/admin/webhooks` once the notice is dead-lettered. Forseti keeps only `err`, and only when it is 1 to 64 characters of `a-z` and `_`.

### Verifying the SET (Node example)

Use a library. The example below uses [`jose`](https://github.com/panva/jose), which ships JWKS fetching, caching, key selection by the header's `kid`, and JWT verification in a single function call:

```javascript
import * as jose from "jose";

const PORTAL = "https://portal.example.com";
const OIDC_ISSUER = "https://portal.example.com/hydra";
const AUDIENCE = "<your-client-id>";
const ACCOUNT_PURGED =
  "https://schemas.openid.net/secevent/risc/event-type/account-purged";

const JWKS = jose.createRemoteJWKSet(
  new URL(`${PORTAL}/.well-known/webhook-jwks.json`)
);

export async function handleAccountPurged(req, body) {
  const { payload } = await jose.jwtVerify(body, JWKS, {
    issuer: PORTAL,
    audience: AUDIENCE,
    typ: "secevent+jwt",
    algorithms: ["EdDSA", "ES384"],
  });
  if (!payload.events?.[ACCOUNT_PURGED]) throw new Error("not an account-purged SET");
  const { format, iss, sub } = payload.sub_id ?? {};
  if (format !== "iss_sub" || !sub) throw new Error("missing sub_id");
  if (iss !== OIDC_ISSUER) throw new Error("sub_id.iss is not our issuer");
  // Dedupe on jti — same event_id repeats across retries.
  if (await alreadyProcessed(payload.jti)) return 202;
  await purgeUser(iss, sub);
  await recordProcessed(payload.jti);
  return 202;
}
```

Turn what it throws into the `400` and `503` answers above.

Every other ecosystem has a comparable library — Python's [`PyJWT`](https://pyjwt.readthedocs.io/) with `PyJWKClient`, Go's [`github.com/golang-jwt/jwt`](https://github.com/golang-jwt/jwt) plus a JWKS fetcher, Java's `nimbus-jose-jwt`. Match the same shape: fetch JWKS by URL, cache by `kid`, select the key by the header's `kid`, verify with `EdDSA` (Ed25519) or `ES384` (P-384) and nothing else, validate `iss` + `aud` + `sub_id` + the RISC event URI.

### Headers

Each delivery is sent with `Content-Type: application/secevent+jwt` and `Accept: application/json`, and carries one portal-specific header:

- `X-Forseti-Event: <jti>` — for body-less dedupe across retries, mirrors the `jti` claim inside the SET. Use whichever is more convenient.

The body itself is the compact JWS; there's no separate transport-level signature. Replay protection lives inside the SET (signature binds `iat` + `jti`).

### Idempotency and retries

- `jti` is a UUIDv4 unique per delete event, repeated across retries of that same event. Dedupe on it server-side.
- Receivers should be idempotent: if you've seen the `jti` before, answer `202` like the first time.
- Record the `jti` in the same transaction as the removal, or after it. Recorded before, a removal that fails is never tried again, because the next delivery looks like a duplicate.
- Forseti retries until it gets a 2xx, exhausts attempts, or hits the 72 h max age. With the default settings the 12 attempts take a little over a day. An operator can requeue a dead-lettered notice, which sends the same token again.

### Signing key rotation

Forseti-side signing key is operator-managed — drop a fresh PEM at `[webhook].signing_key_path` and restart. The operator can publish the next key in the JWKS before switching to it and keep the old one there until no queued SET needs it. The JWKS can therefore hold more than one key, of different types; pick the key by the header's `kid`. Receivers don't need to do anything special: cache JWKS by `kid` and refetch on miss. Same pattern you already use for id_token JWKS.

### Eventual-consistency fallback

If you don't register a webhook, or your webhook ultimately dead-letters, you'll still notice eventually: Hydra rejects token-refresh attempts for deleted subjects (Forseti revokes consent sessions as part of the delete saga). Webhooks are the *active* notification; refresh-failure is the passive safety net.

## Local fallback during IdP outage

Treat the IdP as a hard dependency for sign-in, not for *every* user action. When `accounts.example.com` is unreachable:

- Users who already have a session in your app continue working until their session expires.
- Users who need to sign in are blocked.

Mitigations to keep your app usable during an IdP outage:

- Long-lived application sessions (refresh proactively, but tolerate refresh failures within a grace window).
- Alternative auth paths: API keys, signed magic links, or a break-glass admin login that does not depend on the IdP.
- Cache the JWKS aggressively. Token verification keeps working even if Hydra is briefly unreachable.

Forseti is not a single point of failure if your app degrades gracefully.

## Scope reference

### Standard OIDC scopes

| Scope     | Effect                                                                    |
|-----------|---------------------------------------------------------------------------|
| `openid`  | Required for OIDC. Causes Hydra to return an id_token.                    |
| `email`   | Adds `email` and `email_verified` claims.                                 |
| `profile` | Adds `name`, `given_name`, `family_name` (if present in the identity), plus `preferred_username` and `updated_at` when the user set a handle. |
| `offline_access` | Adds a `refresh_token` to the token response. Hydra also accepts the bare `offline` alias for back-compat — prefer `offline_access` (OIDC Core 1.0 §11). |
| `org`     | Adds an `org` claim, `{ id, slug, role, name }`, for the org the operator selected for your client. Omitted when the user isn't a member of it. See [below](#which-org-the-org-and-groups-claims-come-from). |
| `orgs`    | Adds an `orgs` claim — an array of `{ id, slug, role, name }` — listing every org the user belongs to. Capped at 32 entries. Apps that show a tenant picker request this. |
| `groups`  | Adds a `groups` claim, a flat array of the user's team slugs in the org the operator selected for your client, for apps that map group names to roles (Parseable, Grafana, Argo CD). Empty array when the user has no teams there. Capped at 200 with a `groups_truncated` flag. See [below](#which-org-the-org-and-groups-claims-come-from). |
| `profile` (extended) | When `[profiles].enabled = true` on Forseti, `profile` additionally surfaces `picture` (avatar URL) and `website` from the user's portal-owned profile. Standard OIDC slots — apps already requesting `profile` pick these up with no client-side change. Missing/empty fields are simply omitted, and `picture` is only sent when it's an `https` URL on a public host. |
| `extended_profile` | Portal-owned non-standard claims: `bio`, `pronouns`, and `links` (array of `{label, url}`). Only added when `[profiles].enabled` is on AND the user filled the fields. Request alongside `profile` when you want the full profile block. Revocation is whole-grant — see `/settings/authorized-apps`. |

On the built-in OAuth server a `claims` request can ask for one claim of these scopes without the scope, for example `name` without the rest of `profile`; your client still needs the scope registered (see [Authorization requests and responses](#authorization-requests-and-responses)).

#### Which org the `org` and `groups` claims come from

An operator selects it on the client's page in Forseti; the request can't change it. A client nobody has set up gets the Default org.

| Selected for your client | `groups` | `org` |
|---|---|---|
| One org | The user's team slugs in that org, `["platform", "sre"]`. `[]` if they aren't a member | That org. Omitted if the user isn't a member |
| All orgs | `org-slug/team-slug` for every org the user is in, `["acme/platform", "globex/sre"]` | The org named by `organization_id`, else the user's active org, else their first membership |

- With one org selected, neither the org the user last switched to nor `organization_id` changes the claims.
- With all orgs selected, `groups` is the same whatever org is active. Match the whole value and never cut the prefix off: anyone who can create an org can create a team called `admins` in it. If the list is capped at 200, teams of the Default org are kept first.
- `orgs` doesn't depend on the selection and lists every org the user belongs to, up to its cap of 32.
- A client an org owner registered for their own org gets `org` for that org only, and can't request `orgs` or `groups`. A client created outside Forseti gets the Default org in all three claims until an operator verifies it.

An org's slug is never given to another org, not even after a rename or a deletion, so a role you mapped to `acme/platform` can't be reached from a different org that took the name. Renaming an org's slug or a team does change the value.

#### Active-org selection (`org` scope)

When a downstream app needs to scope an authentication to a specific org, it includes `organization_id=<id-or-slug>` on the `/oauth2/auth` URL alongside the usual OAuth2 parameters: either the org's stable id or its human-friendly slug works, Forseti resolves whichever you send to the same canonical org. It's a plain query parameter, so it survives Hydra's redirect chain untouched and reaches Forseti at the login and consent steps. `organization_id` is a private-use, Forseti-specific extension parameter, not part of the OIDC spec; treat it that way if you're building your own authorize URL rather than relying on a library default.

What happens next depends on the signed-in subject's membership in the pinned org:

1. **Already a member**: the login step makes that org the user's active org via the signed `active_org` cookie, regardless of which org they last switched to in the portal. No extra step, no prompt. For a client with all orgs selected, the `org` claim is pinned to it.
2. **Not a member, and the org is public** (access mode `external` with public login enabled): before the login completes, Forseti shows a one-time "Join `<Org>`?" confirmation page. The user can confirm (they join as a member, then the login finishes) or continue without joining (the login finishes with no `org`/`groups` claim for that org). This also covers a brand-new registrant who followed a pinned link: they land in the Default org first, then hit this same confirmation on their way back into the flow. Once a user has joined, they're never prompted again for that org.
3. **Not a member, and the org is private (invite-only) or the reference doesn't resolve**: the pin is silently ignored, no error UX, no interstitial, login proceeds with no `org`/`groups` claim for that org. Placement into a private org still only happens via invite acceptance or domain auto-join, unaffected by this parameter.

For a client with one org selected, the pin affects the user's active org and the join prompt but not the claims. To get `groups` from another org, ask the operator to select that org for your client.

**Branding.** The sign-in, sign-up, recovery and verification pages of the request wear the theme and logo of the org you name, if its owner turned branding on, whether or not the user is a member. An internal org with branding on changes only the look for everyone who isn't a member of it. On the Hydra build the parameter has to be in the query; inside a request object it isn't read.

**When to pin, and when not to.** The pin sets the user's active org, can trigger the join interstitial, and sets the singular `org` claim of a client with all orgs selected. It does **not** narrow the plural `orgs` claim, which always carries the user's full membership list. So the pin is the right tool for a **single-tenant** app, or an app deployed once per tenant, where every login should be scoped to one org and new users funneled into it. It is the **wrong** tool for a **multi-tenant** app that reads the full `orgs` list and manages org context itself (its own org switcher, per-workspace routing, and so on): there the pin does nothing useful for the app (the app derives memberships from the full `orgs` claim and picks the active org its own way), and it actively adds friction, since every user who is not already a member of the pinned org sees a one-time "Join `<Org>`?" prompt on login, and if they accept, they are moved out of their Default org. Such apps should omit `organization_id` and consume the `orgs` list. If you build a client library or SDK that sets this parameter, default it to unset and document it as a single-tenant knob.

Example auth URL:

```
https://hydra.example.com/oauth2/auth?\
  client_id=acme-app\
  &response_type=code\
  &scope=openid%20email%20org\
  &redirect_uri=https://app.example.com/callback\
  &organization_id=acme\
  &state=...
```

For a client with Acme or all orgs selected, the resulting `id_token` carries:

```json
{
  "iss": "https://hydra.example.com/",
  "sub": "01234567-...",
  "email": "alice@acme.example.com",
  "org": {
    "id": "acme",
    "slug": "acme",
    "role": "owner",
    "name": "Acme Co"
  }
}
```

Apps that need the full picker (e.g. "switch tenant" dropdown) request `org orgs` together.

#### Group-based roles (`groups` scope)

Apps that derive roles from group membership (Parseable, Grafana, Argo CD, Kubernetes) request `groups`. Forseti emits a flat array of the user's team slugs in the org selected for the client:

```json
{
  "groups": ["platform", "sre"]
}
```

Create the teams in that org (Organizations, then Teams) and a matching role per slug in the downstream app. Bare slugs always come from the one org the operator selected, so a team of the same name in another org gives nobody a role. An app that serves several orgs needs all orgs selected and role mappings on the full `org-slug/team-slug` value (see [above](#which-org-the-org-and-groups-claims-come-from)). Group changes propagate on the user's next sign-in or app authorization; they are not refreshed mid-session via the refresh-token grant.

### Custom scopes

Operators can register additional scopes when creating the client. Use them for app-specific permission grants (e.g. `formshive:forms:read`, `formshive:mcp:write`).

Custom scope semantics are opaque to Hydra and Forseti — they appear in the issued access token's `scope` claim, and your resource server is responsible for enforcing them. Document the meaning of each custom scope on your side; the consent screen shows them with whatever description the operator configured under `[oauth.scope_descriptions]` in Forseti config (see [operator-guide.md](./operator-guide-configuration.md#oauthscope_descriptions)).

## Further reading

- [`../README.md`](https://github.com/franzos/forseti/blob/master/README.md) — project overview, includes the original Logout integration summary
- [`operator-guide.md`](./operator-guide.md) — operator-side configuration
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
- [OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)
- [OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)
- [RFC 6749 — OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749)
- [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636) (for public clients)
- [Ory Hydra client docs](https://www.ory.sh/docs/hydra)
