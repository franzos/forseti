# Built-in OAuth server

For operators running a build with the built-in OAuth server (`oauth-native`), which needs no Hydra. It covers what differs from the Hydra build: building it, its required settings, the issuer and endpoints, the signing key, clients, CIMD, device sign-in, logout, tokens, what it doesn't serve, and its background cleanup. Everything the builds share is in the [operator guide](./operator-guide.md); the identity side is in [Kratos identity backend](./operator-guide-kratos.md) or [Native identity backend](./operator-guide-native.md), depending on which one you build with.

The built-in server is an OAuth 2.0 and OpenID Connect authorization server inside Forseti. Clients, consent grants, login sessions, codes, refresh tokens and signing keys live in Forseti's own database, and the login and consent pages are the same `/oauth/login` and `/oauth/consent` handlers the Hydra build uses. Built together with the native identity backend, an install is one binary and one database. It's for fresh installs: there is no import of Hydra clients, consents or tokens.

## Getting it

The Forseti standalone release artifacts carry the built-in OAuth server together with the native identity backend; the [Standalone quickstart](./standalone.md) installs one and takes it to a first sign-in. Kratos with the built-in server (`identity-ory,oauth-native`) is built from source, and so is standalone if you'd rather build it yourself:

```bash
cargo build --release --locked --no-default-features --features identity-native,oauth-native
make check-matrix         # clippy on all four backend combinations
make run-native-oauth     # debug run with both native backends against config.toml
```

Every build names one identity feature and one OAuth feature. The four valid builds are `identity-ory,oauth-ory` (the default), `identity-native,oauth-ory`, `identity-ory,oauth-native` and `identity-native,oauth-native`. `--all-features` does not build, and neither does a build that names only one axis: `--no-default-features --features identity-native` stops with a compile error that lists the four combinations.

With `identity-ory,oauth-native` Kratos stays: `[kratos]` and `[audit].webhook_token` are read as on the default build, and only Hydra drops out.

## What it serves and what it leaves out

Served:

- The authorization code flow (`response_type=code`), with `response_mode` `query` or `form_post`.
- PKCE with `S256` only. Public clients (`token_endpoint_auth_method: none`) must send a `code_challenge`; confidential clients may.
- The `authorization_code`, `refresh_token` and device code (`urn:ietf:params:oauth:grant-type:device_code`, RFC 8628) grants at the token endpoint, with client authentication `none`, `client_secret_basic`, `client_secret_post` or `private_key_jwt`.
- The `client_credentials` grant (RFC 6749 section 4.4) for confidential clients that register it: an access token for the client itself, no refresh token and no ID token (see [Clients](#clients) and [Tokens and lifetimes](#tokens-and-lifetimes)).
- The JWT bearer grant (`urn:ietf:params:oauth:grant-type:jwt-bearer`, RFC 7523 section 2.1) for confidential clients that register it: an assertion signed by a trusted issuer is exchanged for an access token for the assertion's `sub` (see [Trusted issuers and the JWT bearer grant](#trusted-issuers-and-the-jwt-bearer-grant)).
- `prompt` values `none`, `login`, `consent` and `create`; any other value, `select_account` included, is `invalid_request`. While `[identity].registration_enabled` is `false` on the native identity build, discovery leaves `create` out of `prompt_values_supported` and `prompt=create` is `invalid_request`. `max_age`, `acr_values=aal2`, `login_hint`, `ui_locales` and `idp_hint` reach the login handler as on the Hydra build.
- `id_token_hint` at the authorization endpoint: an ID token this server signed for the requesting client (signature, `typ`, issuer and a single `aud` equal to the `client_id` checked; `exp` not), else `invalid_request`. When the user who signs in, or whose remembered login answers the request, isn't the hint's `sub`, the client gets `login_required`. A remembered login of a user other than the hint's `sub`, in a browser that isn't signed in as that user, doesn't answer the request: it starts over, so the hint's user can sign in, except with `prompt=none`, which gets `login_required` (see [Endpoints and issuer](#endpoints-and-issuer)).
- The `claims` request parameter (OIDC Core section 5.5), which asks for single claims by name (see [The `claims` parameter](#the-claims-parameter)).
- `auth_time` in the ID token is when the user's sign-in session authenticated, as the login handler reads it for `max_age`, never later than the login accept. A remembered login keeps the time of the login that started it.
- A request without `redirect_uri` when it has no `openid` scope and the client registers exactly one redirect URI (RFC 6749 3.1.2.3): that URI is used, and the token request must then omit `redirect_uri` too. With `openid`, or with zero or several registered URIs, a missing `redirect_uri` ends on the error page.
- RFC 8707 `resource=` and Hydra's `audience=`, both read and both repeatable. At the authorization endpoint a requested `audience` must be on the client's registered `audience`, as on Hydra: `audience=` works only for a value already registered on the client and never adds one. A `resource` is granted or not by consent, through the resource registry, as on the Hydra build, so `resource=` (RFC 8707 section 2) is the parameter that carries a registry resource. At the token endpoint the `client_credentials` and JWT bearer grants read `resource` and `audience` alike, each value one of the client's registered `audience`; the other grants read `resource` only.
- `iss` on every authorization response, success or error (RFC 9207).
- Request objects (OIDC Core section 6): `request` by value and `request_uri` by reference, signed RS256 or ES256 with the client's registered keys (see [Request objects](#request-objects)).
- Userinfo, discovery and the JWKS.
- CIMD: a URL-shaped `client_id` at the authorization endpoint (see [CIMD](#cimd)).
- Device authorization at `/oauth2/device/auth`, for any client registered with the device code grant, and for Linux device sign-in through PAM (see [Linux device sign-in](#linux-device-sign-in)).
- Token revocation (RFC 7009) and, on the internal listener, introspection (RFC 7662).
- RP-initiated logout, back-channel logout and front-channel logout (see [Logout](#logout)).
- Signing key rotation with `forseti rotate-oauth-key`, retired key removal with `forseti remove-oauth-key`, and `cookie_secret` rotation with `forseti reseal` (see [`cookie_secret` and the signing key](#cookie_secret-and-the-signing-key)).

Not served, so these answer an error or have no route:

- The `/hydra` front proxy and the path-insertion discovery routes (`/.well-known/oauth-authorization-server/hydra`).
- Unsigned and encrypted request objects, request objects signed RS384, ES384 or PS256/PS384/PS512, implicit and hybrid flows, and dynamic client registration.
- `response_mode=fragment`.
- `prompt=registration`; it is `invalid_request`, and `prompt=create` asks for sign-up.
- `POST /credentials` (Hydra's verifiable credentials endpoint).
- The `rat` claim in the ID token.
- Pairwise subjects. `sub` is the identity id for every client.
- Opaque access tokens. Access tokens are always JWTs; Hydra's `strategies.access_token` has no counterpart, and a client's `access_token_strategy` is stored and not read.
- Hydra's token and refresh hooks (`oauth2.token_hook`, `oauth2.refresh_token_hook`).
- Hydra's admin REST API. Clients are managed on the admin pages, and introspection is on the internal listener.
- Signed UserInfo. `/userinfo` always answers JSON, and a client's `userinfo_signed_response_alg` is stored and not read.
- For operators: signing keys held in an HSM (the keys are sealed in the database), importing a signing key or keeping other key sets (Forseti generates its keys), and deleting a client's tokens without deleting the client.

Discovery advertises only what is served: `revocation_endpoint` with `revocation_endpoint_auth_methods_supported` (the token endpoint's methods), `device_authorization_endpoint`, `grant_types_supported` with `authorization_code`, `refresh_token`, the device code grant, `client_credentials` and `urn:ietf:params:oauth:grant-type:jwt-bearer`, `end_session_endpoint`, `backchannel_logout_supported`, `backchannel_logout_session_supported`, `frontchannel_logout_supported` and `frontchannel_logout_session_supported` (all `true`), `claims_parameter_supported`, `request_parameter_supported`, `request_uri_parameter_supported` and `require_request_uri_registration` (all `true`) with `request_object_signing_alg_values_supported: ["RS256", "ES256"]`, and `client_id_metadata_document_supported: true`. There is no `introspection_endpoint` and no `registration_endpoint`.

## Configuration

`[hydra]` is not read. Two settings carry more weight than on the Hydra build, and Forseti refuses to boot without them:

- `[self].url` is the issuer. It must be an `http` or `https` origin with no path, query, fragment or userinfo (`https://accounts.example.com`, a trailing slash is fine); anything else is a boot error. Changing it later changes `iss` in every token and every endpoint in discovery, so treat it as fixed once clients are registered.
- `[security].cookie_secret` is key material (below).

`[oauth].login_session_remember_for` keeps its meaning: how long a sign-in at the authorization server is remembered, in seconds, default `86400`. The built-in server caps it at 30 days, and `0` or a negative value means those 30 days.

`[oauth].access_token_ttl_secs`, `id_token_ttl_secs`, `refresh_token_ttl_secs` and `refresh_token_max_age_secs` set the token lifetimes (see [Tokens and lifetimes](#tokens-and-lifetimes)). `[oauth].jwt_bearer_assertion_max_age_secs` bounds the `exp` of JWT bearer grant assertions (see [Trusted issuers and the JWT bearer grant](#trusted-issuers-and-the-jwt-bearer-grant)).

`[posix].hydra_issuer` only logs a warning at boot: it has no meaning where the issuer is `[self].url`, and device sign-in checks the ID token against `[self].url` whatever it says. `[posix].pam_client_id` and `pam_client_secret` work as on the Hydra build.

`[oauth.cimd]` works as on the Hydra build (see [CIMD](#cimd)). Its `allow_private_targets` also governs back-channel logout delivery (see [Logout](#logout)).

## Endpoints and issuer

The endpoints keep Hydra's paths, so a client that hardcoded them only needs the new origin. All of them are on `[self].url`, at the root of Forseti's host.

| Path | What |
|---|---|
| `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server` | Discovery, the same document at both paths, `Access-Control-Allow-Origin: *` |
| `/.well-known/jwks.json` | Public signing keys, active, pending and retired, `Cache-Control: public, max-age=300` |
| `/oauth2/authorize` (advertised), `/oauth2/auth` | Authorization endpoint, GET or POST |
| `/oauth2/auth/resume/{flow_id}?verifier=...` | Where the login and consent handlers hand the browser back; not for clients |
| `/oauth2/token` | Token endpoint |
| `/oauth2/device/auth` | Device authorization, POST |
| `/oauth2/revoke` | Token revocation, POST |
| `/oauth2/sessions/logout` | RP-initiated logout, GET or POST |
| `/userinfo` | Userinfo, GET or POST; `sub` and the grant's consent-time claims that the access token's `scope` releases, plus the `userinfo` claims of a `claims` request the user granted; without an access token, `401` with a bare `WWW-Authenticate: Bearer` and no body (RFC 6750 section 3.1) |

Introspection, `POST /oauth2/introspect`, is on the internal listener (`[internal].bind`), not on `[self].url`, and discovery doesn't advertise it (see [Introspection](#introspection)).

`/oauth2/token`, `/oauth2/device/auth`, `/oauth2/revoke` and `/userinfo` accept cross-origin requests from any origin, as discovery and the JWKS do. Every response, errors and `429` included, carries `Access-Control-Allow-Origin: *` and no `Access-Control-Allow-Credentials`. A preflight (`OPTIONS`) allows `GET` and `POST` with the `Authorization` and `Content-Type` headers; it is answered before the rate limit and doesn't count against it. None of these endpoints reads a cookie. A client's `allowed_cors_origins` is stored and not used. Introspection sends no CORS headers.

Every pending authorization request gets its own binding cookie, `forseti_flow`, with `Path=/oauth2/auth/resume/{flow_id}` and `Max-Age` 1800 (the 30 minutes a request has). Its signed value names the browser through `__Host-forseti_browser` (`forseti_browser` when `[self].url` is http), a random value with `Path=/` and `Max-Age` 2592000 (30 days) that the authorization endpoint, or confirming a device code on `/oauth/device`, sets when the browser has no valid one and nothing clears. The resume step accepts the request only from a browser that holds both cookies, with a binding made for its `forseti_browser` value, and the final response clears the binding. A rejected request from the authorization endpoint is the exception: any browser at the resume URL gets the client's error redirect (`error`, `state` and `iss`, never a code or a `forseti_op` cookie), once. A sibling subdomain can't set a `__Host-` cookie, so a binding planted from one doesn't match the browser. A device sign-in request is bound to the browser that confirmed its code (see [Linux device sign-in](#linux-device-sign-in)).

A remembered sign-in is the `__Host-forseti_op` cookie with `Path=/` (`forseti_op` with `Path=/oauth2` when `[self].url` is http), `HttpOnly`, `SameSite=Lax`, read by the authorization and logout endpoints. Its signature covers the name and path, so over https a `forseti_op` cookie is ignored: remembered sign-ins set under that name are lost once on upgrade, and those users sign in again. The old cookie isn't cleared; it expires on its own. A remembered sign-in of a user whose identity session is still live, in a browser that isn't signed in as that user, isn't used or ended: the request starts over with `prompt=login`, so the browser's user signs in again. With `prompt=none`, or an `id_token_hint` that names the remembered user, the client gets `login_required` instead. A hint that names anyone else starts the request over too, and the client gets `login_required` unless the hint's user is the one who signs in.

Discovery lists `idp_hints_supported` from the identity backend's providers, as on the Hydra build.

## `cookie_secret` and the signing key

`[security].cookie_secret` is required on every build with a native backend. On this build there is one active signing key per algorithm: RS256 (RSA 3072) and ES256 (P-256). Each `kid` is the RFC 7638 thumbprint of the key's public JWK. A key missing for an algorithm is generated at boot and stored in `oauth_signing_keys`, its private half sealed under a key derived from the secret, so an install that has only its RSA key gains an ES256 key on its first boot and keeps the RSA one. The secret also signs the `forseti_op`, `forseti_flow` and `forseti_browser` cookies.

Access tokens are always RS256 (RFC 9068 section 2.1). A client's `id_token_signed_response_alg` picks the algorithm of its ID tokens and back-channel logout tokens. It is `RS256` or `ES256`; unset is RS256, and any other value is refused when the client is saved. Discovery lists `["RS256", "ES256"]` in `id_token_signing_alg_values_supported`. A token verifies only under the stored key its `kid` names and only when its header `alg` is that key's algorithm.

A stored key that doesn't open under the current secret is a hard boot error:

```
the sealed OAuth signing key <kid> does not open under the current [security].cookie_secret; restore the cookie secret it was sealed with
```

Forseti never generates a replacement over a key it can't open. Losing the secret, or replacing it without the rotation below, means one of two things:

- restore the secret the key was sealed with, or
- delete the rows in `oauth_signing_keys`, after which the next boot generates new keys. That changes the JWKS and makes every token issued so far fail verification, and with the native identity backend the secret change also costs everything listed under [`cookie_secret` is key material](./operator-guide-native.md#cookie_secret-is-key-material).

Back the secret up with the database.

`cookie_secret` takes a list: the first entry seals and signs, every entry opens and verifies. To replace `old` with `new`:

1. Set `cookie_secret = ["<old>", "<new>"]` on every instance and restart it, so every instance can verify `new`.
2. Set `cookie_secret = ["<new>", "<old>"]` on every instance and restart it, so every instance seals and signs under `new`.
3. Run `forseti reseal` with the same config. It rewrites every row of `oauth_signing_keys`, retired keys included, under `new`; the keys and their `kid`s stay the same, so the JWKS and issued tokens are unaffected. With the native identity backend it also rewrites the stored TOTP secrets and queued mail, and MAC-stored backup code sets need regenerating before step 4; hashed sets are unaffected.
4. Set `cookie_secret = ["<new>"]` on every instance and restart it.

The output, exit codes and concurrency of `reseal` are described under [Rotating the secret](./operator-guide-native.md#rotating-the-secret), with what step 4 ends on the identity side. Dropping `old` before `reseal` has rewritten every key row stops boot with the error above. On this build step 4 also ends signed cookies made under `old` and not set since: the server no longer recognises the browser's OP login session (`forseti_op`) and starts a new one at the next authorization request, so a `prompt=none` request answers `login_required` once and an RP-initiated logout without `id_token_hint` finds no session to end; an authorization request started before step 2 and finished after step 4 (`forseti_flow`) fails once. A resource-claim link in flight at step 2 fails once too, because its PKCE pair is derived from the first entry.

`forseti rotate-oauth-key [--alg RS256|ES256]` stores a new key of that algorithm, RS256 by default, as pending; the other algorithm's key stays. A pending key is published in the JWKS at once and signs from its activation time, 364 seconds after the rotation; the active key signs until then. It prints `rotate-oauth-key: <alg> published <kid>; it starts signing at <time>, <kid> signs until then` and a line saying the first maintenance run after that retires the old key, and exits 0; on failure it prints the reason to stderr and exits 1. It refuses when a stored key doesn't open under the current secret, when an algorithm has no active key, when a key of that algorithm is still pending (the message names its `kid` and activation time), and when another rotation changed the keys first; nothing changes then. First boot generates active keys, never pending ones.

`forseti remove-oauth-key <kid>` deletes a retired key. It prints `remove-oauth-key: removed "<kid>"` and a line saying running instances drop it at their next key reload, within an hour, and exits 0; on failure it prints the reason to stderr and exits 1. It refuses an active key (rotate it first), a pending key and a `kid` that isn't stored; nothing changes then.

Every new RSA key is RSA 3072. A key generated as RSA 2048 keeps signing and verifying until it is rotated, so an existing deployment should run `forseti rotate-oauth-key` once; `/.well-known/jwks.json` then keeps publishing the 2048-bit key beside the new one until the maintenance run deletes it, `[oauth].refresh_token_max_age_secs` plus a day after its retirement (91 days by default).

Rotation is not revocation. Retired keys stay published in the JWKS and keep verifying the tokens they signed for `[oauth].refresh_token_max_age_secs` plus a day after their retirement (91 days by default), so an ID token a client keeps for its whole session still works as `id_token_hint` at logout; then the maintenance run deletes them. To remove a leaked key sooner, rotate, wait until the maintenance run has retired it (its first run after the activation time; a restart runs it a minute after boot), then run `forseti remove-oauth-key <kid>` with the retired `kid`, then restart every instance; an instance that isn't restarted keeps publishing the key and verifying tokens signed by it until its next reload. Tokens signed by a removed key stop verifying. A logout request whose `id_token_hint` was signed by a deleted key is refused as an invalid hint.

Running instances pick up a rotation without a restart. Each compares the stored key list with the loaded one every minute and on a JWKS request, at most once per 2 seconds, and reloads the keys when they differ; it also reloads hourly and on a token whose `kid` it doesn't know, at most once per 2 seconds. A pending key signs on every instance that has loaded it from its activation time on, by the instance's clock and without a database write. The 364 seconds are the JWKS `max-age` (300), the 4 seconds an instance's JWKS can lag the database (two reload intervals), and 60 seconds for clock differences between instances and the time the rotation takes to commit, so no relying party that respects the `max-age` sees a token from a key it can't have fetched. An instance that couldn't reload by then (its database unreachable) keeps signing with the old key, which stays published. The first maintenance run after the activation time marks the pending key active and the old key retired, in one transaction; the old key's retirement, and its grace below, starts then.

The JWKS answers `Cache-Control: public, max-age=300` and sits behind a per-IP limit (`[oauth].token_rate_per_*`, default 300 per minute, 3000 per hour), so relying parties should cache it and refetch on an unknown `kid`. Each instance serves the same body until its next check of the stored key list. Hydra sends `no-store` on its JWKS; no spec requires that, and OIDC Core section 10.1.1 has relying parties refetch on an unknown `kid`, which a cached JWKS may answer, hence the delay before a new key signs.

## Clients

Clients are managed on the same admin pages (`/admin/clients`), with the same app templates. The store follows Hydra's client shape, with these rules:

- **Redirect URIs match exactly**, byte for byte. The one exception is `http` on `localhost`, `127.0.0.1` or `[::1]`, where the port is ignored (RFC 8252), so a native app can pick a port per login. URIs with a fragment, userinfo or a `javascript`, `data`, `vbscript`, `file` or `blob` scheme are refused at registration.
- **`http` redirect URIs** are accepted on `localhost`, `127.0.0.1` and `[::1]` only (RFC 9700 section 2.6); any other `http` host passes only with `[oauth.cimd].allow_private_targets`, the development hatch. The rule applies when a client is saved: a stored client keeps working and is refused at its next save. Post-logout redirect URIs follow the same rule.
- **Auth method**: `none`, `client_secret_basic` (the default when none is set), `client_secret_post` or `private_key_jwt`. A client authenticates with exactly its registered method. A `none` or `private_key_jwt` client has no secret: one given on create or update is dropped, switching a client to either method deletes its stored secret, and a secret rotated onto such a client is shown but never accepted. `private_key_jwt` counts as confidential everywhere `none` counts as public.
- **Client keys** (`jwks`, `jwks_uri`): a client may register one of the two, never both (RFC 7591 section 2), and a `private_key_jwt` client must register one, in the admin form's key fields or in the client JSON. An inline `jwks` holds public signing keys only, RSA of at least 2048 bits or EC P-256, each with `use` absent or `sig` and `alg` absent or matching its type (`RS256` for RSA, `ES256` for EC), at most 64 KiB in total, and no two keys of one type with the same `kid` or both without one; a set that holds a private or symmetric key is refused with a message saying so, and nothing of it is stored. A `jwks_uri` must be an `https` URI on a public address; `http`, loopback and private addresses pass only with `[oauth.cimd].allow_private_targets`, the development hatch, and a stored URI of that kind is not fetched once the hatch is closed. Keys on a client with another method are checked the same way.
- **`jwks_uri` fetches** go through the guarded outbound client CIMD uses: the address is re-checked at connect time, redirects aren't followed, the timeout is 5 seconds and the body is capped at 64 KiB. Forseti fetches only the URI registered on the client an assertion or request object names: at the token endpoint only for a `private_key_jwt` client, at the authorization endpoint for any client with a `jwks_uri` that sends a request object. Each instance caches a fetched set in memory for 5 minutes, per client id and URI, so a changed URI or a switch to inline keys applies to the next request, while a key the client drops from its set keeps verifying for up to 5 minutes on every instance that cached it. Each client and URI gets one fetch attempt per 30 seconds, whether it comes from a cache miss or from an assertion or request object whose `kid` isn't in the cached set, and whether it succeeds or fails; inside those 30 seconds a miss or an unknown `kid` is refused without a fetch. A failed refetch leaves the cached set in place until its 5 minutes are up, so an unreachable JWKS host doesn't lock the client out early. The cache holds at most 8 MiB of key material per instance.
- **Assertions** (RFC 7523 section 2.2) are accepted at the token, revocation, device authorization and introspection endpoints, behind the same per-IP limits. An assertion is at most 8 KiB, signed RS256 or ES256, with `iss` and `sub` equal to the client id, the issuer as the only `aud` value (a string, or an array holding only the issuer; RFC 10070 section 4), an `exp` at most 5 minutes ahead and a `jti`; 60 seconds of clock skew apply. An assertion whose `aud` is the token endpoint URL, or names it next to the issuer, is refused: a client that follows OIDC Core section 9 and sends the token endpoint URL has to send the issuer instead. Each `jti` is recorded in `oauth_assertion_jtis` once the signature and claims pass, so a forged assertion can't use one up, and a second use of it is refused; the maintenance run deletes a row once the assertion's `exp` plus 61 seconds has passed, after the last instant the assertion could be accepted. Every failure, a `client_id` naming another client than the assertion included, answers `401 invalid_client` without detail (RFC 7521 section 4.2.1); the reason and the client id the assertion names are logged at warn level without the assertion.
- **`request_uris`** lists the URIs the client may send as `request_uri`: at most 20, distinct, each at most 512 bytes, under the `jwks_uri` rule (`https` on a public address, no fragment; `http`, loopback and private addresses only with `[oauth.cimd].allow_private_targets`). A client may register them without keys; a request object is then refused until it registers `jwks` or `jwks_uri`. **`request_object_signing_alg`** is `RS256`, `ES256` or unset; when set, request objects must use it. The admin form has a field for `request_uris`, one per line.
- **Secrets** are generated unless one is given, and shown once, on create and on rotate. There is no way to read one back. A generated secret is stored as its SHA-256 digest (`sha256$<hex>`); a secret given on create or update is stored as an Argon2id hash. `posix-init-client` gives the one in `[posix].pam_client_secret` when it is set, stored as Argon2id, and otherwise lets the store generate one, stored as SHA-256 and shown once. A stored value without the `sha256$` prefix is checked as Argon2id. Neither form depends on `cookie_secret`, so rotating it leaves client secrets valid.
- **Grant types** must be within `authorization_code`, `refresh_token`, `client_credentials`, `urn:ietf:params:oauth:grant-type:device_code` and `urn:ietf:params:oauth:grant-type:jwt-bearer`; an empty list means `authorization_code` only. A client needs `refresh_token` in its grant types to get refresh tokens.
- **`scope`** bounds what an authorization request may ask for, compared exactly, and a grant holding a scope the client no longer lists can't be refreshed until it is back (see [Tokens and lifetimes](#tokens-and-lifetimes)).
- **`client_credentials` and the JWT bearer grant** need a confidential client: a client with auth method `none` that lists either is refused, and so is switching a client that lists either to `none`. The admin UI's machine-to-machine preset creates such a client: `client_credentials` only, no response types, no redirect URIs, `client_secret_post`. A client with only these grants gets the error page at the authorization endpoint. CIMD clients hold `authorization_code` and `refresh_token` at most, so neither grant is open to them.
- **The admin form** has a checkbox for each of the five grant types. Saving it keeps a grant the client holds that the form has no checkbox for.
- **Response types** must be within `code` and `id_token`; the authorization endpoint still requires `code`.
- **`client_uri`, `logo_uri` and `backchannel_logout_uri`** must be absolute `http` or `https` URIs without whitespace, fragment or userinfo, or empty.
- **`backchannel_logout_uri`** must also pass the check delivery uses: `https` on a public address, no fragment; `http`, loopback and private addresses only with `[oauth.cimd].allow_private_targets`. A client with a URI that would never get a logout token is refused at save.
- **An `http` `backchannel_logout_uri`** needs a confidential client (Back-Channel Logout 1.0 section 2.2): a client with auth method `none` and such a URI is refused, and so is switching a client that has one to `none`.
- **`frontchannel_logout_uri`** is empty, or an `https` URI, or `http` on `localhost`, `127.0.0.1` or `[::1]`, without whitespace, fragment or userinfo, whose scheme, host and port are those of one of the client's redirect URIs (Front-Channel Logout 1.0 section 2). It may carry a query.
- **`id_token_signed_response_alg`** must be `RS256`, `ES256` or unset (RS256), and sets the algorithm of the client's ID and logout tokens; access tokens stay RS256 (see [the signing key](#cookie_secret-and-the-signing-key)). The admin form offers both as a select. CIMD clients don't read the field from their document and stay RS256.
- A client stored with values outside these rules can't be saved in the admin form until its lists are fixed.
- Deleting a client deletes its pending requests, grants, codes and refresh tokens, and its `client_credentials` and JWT bearer access tokens introspect inactive from then on, also after a client is registered again under the same id.

Consent is skipped when the newest remembered grant of the user to the client covers the requested scopes and audiences (a URI matches with or without a trailing slash) and the request doesn't carry `prompt=consent`. A `claims` request is covered when each name it asks for is released by a scope of that grant or was granted by name on it. A consent skipped this way, or by `skip_consent`, grants every name the request asks for. For a public client the earlier grant only counts when the redirect URI is `https` or loopback `http`. `skip_consent` on the client works as on the Hydra build, with one difference: a grant made without the consent screen because of `skip_consent` never counts as an earlier grant, so after `skip_consent` is turned off users see the consent screen.

## The `claims` parameter

The authorization endpoint reads `claims` (OIDC Core section 5.5) as a JSON object, in the query or in a request object. A value that isn't a JSON object is `invalid_request`, or `invalid_request_object` inside a request object. Of the object:

- Only the `userinfo` and `id_token` members are read, and in them only the names in `claims_supported` that a scope releases, plus `sub` and `acr` under `id_token`. Every other member and name, language-tagged names included, is ignored without an error.
- A name whose covering scope isn't on the client's `scope` is dropped, so `claims` never asks for more than the client may ask for by scope.
- A requested claim is released as its covering scope releases it, but alone: `{"userinfo":{"name":null}}` with `scope=openid` releases `name` and not the rest of `profile`. A claim whose covering scope is also requested goes with that scope.
- `essential` changes nothing about what is released. A claim the identity doesn't hold, or the user doesn't grant, is left out, never an error.
- `value` and `values` leave out a requested claim whose value doesn't match them; with both, it has to match both. A claim a granted scope releases is released whatever they say. A `value` or `values` nested more than 4 levels deep makes the claim not understood, and it is dropped.
- `id_token` claims go into the ID token snapshot taken at consent, so refreshed ID tokens carry them too. `userinfo` claims are stored on the grant and returned by `/userinfo` whatever the access token's scope, so a refresh that narrows the scope keeps them.
- `id_token.sub` with a `value` or `values` that isn't the signed-in user ends in `login_required`, as a mismatching `id_token_hint` does.
- An essential `id_token.acr` with `value` or `values` replaces `acr_values` and steps up as `acr_values=aal2` does; when the session's level meets none of the values (`aal1` is met by an `aal2` session), the client gets `access_denied`. A voluntary one is added to `acr_values`.
- A request for `email` goes through the email verification step, and one for a profile claim through the username step, as the scope would.

The consent screen shows the covering scope's row with the requested claim names under it, ticked; unticking the row grants none of them. The names the user granted are recorded on the grant. Device sign-in requests carry no `claims`.

## Request objects

The authorization endpoint accepts a signed request object (OIDC Core section 6) in `request`, or a `request_uri` naming one. Both in one request is `invalid_request`. Processing, in order:

- `client_id` in the query selects the client; an unknown one ends on the error page and nothing is fetched.
- Before anything is fetched or verified, the query must be answerable: a `redirect_uri` in it that is malformed or unregistered ends on the error page, and a client without the authorization code grant gets `unauthorized_client`. A missing `redirect_uri` is left for the object to supply.
- A request object is at most 8 KiB, by value or fetched. A `request_uri` must equal one of the client's registered `request_uris` byte for byte, or it is refused without a fetch. It is fetched through the guarded outbound client `jwks_uri` uses: the address is checked again at fetch time (a stored loopback or private URI isn't fetched once the hatch is closed), redirects aren't followed, the timeout is 5 seconds, at most 16 KiB of body is read, and the object left after trimming whitespace must fit the 8 KiB. Fetch attempts, failed ones included, are limited per instance to 10 per minute per client and client address (an IPv6 address counts as its /64) and 600 per minute per client; past either a `request_uri` is refused without a fetch, and so is a request without a client address. Nothing fetched is cached.
- The object must be a JWS signed RS256 or ES256 with the client's `jwks` or `jwks_uri` keys, fetched and cached as for client assertions. `none`, HMAC, a JWE and a header with `enc` are refused; `typ` may be absent, `JWT`, `oauth-authz-req+jwt` or `application/oauth-authz-req+jwt`; the last two make it a JAR object (RFC 9101). A client without keys can't use request objects, and neither can a CIMD client, which never has keys or `request_uris`. The server's own keys and trusted-issuer keys are never tried.
- A JAR object must carry `client_id` equal to the query's, and `response_type`. An object that isn't JAR may omit both (OIDC Core 6.1); the query must carry both itself, and each one the object carries must equal the query's. `iss`, if present, is the client id; `aud`, if present, holds the issuer; `exp` and `nbf`, if present, are checked with 60 seconds of skew. The object may not carry `request` or `request_uri`. `jti` isn't recorded.
- The object's authorization parameters replace the query's, one by one: `redirect_uri`, `scope`, `state`, `nonce`, `prompt`, `max_age`, `login_hint`, `id_token_hint`, `acr_values`, `ui_locales`, `display`, `code_challenge`, `code_challenge_method`, `response_mode`, `resource`, `audience`, `idp_hint`, `organization_id` and `claims`, which is a JSON object there. Other claims are ignored. A value of the wrong JSON type is refused. For an object that isn't JAR (OIDC Core 6.1), `openid` must be in the query's `scope` exactly when it is in the object's, and a query parameter the object doesn't carry is used as sent, so the signature covers only what the object carries. A JAR object (RFC 9101 section 6.3) takes nothing from the query but `client_id`: every other query parameter, `response_type` included, is ignored, and a parameter the object doesn't carry is absent.
- The merged request is then validated like any other. Login, consent and re-authentication read its `prompt`, `max_age` and `id_token_hint` from the stored request; its `request_url`, which they read for the other parameters, holds the merged parameters without `request` and `request_uri`.

A failure before the merge answers `invalid_request_object`, or `invalid_request_uri` when the `request_uri` isn't registered, can't be fetched or holds an object over 8 KiB (OIDC Core 3.1.2.6: it "returns an error or contains invalid data"), or `invalid_request` for the two cases above, at the redirect URI the query alone names, with the query's `state`, or on the error page when the query names none that validates. A failed fetch or signature gets a generic description, a failed claim check after the signature verifies a specific one; the reason is logged at info level. A request without an object is still accepted from every client, including one with keys, so a request object proves what it carries, not that the client sent every request.

## Trusted issuers and the JWT bearer grant

The JWT bearer grant lets a client exchange an assertion signed by another party, a trusted issuer, for an access token (RFC 7523 section 2.1). Typical uses are a workload identity system or a partner IdP that vouches for a service account. Admins manage the issuers at `/admin/trusted-issuers`, on this build only; the page is Forseti-tier, so org owners on `?org=` don't reach it. Each row holds:

- **Issuer**: compared exactly with the assertion's `iss`. Forseti's own issuer is refused, with or without a trailing slash: trusting the server's key there would let its own access tokens, whose `aud` is the issuer when nothing else was granted, pass as grant assertions.
- **Subject** or **any subject**: the assertion's `sub` must equal the subject, or, on an any-subject row, may be anything. Exactly one of the two.
- **Public key**: one JWK with a `kid`, RSA of at least 2048 bits or EC P-256, `use` absent or `sig`, `alg` absent or matching its type, public members only. The `kid`, at most 256 bytes without control characters, is taken from the JWK and selects the row: an issuer may have several rows, one per subject and key, and an assertion header without `kid` is refused.
- **Allowed scope**: one or more space-separated scope tokens; `openid`, `offline` and `offline_access` aren't allowed.
- **Expiry**: 1 to 365 days from when the row is added. An expired row is refused and stays on the page, marked expired, until deleted.

A row trusts its key to speak for its subject. An any-subject row lets that key mint tokens for any `sub` it likes, within the row's scope, through every client that holds the grant. The token's `sub` is the assertion's `sub` as sent: Forseti doesn't look it up as an identity and adds no identity claims, so a resource server that reads `sub` as a Forseti identity id would accept the issuer's word for any identity. Add any-subject rows only for issuers whose subjects aren't Forseti users, or whose key you'd trust with every account.

These tokens belong to no consent grant and no Forseti session. A password change, account deletion or session revocation doesn't end them. They end at their `exp`, which is at most 24 hours ahead and never after the row's expiry, or at introspection once the row or the client is deleted. Adding and deleting rows are audited at critical severity as `admin.trusted_issuer.added` and `admin.trusted_issuer.deleted`, with the row id, issuer, subject, `any_subject`, `kid`, scope and expiry, never the key. When the admin who added a row is deleted, the row's `created_by` becomes empty.

**At the token endpoint** a request with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` and the assertion in `assertion` is handled in this order: client authentication as for `client_credentials` (a secret or a `private_key_jwt` client assertion; a public client gets `401 invalid_client`), the client must hold the grant (`unauthorized_client`), then the assertion. It is at most 8 KiB. The header's `kid` and the unverified `iss` and `sub` pass the checks rows get when they are added (no control characters, no spaces at either end of `iss` and `sub`, `kid` at most 256 bytes) and then select the unexpired rows for that issuer, `kid` and subject or any subject, at most two; the first whose key verifies the signature (RS256 for an RSA key, ES256 for an EC key), the exact subject before the any-subject row, is used. The server's own keys and client keys are never tried. `aud`, `exp`, `nbf`, `iat` and `jti` are then checked: the issuer or the token endpoint URL in `aud` (RFC 10070 section 4 allows either for the grant), `exp` at most `[oauth].jwt_bearer_assertion_max_age_secs` ahead (default 300, at least 60, checked at boot), 60 seconds of skew. The scope is the request's `scope` within the row's and the client's, and empty when the request sends none; `openid`, the offline scopes, a row and client that share no scope, or a request none of which is allowed, is `invalid_scope`, and `resource` and `audience` pick the audience as for `client_credentials`. The `jti` is consumed last, in `oauth_assertion_jtis` under `issuer:<iss>`, apart from client assertions, which are kept under `client:<client id>`, so a client whose id equals an issuer string doesn't share a namespace with it. Every assertion failure is `400 invalid_grant` with the same description; the reason is logged at info level without the assertion.

**The access token** is shaped like a `client_credentials` one, with the assertion's `sub`: `client_id` is the calling client, `aud` the requested audience or the issuer, `ext` is `{}`, and there is no `gid`, `sid`, `acr`, `auth_time`, ID token or refresh token. The private claim `tiid` holds the trusted-issuer row id; introspection doesn't return it, as it doesn't return `gid`. Its lifetime is the client's `jwt_bearer_grant_access_token_lifespan`, else `[oauth].access_token_ttl_secs`, at most 24 hours, cut at the row's expiry. `/userinfo` refuses it. Introspection reports it active while it verifies, is unexpired, its `jti` isn't denied, its client exists and was registered before it was issued, and its row exists and is unexpired. Revocation by the client denies its `jti`. A resource server that only checks the signature sees none of this and accepts the token until its `exp`; use introspection, or keep the lifespan short, where deleting a row has to take effect at once.

## CIMD

A URL-shaped `client_id` (`https://`, or `http://` under `[oauth.cimd].allow_private_targets`) at `/oauth2/authorize` or `/oauth2/auth` is resolved as on the Hydra build, before the request is validated: the document is fetched and checked, and the client is created or updated in `oauth_clients` with its trust row in `oauth_client_metadata`. The checks, document cache, scope ceiling, host policy, ceilings, global limit, audit events and consent display are the ones in [CIMD: zero-config client onboarding](./operator-guide.md#cimd-zero-config-client-onboarding). What differs:

- The client stores exactly the document's redirect URIs. There is no loopback literal: loopback ports are ignored when the redirect URI is matched (see [Clients](#clients)), so a new ephemeral port doesn't write to the client.
- A `client_uri` or `logo_uri` from the document that the client store refuses is dropped. A document with a redirect URI the store refuses (non-ASCII, whitespace, userinfo) is refused with a `400`.
- `[oauth.cimd].ip_rate_per_minute` and `ip_rate_per_hour` (defaults 10 and 100) limit authorization requests that name a CIMD client Forseti hasn't seen (no metadata row, or one whose registration never finished), per client IP, inside the authorization endpoint's own limit. A known client's request counts only when it's rejected, so its sign-ins are never limited here. A request that would be charged and has no client IP is refused while the limit is on. Both at `0` turn the limit off. A document that fails validation isn't cached: for a registered client it is fetched again on every request, before the `429`, so what bounds those fetches is the authorization endpoint's own limit.
- Other failures answer as on the Hydra build: a plain-text `400` naming the reason, `429` with `Retry-After`, or `503`.

Once the client is registered and the redirect URI matches, an authorization error raised before sign-in goes to the client's redirect URI with `error`, `state` and `iss` (RFC 6749 section 4.1.2.1), as Hydra does. For a self-registered client that makes the authorization endpoint a redirector to whatever URI its document lists, the risk RFC 9700 section 4.11.2 describes. `[oauth.cimd].allowed_client_hosts` is the mitigation: it limits CIMD to the client hosts you name (see [CIMD: zero-config client onboarding](./operator-guide.md#cimd-zero-config-client-onboarding)).

As on the Hydra build, the document's `backchannel_logout_uri` and `frontchannel_logout_uri` are not read, so a CIMD client gets neither a logout token nor a front-channel frame.

In an RFC 9728 document, `authorization_servers` names `[self].url`; discovery is at its root, so no path-insertion route is needed.

## Linux device sign-in

Device authorization (`POST /oauth2/device/auth`, RFC 8628) and the device code grant at the token endpoint serve any client registered with the device code grant, and the Linux PAM sign-in described in [Enabling PAM login](./operator-guide.md#enabling-pam-login-device-auth); the PAM setup is the same, `forseti posix-init-client` included. The user opens the verification page `/oauth/device`, signs in, enters or confirms the code, and approves on the consent screen. A PAM code shows the host and account it's for and only that account may approve it; any other code shows a confirm form, and its consent screen names the client and says a device is being authorized. Opening a link with `?user_code=` only shows that form. A wrong or expired code, or one already approved or denied, ends on the same error page, and `/oauth/device` keeps its per-IP limit (`[oauth].device_verify_ip_rate_per_*`, default 20 per minute and 120 per hour).

- A device code lasts 10 minutes, the poll interval is 5 seconds, and each `slow_down` raises it by 5 seconds. User codes are `XXXX-XXXX` from a 20-consonant alphabet; case, spaces and dashes don't matter when one is typed.
- A client has at most 1000 undecided device codes at a time; past that `/oauth2/device/auth` answers `429` with a JSON `error_description` and no `error` member.
- A code stays open until it is approved or denied (RFC 8628 section 3.5, `authorization_pending`). Confirming it again, in the same or another browser, starts a new sign-in for it, so someone who closed the tab can start over with the same code. The first approval or denial settles the code: the device gets tokens for whoever approved, and any other sign-in still open for that code ends on the error page. A sign-in that fails for another reason, or whose login session ends before the approval goes through, ends on the error page and leaves the code open. Anyone signed in who holds the code can deny it on the consent screen, and the device's poll then answers `access_denied` (RFC 8628 section 3.5; the Hydra build leaves a denied code pending until it expires). Denying on the consent screen ends on a "Sign-in cancelled" page.
- A device authorization request with `audience` or `resource` is refused with `invalid_target` (RFC 8707 section 2): a device code can't carry a target.
- Every device approval shows the consent screen, whatever the client's `skip_consent` or an earlier grant says.
- Confirming a code on `/oauth/device` binds its request to that browser with `forseti_flow` (as Hydra does with its device CSRF cookie), so its login link completes only there and the code confirmation of RFC 8628 section 3.3.1 can't be skipped by handing the link to someone else (section 5.4). In any other browser every resume step, an approval or a denial included, ends on the error page and changes nothing, and the device keeps polling until the code is approved, denied or expires. A device sign-in request never sets `forseti_op`. It is created only behind a signed-in session. For a Linux sign-in that session must pass the approver check, and the host's poll checks that the token's subject is the account it named; any other device code has neither check, and the consent screen is where the user approves or denies.

## Logout

`GET` or `POST /oauth2/sessions/logout` (RP-Initiated Logout 1.0) takes `id_token_hint`, `client_id`, `post_logout_redirect_uri` and `state`, and ignores `logout_hint` and `ui_locales`.

- With an `id_token_hint`, the hint names the session and the client. It must be an ID token this server signed (its `exp` isn't checked), with one audience and a `sid` and `sub`. A `client_id`, if sent, must be that audience. The session the hint names ends, and so does the browser's current session when it is another session of the same user; a browser session of another user is left alone.
- Without a hint, the `forseti_op` cookie names the session, and a `post_logout_redirect_uri` is refused.
- A `post_logout_redirect_uri` must be an `http` or `https` URI registered on the client, byte for byte. `state` may be up to 2048 bytes and is appended to it.
- A request with neither a hint nor a cookie naming a live session has nothing to end and redirects to `/signed-out`.
- Everything else goes to Forseti's error page, which names the reason, and never to the client: a request over 16 KiB, a longer `state`, a repeated parameter, an invalid hint, a mismatched `client_id`, and an unregistered or non-web redirect URI, or one sent without a hint.

A valid request lands on the confirmation page (`/oauth/logout`), which the user has 30 minutes to confirm. Confirming ends those login sessions, signs the browser out of Forseti and ends every other login session the user started from that browser, then redirects to the `post_logout_redirect_uri` with `state` if the client still registers it, or to `/signed-out`. Grants stay, so refresh tokens keep working. Submitting the same confirmation again lands on `/signed-out`.

When the hinted user's Forseti session is already gone and the browser confirming is signed in as another user, confirming ends nothing: that browser stays signed in, no client is notified, and the request is used up. It continues to the `post_logout_redirect_uri` with `state` if the client still registers it, or to `/`. When the hinted session is still live, another user confirming goes to the error page.

**Front-channel logout.** The page shown after confirming loads, in one hidden iframe each, the `frontchannel_logout_uri` of every client with a grant under the session the request names or the browser's current one, each URL once, and continues after 3 seconds instead of at once. A client with `frontchannel_logout_session_required` gets `iss` and `sid` appended to its URI's query. Browsers that block third-party cookies don't send the client's cookies to a frame on another site, so the client may not see which session to clear; back-channel logout doesn't have that limit. A session that ends without a browser page (an admin revoke or disable, a password change, a session ended on `/settings/sessions` or `/admin/sessions`, signing out of Forseti), and an older session of the same browser that this logout ends as well, gets back-channel logout only.

**Back-channel logout.** When a login session ends by `sid` (this logout, signing out of Forseti, ending a session on `/settings/sessions` or `/admin/sessions`), every client with a grant under that session and a `backchannel_logout_uri` gets one logout token, at most once per session. It is a `POST` of `logout_token=<jwt>` with a 3 second timeout, no retry; any `2xx` counts as delivered. A failure is logged with the client id and host and audited as `oauth.backchannel_logout.failed`. An admin disable or an identity deletion ends each recorded session by `sid` first, which sends tokens; the subject-wide revoke that follows as a backstop sends none.

Ending a login session also ends the sign-ins still open under it: authorization codes that weren't redeemed are deleted, and a request approved afterwards gets `access_denied` instead of a code.

The token is signed in the receiving client's ID token algorithm (RS256 unless its `id_token_signed_response_alg` is ES256), with header `typ: logout+jwt` and the active key's `kid`, and carries `iss`, `aud` (the client id, as an array), `iat`, `exp` (`iat` plus 120 seconds), `jti`, `sub`, `sid` and `events: {"http://schemas.openid.net/event/backchannel-logout": {}}`, and no `nonce`. Unlike Hydra's token it has `exp` and `typ: logout+jwt`, so a receiver that pins `typ` to `JWT` refuses it.

Delivery goes through the same outbound guard as CIMD fetches: `https` only, no private or loopback address. `[oauth.cimd].allow_private_targets` lifts both, and Forseti refuses to boot with it on a production-shaped `[self].url` (https on a public host). A production install therefore can't deliver to a `backchannel_logout_uri` on a private address, and without the hatch only `https` targets get a token.

## Tokens and lifetimes

| Token | Shape | Lifetime |
|---|---|---|
| Authorization code | opaque, one use | 10 minutes |
| Access token | RS256 JWT, header `typ: at+jwt` | `[oauth].access_token_ttl_secs`, default 300 (5 minutes) |
| ID token | RS256 or ES256 JWT (the client's algorithm), header `typ: JWT` | `[oauth].id_token_ttl_secs`, default 3600 (1 hour) |
| Refresh token | opaque | `[oauth].refresh_token_ttl_secs`, default 2592000 (30 days), counted from each rotation |

The defaults are the values the Hydra build's reference config sets. `[oauth].refresh_token_max_age_secs`, default 7776000 (90 days), ends every refresh token of a grant that long after the user consented, however often it was rotated: a refresh token never expires later than that, and a refresh after it is `invalid_grant`, so the app sends the user through the authorization endpoint again. The keys are read only by this server and accepted on the Hydra build, which logs `[oauth].<key> has no effect on this build` at boot for each one set. Forseti refuses to boot unless each is at least 60, the access token lifetime is at most the ID token lifetime, the ID token lifetime is between 120 (the logout token lifetime) and 86400, and the refresh token lifetime is at least the ID token lifetime plus 3600 and at most `refresh_token_max_age_secs`. The code lifetime is fixed, and an authorization request has 30 minutes from the authorize call to the code.

A client can override them per grant with Hydra's lifespan fields: `authorization_code_grant_access_token_lifespan`, `authorization_code_grant_id_token_lifespan`, `authorization_code_grant_refresh_token_lifespan`, `refresh_token_grant_access_token_lifespan`, `refresh_token_grant_id_token_lifespan`, `refresh_token_grant_refresh_token_lifespan`, `device_authorization_grant_access_token_lifespan`, `device_authorization_grant_id_token_lifespan`, `device_authorization_grant_refresh_token_lifespan`, `client_credentials_grant_access_token_lifespan` and `jwt_bearer_grant_access_token_lifespan`. Values are Go durations as Hydra writes them (`"1h"`, `"30m"`, `"1h30m"`, `"90s"`); `null` or an absent field keeps the default. Creating or updating a client refuses a value that doesn't parse, is under a second, is over 24 hours for an ID or access token, or is over `refresh_token_max_age_secs` for a refresh token. A stored value over those limits, for example after `refresh_token_max_age_secs` was lowered, is cut to the limit when tokens are minted, and the next update of that client is refused until the value is fixed. The `implicit_grant_*` fields are stored and not read. The admin client form sets the 11 fields in its token lifespans textarea, one `field=value` per line, on both builds; a field left out of the textarea is cleared on save.

**Access tokens** follow RFC 9068: `iss`, `sub`, `aud` (an array; the granted audience, or the issuer when nothing was granted), `client_id`, `iat`, `nbf`, `exp`, `jti` and a space-separated `scope`. Hydra's shape is kept next to it: `scp` holds the same scopes as an array, `ext` holds the consent handler's access-token claims, and the claims the resource registry promotes are also copied to the top level. `acr` is set when known, and the private `gid` claim names the consent grant. A resource server whose validator pins the header `typ` to `JWT` rejects these tokens; it has to accept `at+jwt`.

**`client_credentials` access tokens** belong to no user and no consent grant: `sub` and `client_id` are the client id, `scope` is what the request asked for within the client's `scope` (empty when it sent none; `openid`, `offline_access` and `offline` are `invalid_scope`), `aud` is what the request asked for in `resource` and `audience` within the client's `audience` (`invalid_target` otherwise), or the issuer when it asked for none, and `ext` is `{}`. There is no `gid`, `sid`, `acr` or `auth_time`, and no registry claims. The response has `access_token`, `token_type`, `expires_in` and `scope`, and no refresh or ID token. `/userinfo` refuses these tokens with `401 invalid_token`. A client registered for the grant that is not confidential, or authenticates without its secret, gets `401 invalid_client`; a confidential client without the grant gets `unauthorized_client`.

**Refresh tokens** are issued only when the grant holds `offline_access` (or `offline`) and the client has the `refresh_token` grant type. Each use returns a new refresh token and ends the old one at once: there is no counterpart to Hydra's `oauth2.grant.refresh_token.rotation_grace_period`. An app that refreshes from two processes at the same time, or repeats a refresh whose answer got lost, has to send the user through the authorization endpoint again. A refresh token presented a second time deletes every refresh token descended from the same code exchange and ends the grant's access tokens at `/userinfo` and introspection, and a code redeemed a second time does the same. Resource servers that check access tokens locally accept them until they expire. A refresh is `invalid_scope` when a scope of the grant is no longer on the client's `scope`, compared exactly as at the authorization endpoint, as on the Hydra build. That check runs after the replay and expiry checks, so a replayed token still ends its family and an expired one is still `invalid_grant`; a refused token stays unused, and putting the scope back on the client makes it work again. The grant's audience isn't checked against the client's `audience` at refresh, because it is held on the grant.

**Subjects** are public: `sub` is the identity id, the same for every client.

Revoking an app at `/settings/authorized-apps` deletes the grant with its codes and refresh tokens; `/userinfo` refuses access tokens that name it, and resource servers keep accepting those access tokens until they expire.

**Userinfo** returns `sub` and the claims of the grant's consent-time snapshot that the access token's `scope` releases: `email` releases `email` and `email_verified`; `profile` releases `name`, `given_name`, `family_name`, `picture`, `website`, `preferred_username`, `updated_at` and `locale`; `extended_profile` releases `bio`, `pronouns` and `links`; `org` releases `org`; `orgs` releases `orgs` and `orgs_truncated`; `groups` releases `groups` and `groups_truncated`. The ID token is built from the same table at consent. A token whose scope a refresh or code exchange narrowed gets fewer claims than the grant holds. The `userinfo` claims of a `claims` request the user granted are added whatever the token's scope, so a narrowed token keeps them (see [The `claims` parameter](#the-claims-parameter)).

`/userinfo` accepts an access token whatever its `aud`, as Hydra does; it doesn't apply RFC 9068 section 4, which has a resource server reject a token whose `aud` doesn't name it. A resource server that holds a token with `openid` can therefore read the claims that token's scope releases. Requiring the issuer in `aud` wouldn't change that: a token whose `aud` names both the resource and the issuer is valid at each, and either can use it at the other (RFC 8707 section 3).

**Revocation.** `POST /oauth2/revoke` (RFC 7009) takes `token` and authenticates the client as the token endpoint does; a public client sends its `client_id` and revokes its own tokens. `token_type_hint` is ignored. A refresh token of the calling client deletes its family (every refresh token descended from the same code exchange, a rotated one included) and ends the grant's access tokens at `/userinfo` and introspection. An access token of the calling client, a `client_credentials` or JWT bearer one included, goes on a denylist by `jti` until it expires, which `/userinfo` and introspection honour; one that names a grant also deletes every refresh token of that grant, as Hydra does, and leaves the grant's other access tokens in force, which Hydra ends as well. A public client authenticates with its `client_id` alone, so anyone holding one of its access tokens can end that grant's refresh tokens (RFC 7009 section 5). A resource server that validates the JWT locally sees neither and accepts the token until its `exp`, by default at most 5 minutes. Unknown, expired, malformed and other clients' tokens answer `200` and change nothing.

**Code and refresh token replay.** An authorization code or refresh token presented a second time is refused, its refresh token family is deleted, and the access tokens of that grant end at `/userinfo` and introspection (RFC 6749 section 4.1.2, RFC 9700 section 4.14.2). A replayed device code deletes the family and leaves issued access tokens to expire.

### Introspection

`POST /oauth2/introspect` (RFC 7662) is on the internal listener only and isn't advertised. Only confidential clients may call it, authenticated as at the token endpoint, with a secret or a `private_key_jwt` assertion; a request with neither is `401 invalid_client`. Any authenticated confidential client may introspect any token. A wrong secret, here and at the token, device authorization and revocation endpoints, is logged at warn level with the client id and writes no audit row. Every `401 invalid_client` of these four endpoints carries `WWW-Authenticate: Basic realm="oauth2"`, whatever method the client used (RFC 9110 section 15.5.2).

An access token is active while it verifies, its `exp` is ahead, its `jti` isn't denied, its grant still exists for the same subject and client, and that grant's tokens weren't revoked. A `client_credentials` token, which names no grant, is active while it verifies, its `exp` is ahead, its `jti` isn't denied and its client exists and was registered before the token was issued. A JWT bearer token also needs its trusted-issuer row to exist and be unexpired. The answer is `active: true` with `scope`, `client_id`, `sub`, `exp`, `iat`, `nbf`, `aud`, `iss`, `jti`, `ext` (the consent's access token claims for a user token, `{}` for a `client_credentials` or JWT bearer token), `token_type: bearer` and `token_use: access_token`. A refresh token is active while it is stored, unused and unexpired; the answer carries `scope`, `client_id`, `sub`, `exp`, `iat`, `aud` (the granted audience, possibly empty), `iss` and `token_use: refresh_token`, without `ext`. Anything else is `{"active": false}`. The `scope` request parameter isn't read.

Every call authenticates the client. For a client whose secret is stored as Argon2id that is an Argon2 run, and those runs share one limit with the token, revocation and device authorization endpoints (one per CPU at a time), so introspecting on every request with such a client costs a hash each and can push all of them into `503` (see [Rate limits](#rate-limits)). A generated secret, including the one `posix-init-client` generates without `[posix].pam_client_secret`, is checked against its SHA-256 digest and takes no slot. The endpoint has its own per-IP limit (below), keyed by `[internal].trust_forwarded_for`.

## `form_post` and `form-action`

The `form_post` page allows form submission to the redirect URI's origin only. A client callback that answers the POST with a redirect to another origin can be blocked by the browser's `form-action` enforcement (Chrome and Safari check every hop of the redirect chain). Callbacks that finish on their own origin aren't affected.

## Rate limits

Per client IP, resolved through `[proxy]`; past a bucket the answer is a `429` with `Retry-After`. At the token, device authorization, revocation, introspection, userinfo and JWKS endpoints its body is JSON with `error_description` and no `error` member, since RFC 6749 section 5.2 defines no error code for it.

| Endpoint | Limit |
|---|---|
| `/oauth2/authorize`, `/oauth2/auth`, `/oauth2/auth/resume/*`, together | `[oauth].authorize_rate_per_*`, default 120 per minute, 1200 per hour |
| Authorization requests naming a CIMD client Forseti hasn't seen, and rejected ones naming a known CIMD client, within the above | `[oauth.cimd].ip_rate_per_*`, default 10 per minute, 100 per hour |
| `request_uri` fetches, per client id and client IP | 10 per minute per instance |
| `request_uri` fetches, per client id | 600 per minute per instance |
| `/oauth2/sessions/logout` | `[oauth].authorize_rate_per_*`, default 120 per minute, 1200 per hour |
| `/oauth2/token` | `[oauth].token_rate_per_*`, default 300 per minute, 3000 per hour |
| `/oauth2/device/auth` | `[oauth].token_rate_per_*`, default 300 per minute, 3000 per hour |
| `/oauth2/revoke` | `[oauth].token_rate_per_*`, default 300 per minute, 3000 per hour |
| `/oauth2/introspect` (internal listener, client IP through `[internal]`) | `[oauth].token_rate_per_*`, default 300 per minute, 3000 per hour |
| `/userinfo` | `[oauth].token_rate_per_*`, default 300 per minute, 3000 per hour |
| `/.well-known/jwks.json` | `[oauth].token_rate_per_*`, default 300 per minute, 3000 per hour |

Each row is a bucket of its own. `[oauth].authorize_rate_per_minute` and `authorize_rate_per_hour` set the window sizes of the authorization and logout rows, `[oauth].token_rate_per_minute` and `token_rate_per_hour` those of the last six rows; `0` turns that window off, and values above 1000 and 10000 are clamped.

A relying party whose server calls from one address shares its bucket among all its users. Over time, 3000 an hour comes to 50 requests a minute. At the token endpoint, an app that refreshes each time the 5-minute access token expires sends 12 requests an hour per active user, so it reaches the limit at about 250 users active at the same time, sign-ins not counted. A resource server that introspects a token on every API call reaches it at 50 calls a minute. Raise `token_rate_per_hour` when you expect more; it applies to every client IP.

Client secret checks against an Argon2id hash at the token, device authorization, revocation and introspection endpoints share one limit of one Argon2 run per CPU at a time, with password hashing too when the identity backend is native; a request that waits longer than 3 seconds for a slot gets `503` with `Retry-After: 3` and the same JSON body as a `429`.

## Maintenance

A minute after boot and then hourly, Forseti makes each pending signing key past its activation time active, retires the key it replaces, reloads the signing keys and deletes:

- authorization requests, login sessions, device codes and logout requests a day after they expired. A sign-out within that day still finds an expired login session and sends its back-channel logout tokens. Expired authorization requests are also deleted whenever a new one is stored;
- authorization codes an hour after they expired, used ones included, so a replay is still recognised until then;
- refresh tokens once they expire, used ones included, so a used token replayed until then still ends the rest of its chain;
- denylisted access tokens an hour after their stored expiry;
- grants that were not remembered or came from a skipped consent, a day after they were given, once no refresh token refers to them and their login session is gone;
- remembered grants a newer remembered grant of the same user and client replaces, 24 hours and 10 minutes (the longest access token lifetime plus the time a code can wait) after they were given, once no refresh token or authorization code refers to them and their login session is gone. A grant confirmed on the consent screen and one given without it (`skip_consent`) are compared only with grants of their own kind, so a grant given without the consent screen never replaces a confirmed one, and the newest grant of each kind stays;
- retired signing keys `[oauth].refresh_token_max_age_secs` plus a day after their retirement (91 days by default).

The newest remembered grant of each kind stays until revoked, and active and pending signing keys are never deleted.

## Admin status and configuration

`/admin/status` shows the server as "OAuth (built in, alive)" and "OAuth (built in, ready)" (ready runs a database query and needs the signing keys loaded), and the build row labelled "Hydra" shows `native <version>`. `/admin/configuration` shows the issuer, endpoints and capabilities from the built-in discovery document and the stored signing keys.

## Tables

The built-in server owns twelve tables in Forseti's database: `oauth_signing_keys`, `oauth_clients`, `oauth_authorize_requests`, `oauth_login_sessions`, `oauth_consent_grants`, `oauth_authorization_codes`, `oauth_refresh_tokens`, `oauth_revoked_tokens`, `oauth_device_codes`, `oauth_logout_requests`, `oauth_assertion_jtis` and `oauth_trusted_issuers`. Codes, device codes, refresh tokens, challenges and client secrets are stored as hashes, the private signing keys sealed. The migrations create the tables on every build; they stay empty on the Hydra build. Back them up with the rest of Forseti's database (see [Backups](./operator-guide.md#backups)), together with `cookie_secret`.

## Reverse proxy

There is no Hydra to route. `/oauth2/*`, `/userinfo` and `/.well-known/*` belong to Forseti at the root of its host, and `/oauth2/introspect` stays on the internal listener; see [Built-in OAuth build](./operator-guide-proxy.md#built-in-oauth-build) in the proxy guide.

## Development

- `make check-matrix`: clippy on all four combinations.
- `make stack-up-native-oauth`: Mailcrab and the mock OIDC upstream only, no Kratos and no Hydra.
- `make run-native-oauth`: Forseti with both native backends.
- `make seed-admin-native-oauth`: the deterministic admin (password and TOTP) in `forseti.db`, then `posix-init-client` for the `forseti-linux-pam` client; start Forseti once first so the database exists.
- `make test-integration-native-oauth`: the integration suite against that running Forseti, with `config.ci.native-oauth.toml`.
