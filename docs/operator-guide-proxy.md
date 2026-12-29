# Proxy Layout

The [quickstart's compose file](./quickstart-ory.md) sets up Example (1) with Caddy. This page is for a proxy you already run: the shapes to choose from, what they mean for cookies and CORS, and haproxy sketches.

## Shape sketches

### Example (1) — single host, path-prefixed upstreams

```
accounts.example.com

Forseti
  /login
  /settings
  /...
  /oauth2/authorize                                   (CIMD authorization shim)
  /.well-known/webhook-jwks.json
  /.well-known/oauth-authorization-server/hydra       (augmented AS discovery, RFC 8414 path insertion)
  /.well-known/openid-configuration/hydra             (augmented, OIDC path insertion)
  /hydra/.well-known/openid-configuration             (the same augmented doc; the proxy rewrites it to the path above)

Hydra                    (iss = https://accounts.example.com/hydra)
  /hydra/.well-known/jwks.json
  /hydra/oauth2/auth
  /hydra/oauth2/token
  /hydra/oauth2/sessions/logout
  /hydra/userinfo
  /hydra/...

Kratos                   (server-to-server from Forseti; browser hits webauthn.js)
  /kratos/.well-known/ory/webauthn.js
  /kratos/self-service/...
  /kratos/sessions/whoami
  /kratos/...
```

Proxy must rewrite `/hydra/*` and `/kratos/*` to the upstream root path — Hydra and Kratos do not honour subpath mounting ([hydra#352](https://github.com/ory/hydra/issues/352), [kratos#1152](https://github.com/ory/kratos/issues/1152)).

**Issuer fronting (CIMD / MCP).** The two path-insertion well-known URLs and `/oauth2/authorize` carry no `/hydra/` prefix, so a `path_beg /hydra/` ACL naturally leaves them on the Forseti backend — which is exactly right: Forseti serves the augmented discovery document (`client_id_metadata_document_supported: true`, `authorization_endpoint` → the shim, no `registration_endpoint`) and the CIMD shim there. Do not add ACLs that capture them for Hydra. `{issuer}/.well-known/openid-configuration` (`/hydra/.well-known/openid-configuration`) is where OIDC clients look (OIDC Discovery 1.0 §4), so route it to Forseti's `/.well-known/openid-configuration/hydra` as well (the `set-path` rule in the sketch below). Otherwise those clients get Hydra's raw document, without `idp_hints_supported` and with capabilities Forseti doesn't accept. Set `[hydra].issuer = "https://accounts.example.com/hydra"` in Forseti's config so those routes mount under the right path segment, and point `[hydra].public_url` at Hydra directly (`http://hydra:4444` on the container network). Forseti builds the augmented document from Hydra's own, fetched from `public_url`. If that URL goes through the proxy, the rewrite hands the fetch back to Forseti, which recurses until it runs out of file descriptors. Alternative for single-binary deployments without haproxy: set `[hydra].front_proxy = true` and Forseti itself reverse-proxies `/hydra/{path}` to Hydra (cookie-preserving, non-redirect-following). Behind a haproxy that routes `/hydra/` itself the setting is redundant but harmless, and `forseti-config init` turns it on for this shape. See [Fronting the issuer](./operator-guide-mcp.md#fronting-the-issuer-front-proxy-vs-haproxy) in the operator guide.

### Example (2) — Forseti at root, Hydra/Kratos on subdomains

```
accounts.example.com           (Forseti)
  /login
  /settings
  /...
  /.well-known/webhook-jwks.json

hydra.accounts.example.com     (iss = https://hydra.accounts.example.com)
  /.well-known/openid-configuration
  /.well-known/jwks.json
  /oauth2/auth
  /oauth2/token
  /oauth2/sessions/logout
  /userinfo
  /...

kratos.accounts.example.com    (server-to-server from Forseti; browser hits webauthn.js)
  /.well-known/ory/webauthn.js
  /self-service/...
  /sessions/whoami
  /...
```

No path rewrites. Each upstream serves at its own root. Wildcard TLS cert (`*.accounts.example.com`) covers all three names. Stackpit and Sortello can't receive [account deletion notices](./operator-guide-configuration.md#account-deletion-notices) in this shape or the next one, because they look for Forseti at the issuer's origin.

### Example (3) — single host, distinct ports

```
accounts.example.com:443       (Forseti)
accounts.example.com:8443      (Hydra, iss = https://accounts.example.com:8443)
accounts.example.com:9443      (Kratos)
```

Same well-known paths as Example (2) on each port. One TLS cert reused across ports.

---

## Feasibility & tradeoffs (per Ory docs)

TL;DR: ship Shape (1), reserve (2) for when you outgrow it, do not ship (3).

| # | Topology                                  | Feasible per Ory docs? | Cookie mode | CORS mode | Verdict |
|---|-------------------------------------------|------------------------|-------------|-----------|---------|
| 1 | Single host, path-prefixed                | Yes — explicitly endorsed by Hydra's prod guide (Kong `strip_request_path=true` + `preserve_host=true`) | Same-origin. Cookies default to host-only on `accounts.example.com`. `SameSite=Lax`. No `Domain=` needed. CSRF "just works" | Not required for browsers (everything is same-origin). Hydra `allowed_cors_origins` only needed for RP-side token/userinfo XHR | **Production-recommended** |
| 2 | Forseti at root, Hydra/Kratos on subdomains | Yes — matches the canonical `accounts.example.com` / `oauth2.example.com` examples | Cross-subdomain. Top-level navigation flows still work with `SameSite=Lax`; Kratos needs `cookies.domain`, so its `__Host-` session cookie name is out | Required if Forseti ever calls Kratos/Hydra from the browser. Kratos `cors.allowed_origins` and Hydra global CORS must include `https://accounts.example.com` | **Workable** |
| 3 | Single host, distinct ports               | Technically works (Kratos docs: "HTTP Cookies ignore ports") but no Ory example uses this shape and Hydra's CSRF debug guide flags host/port inconsistency | Cookies shared across ports — but browsers treat `:443` and `:8443` as different *origins* (origin = scheme + host + port), so XHR between them is cross-origin | Same-origin per spec only when scheme+host+port match — any browser-side call needs full CORS, defeating the point | **Don't ship** |

### Shape (1) details

**Feasibility.** Hydra's production guide explicitly endorses this:

> "If you use the Mashape Kong API gateway, you can achieve this by setting `strip_request_path=true` and `preserve_host=true`. This ensures Hydra correctly computes consent challenge values."
> — *Hydra self-hosted production*

Set:

```yaml
# hydra
urls:
  self:
    issuer: https://accounts.example.com/hydra
    public: https://accounts.example.com/hydra
# kratos
serve:
  public:
    base_url: https://accounts.example.com/kratos
```

Forseti's `/.well-known/webhook-jwks.json` does **not** collide with Hydra's `/.well-known/jwks.json` — from the browser's perspective Hydra's is at `/hydra/.well-known/jwks.json`. Hydra's published discovery doc will (correctly) advertise `jwks_uri: https://accounts.example.com/hydra/.well-known/jwks.json` because the issuer is set with the prefix.

**Cookies & CSRF.** Everything is same-origin. Three cookies coexist:

- Forseti session/CSRF (`Path=/`, host-only, `SameSite=Lax`, `Secure`, `HttpOnly`)
- Hydra `ory_hydra_session` (`__Host-ory_hydra_session` where `serve.cookies.names.session` sets it), `ory_hydra_login_csrf_<hash>`, `ory_hydra_consent_csrf_<hash>` (host-only, `Lax`, `Secure`)
- Kratos `ory_kratos_session` (`__Host-ory_kratos_session` where `session.cookie.name` sets it), `csrf_token_<hash>` (host-only, `Lax`, `Secure`)

**Do not set `cookies.domain`** on either Hydra or Kratos in this shape. Host-only is tighter and there's no cross-subdomain traffic to enable, and browsers drop a `__Host-` cookie that carries a `Domain`. The [operator guide](operator-guide.md) covers the `__Host-` session cookie names.

Per the Hydra CSRF debug doc, path rewrites in proxies can interfere with cookie handling. Mitigation: haproxy doesn't strip `Cookie`, and the path rewrite happens before the upstream sees the request, so cookie path matching works on both sides — browsers see `Path=/` cookies (Hydra default) sent for any URL on the host.

**CORS.** Not required for any browser flow — login/consent are top-level navigations, Forseti calls Kratos/Hydra server-to-server, and `/.well-known/ory/webauthn.js` is a same-origin `<script>` load. `allowed_cors_origins` on individual OAuth2 clients is still needed for RPs that make browser-side token/userinfo XHR, but that's RP-determined, not topology-determined.

**Gotchas.**

- `X-Forwarded-Proto: https` is mandatory — without it, Hydra/Kratos emit `http://` URLs and CSRF cookies without `Secure`. The CSRF debug doc is explicit about this.
- `X-Forwarded-Host` must reflect the public hostname so issuer/return-to URLs stay consistent.
- Path rewrite must be exact: `/hydra/oauth2/auth` → upstream `/oauth2/auth`. Off-by-one (`/hydra/hydra/oauth2/auth`) is the #1 source of "consent challenge invalid" errors.
- No double-slashes after rewrite — some haproxy versions emit `//oauth2/auth` if you naively replace.
- Admin APIs of Hydra (`:4445`) and Kratos (`:4434`) must not be exposed through the public proxy. Bind to loopback and either keep them off haproxy or expose on a separate internal listener.

### Shape (2) details

**Feasibility.** This is the canonical Ory example shape (`accounts.example.com` for Kratos, `oauth2.example.com` for Hydra). Both deploy guides use it verbatim. Fully supported.

**Cookies & CSRF.** Forseti and Hydra work with host-only cookies: the hops between them are top-level navigations, and `SameSite=Lax` lets the cookies through. Kratos needs more. Forseti forwards the browser's cookies to Kratos, so the browser has to send Kratos's session and CSRF cookies to Forseti's host as well. Set `cookies.domain` in `kratos.yml` to the parent domain both share, `accounts.example.com` in this shape, and remove `session.cookie.name` if it's the `__Host-` name, since a browser drops a `__Host-` cookie that carries a `Domain`. Every host below that domain can then read both cookies. Leave the domain unset on Hydra. See [Cookie domain](./operator-guide-kratos.md#cookie-domain).

The Kratos multi-domain doc also notes:

> "Setting up Ory Kratos in a way where you get session cookies running on two separate top level domains... is supported only on Ory Network or Ory Kratos Enterprise."

Stay under one eTLD+1.

**CORS.** Now genuinely cross-origin if Forseti ever fetches Kratos from the browser. You don't today (server-to-server), and `/.well-known/ory/webauthn.js` via `<script>` tag is not a CORS request — but any future browser-side `whoami` polling or JS-driven flow becomes one. Configure Kratos:

```yaml
serve:
  public:
    cors:
      enabled: true
      allowed_origins: ["https://accounts.example.com"]
      allowed_methods: [POST, GET, PUT, PATCH, DELETE]
      allowed_headers: [Authorization, Cookie, Content-Type]
      exposed_headers: [Content-Type, Set-Cookie]
      allow_credentials: true
```

Hydra hard rule from its CORS doc:

> "The authorization endpoint (`/oauth2/auth`) never supports CORS."

Fine — it's a navigation, not an XHR. Token/userinfo CORS is per-client via `allowed_cors_origins` plus global config for OPTIONS preflight.

**Gotchas.** Wildcard TLS cert or three SANs. Three DNS records. HSTS preload covers the parent — fine, but means no plaintext on any subdomain forever.

**CIMD caveat.** A path-less subdomain issuer has no RFC 8414 path-insertion form, so Forseti's augmented discovery routes don't mount and clients fetching `/.well-known/oauth-authorization-server` on the Hydra subdomain get Hydra's un-augmented document — no `client_id_metadata_document_supported`, no shim `authorization_endpoint`. CIMD clients (Claude Code, claude.ai) therefore won't onboard in this shape. If you need MCP/CIMD, use Shape (1).

### Shape (3) details

**Feasibility.** Kratos docs confirm cookies cross ports: *"HTTP Cookies ignore ports."* So cookies flow across `:443`/`:8443`/`:9443`. But Hydra's CSRF debug guide treats host/port inconsistency as a top failure mode, and no Ory example uses this shape.

**Cookies & CSRF.** Same-host, same-domain — cookies shared across ports. In practice:

- Some browsers and proxies normalise `:443` away but not `:8443`, leading to `issuer` mismatches in OIDC discovery.
- `Secure` cookies on non-443 HTTPS ports work, but some corporate proxies / WAFs only understand 443.

**CORS.** Browsers treat `https://accounts.example.com:443` and `https://accounts.example.com:8443` as **different origins** (origin = scheme + host + port). XHR between them is cross-origin and needs full CORS — you get cookie-sharing of Shape (1) *and* CORS pain of Shape (2), with non-default ports that break corporate egress and look like a self-hosted toy.

**Verdict.** Don't ship. No upside over (1).

---

## haproxy sketches

**Append `X-Forwarded-For`; tell Forseti how many proxies there are.** Forseti's per-IP rate limiters and the audit middleware default to keying on the TCP peer IP (`proxy.trust_forwarded_for = false`) — secure but, behind a proxy, every caller shares one bucket. To restore per-real-client buckets, set `proxy.trust_forwarded_for = true` and `proxy.trusted_hops` to the number of proxies in the chain (default `1`). Forseti reads the entry `trusted_hops` from the *right* of `X-Forwarded-For`, which is the address your innermost proxy accepted the connection from; the leftmost entries are caller-supplied and ignored, so a forged `X-Forwarded-For: <random>` never becomes the key. Stripping the inbound header at the proxy (as the sketches below do) is still good hygiene, since it keeps caller-supplied junk out of your logs, but it's no longer load-bearing. What is load-bearing: the proxy must *append* (haproxy `set-header ... %[src]` after a `del-header`, nginx `$proxy_add_x_forwarded_for`), and if it sets `X-Real-IP` it should overwrite it, since other upstreams may read it. Forseti itself ignores `X-Real-IP`; a chain shorter than `trusted_hops` falls back to the TCP peer.

**And keep the listener unreachable except through that proxy.** Forseti has no trusted-proxy allowlist: whoever opens the TCP connection is treated as the last proxy. A caller who reaches the listener directly appends nothing, so their own header is the whole chain and they pick both the client IP written to the audit log and the key for every per-IP rate-limit bucket; rotating the value per request gives them an unlimited supply of fresh buckets, leaving only the global limits in the way. So the flag is only safe while Forseti's own listener refuses direct connections — bind it to loopback or a private interface, or firewall the port to the proxy's address. Leave `trust_forwarded_for = false` (the default) until that holds.

**Throttle password logins and mail at the proxy.** The Kratos forms post straight to Kratos, so none of Forseti's limiters see them, and Kratos limits neither password attempts nor the mail its forms send. Cap submits to `/kratos/self-service/login` per client IP at the proxy, as the Shape (1) sketch does, and those to `/kratos/self-service/recovery`, `verification`, `registration` and `settings` as well. Count every method there, not only `POST`: Kratos sends a verification mail for a `GET` submit too. The same sketch answers `/kratos/admin/*` with a 404: Kratos's public port redirects admin paths to its internal admin URL, which leaks that hostname.

**Cap request bodies in front of Kratos and Hydra.** Neither limits what a caller makes it allocate: Kratos v26.2.0 compares a submitted password with the email before it checks the length, which takes about 8 bytes times the length of one times the length of the other, and Hydra parses a client assertion of up to 10 MB. The sketches allow 24 KB on Kratos and 64 KB on Hydra, which leaves room for passkeys and client assertions with post-quantum signatures. haproxy sees the size of a body without `Content-Length` only as far as it has buffered it, so on Kratos, which only browsers send bodies to, any method but `GET` and `OPTIONS` without the header gets a 411, and Hydra takes them up to 10 KB with at most 3 KB of headers, because an HTTP/2 client may leave the header out. Without the 431 rule large headers fill the buffer and hide the size of the body. Give both containers a memory limit as well, for example `mem_limit: 1g` with `GOMEMLIMIT=920MiB`.

**Refuse credentials on port 80.** The plain-http frontend in the sketches redirects `GET` and `HEAD` and answers everything else, and any request with an `Authorization` header, with a 403 (RFC 10095 section 2.4). A redirect would hide a client that sends its secret in clear. If you renew certificates by ACME http-01, send `/.well-known/acme-challenge/` to your ACME client before these rules.

**Offer the hybrid post-quantum key exchange.** Add `ssl-default-bind-curves X25519MLKEM768:X25519:P-256` to the `global` section so browsers that support X25519MLKEM768 get it and the rest fall back to X25519 or P-256. It needs HAProxy built against OpenSSL 3.5 or later, or AWS-LC.

**Send `Strict-Transport-Security` from the proxy.** Forseti never sets it, so the TLS frontend has to add it to every response.

### Shape (1) — path-prefixed

```haproxy
frontend fe_plain
    bind *:80
    # A credential sent in clear is already leaked; refuse it, don't redirect it.
    http-request return status 403 unless METH_GET
    http-request return status 403 if { req.hdr(authorization) -m found }
    http-request redirect scheme https code 301

frontend fe_accounts
    bind *:443 ssl crt /etc/haproxy/certs/accounts.example.com.pem alpn h2,http/1.1

    # Drop anything the client may have sent — only our values are trusted.
    http-request del-header X-Forwarded-For
    http-request del-header X-Forwarded-Proto
    http-request del-header X-Forwarded-Host

    # Forwarded headers — Hydra/Kratos rely on these to emit https URLs
    # and to compute consent challenges (preserve_host equivalent).
    http-request set-header X-Forwarded-Proto https
    http-request set-header X-Forwarded-Host  %[req.hdr(host)]
    http-request set-header X-Real-IP         %[src]
    http-request set-header X-Forwarded-For   %[src]

    # The issuer's OIDC discovery doc is Forseti's augmented one, not Hydra's
    # verbatim. Rewritten before is_hydra is evaluated, so it lands on Forseti.
    acl is_issuer_oidc path /hydra/.well-known/openid-configuration
    http-request set-path /.well-known/openid-configuration/hydra if is_issuer_oidc
    acl is_issuer_as path /hydra/.well-known/oauth-authorization-server
    http-request set-path /.well-known/oauth-authorization-server/hydra if is_issuer_as

    acl is_hydra  path_beg /hydra/
    acl is_kratos path_beg /kratos/

    # Kratos's public port redirects /admin/* to its internal admin URL.
    # Kratos decodes the path before it routes, so these two match it decoded.
    http-request deny deny_status 404 if { path,url_dec -m beg /kratos/admin }

    # Kratos doesn't throttle password attempts; 10 submissions per IP per minute.
    acl is_login_submit path,url_dec -m beg /kratos/self-service/login
    http-request track-sc1 src table st_login if is_login_submit METH_POST
    http-request deny deny_status 429 if is_login_submit METH_POST { sc1_http_req_rate(st_login) gt 10 }
    # These forms send mail to an address the caller picks, on GET as well as POST; 20 submissions per IP per 10 minutes.
    acl is_mail_submit path,url_dec -m str /kratos/self-service/recovery /kratos/self-service/verification /kratos/self-service/registration /kratos/self-service/settings
    http-request track-sc2 src table st_mail if is_mail_submit
    http-request deny deny_status 429 if is_mail_submit { sc2_http_req_rate(st_mail) gt 20 }

    # Body caps, see "Cap request bodies" above. The order matters.
    acl has_length req.hdr(content-length) -m found
    http-request return status 411 if is_kratos !METH_GET !METH_OPTIONS !has_length
    http-request deny deny_status 413 if is_kratos { req.body_size gt 24576 }
    http-request deny deny_status 431 if is_hydra !METH_GET !has_length { req.hdrs,length gt 3072 }
    http-request wait-for-body time 5s at-least 10241 if is_hydra !METH_GET !has_length
    http-request deny deny_status 413 if is_hydra !has_length { req.body_size gt 10240 }
    http-request deny deny_status 413 if is_hydra { req.body_size gt 65536 }

    # Pick the backend first: is_hydra and is_kratos no longer match once the prefix is gone.
    http-request set-var(txn.be) str(be_hydra)  if is_hydra
    http-request set-var(txn.be) str(be_kratos) if is_kratos

    # Strip the prefix BEFORE upstream sees it. Hydra/Kratos serve at root.
    http-request replace-path ^/hydra/?(.*)  /\1 if is_hydra
    http-request replace-path ^/kratos/?(.*) /\1 if is_kratos

    use_backend %[var(txn.be)] if { var(txn.be) -m found }
    # Everything else — including /oauth2/authorize (CIMD shim) and the
    # path-insertion well-knowns /.well-known/oauth-authorization-server/hydra
    # + /.well-known/openid-configuration/hydra — must land on Forseti.
    default_backend be_forseti

backend st_login
    stick-table type ip size 100k expire 10m store http_req_rate(1m)

backend st_mail
    stick-table type ip size 100k expire 10m store http_req_rate(10m)

backend be_forseti
    server forseti 127.0.0.1:3000 check

# DO NOT add backends for Hydra :4445 or Kratos :4434 here.
# Admin APIs must stay on loopback. If you need remote access,
# expose them via a separate internal listener with its own auth.
backend be_hydra
    # Hydra public port; admin (4445) bound to loopback, never proxied.
    server hydra  127.0.0.1:4444 check

backend be_kratos
    # Kratos public port; admin (4434) bound to loopback, never proxied.
    server kratos 127.0.0.1:4433 check
```

### Shape (2) — subdomain ACLs

```haproxy
frontend fe_plain
    bind *:80
    # A credential sent in clear is already leaked; refuse it, don't redirect it.
    http-request return status 403 unless METH_GET
    http-request return status 403 if { req.hdr(authorization) -m found }
    http-request redirect scheme https code 301

frontend fe_accounts
    bind *:443 ssl crt /etc/haproxy/certs/accounts.example.com-wildcard.pem alpn h2,http/1.1

    # Drop anything the client may have sent — only our values are trusted.
    http-request del-header X-Forwarded-For
    http-request del-header X-Forwarded-Proto
    http-request del-header X-Forwarded-Host

    # Same forwarded headers — each upstream sees its own subdomain.
    http-request set-header X-Forwarded-Proto https
    http-request set-header X-Forwarded-Host  %[req.hdr(host)]
    http-request set-header X-Real-IP         %[src]

    acl host_hydra  req.hdr(host) -i hydra.accounts.example.com
    acl host_kratos req.hdr(host) -i kratos.accounts.example.com
    acl host_forseti req.hdr(host) -i accounts.example.com

    # Body caps, see "Cap request bodies" above. The order matters.
    acl has_length req.hdr(content-length) -m found
    http-request return status 411 if host_kratos !METH_GET !METH_OPTIONS !has_length
    http-request deny deny_status 413 if host_kratos { req.body_size gt 24576 }
    http-request deny deny_status 431 if host_hydra !METH_GET !has_length { req.hdrs,length gt 3072 }
    http-request wait-for-body time 5s at-least 10241 if host_hydra !METH_GET !has_length
    http-request deny deny_status 413 if host_hydra !has_length { req.body_size gt 10240 }
    http-request deny deny_status 413 if host_hydra { req.body_size gt 65536 }

    use_backend be_hydra  if host_hydra
    use_backend be_kratos if host_kratos
    use_backend be_forseti if host_forseti

backend be_forseti
    server forseti 127.0.0.1:3000 check

# DO NOT add backends for Hydra :4445 or Kratos :4434 here.
# Admin APIs must stay on loopback. If you need remote access,
# expose them via a separate internal listener with its own auth.
backend be_hydra
    server hydra  127.0.0.1:4444 check

backend be_kratos
    server kratos 127.0.0.1:4433 check
```

### Shape (3) — port-based (illustrative only — do not ship)

```haproxy
frontend fe_forseti
    bind *:443 ssl crt /etc/haproxy/certs/accounts.example.com.pem
    http-request del-header X-Forwarded-For
    http-request del-header X-Forwarded-Proto
    http-request del-header X-Forwarded-Host
    http-request set-header X-Forwarded-Proto https
    http-request set-header X-Forwarded-Host  %[req.hdr(host)]
    http-request set-header X-Real-IP         %[src]
    default_backend be_forseti

frontend fe_hydra
    bind *:8443 ssl crt /etc/haproxy/certs/accounts.example.com.pem
    # Hydra issuer must include :8443 — every RP integration sees it.
    http-request del-header X-Forwarded-For
    http-request del-header X-Forwarded-Proto
    http-request del-header X-Forwarded-Host
    http-request set-header X-Forwarded-Proto https
    http-request set-header X-Forwarded-Host  %[req.hdr(host)]:8443
    http-request set-header X-Real-IP         %[src]
    # Body caps, see "Cap request bodies" above. The order matters.
    acl has_length req.hdr(content-length) -m found
    http-request deny deny_status 431 if !METH_GET !has_length { req.hdrs,length gt 3072 }
    http-request wait-for-body time 5s at-least 10241 if !METH_GET !has_length
    http-request deny deny_status 413 if !has_length { req.body_size gt 10240 }
    http-request deny deny_status 413 if { req.body_size gt 65536 }
    default_backend be_hydra

frontend fe_kratos
    bind *:9443 ssl crt /etc/haproxy/certs/accounts.example.com.pem
    http-request del-header X-Forwarded-For
    http-request del-header X-Forwarded-Proto
    http-request del-header X-Forwarded-Host
    http-request set-header X-Forwarded-Proto https
    http-request set-header X-Forwarded-Host  %[req.hdr(host)]:9443
    http-request set-header X-Real-IP         %[src]
    # Body caps, see "Cap request bodies" above. The order matters.
    acl has_length req.hdr(content-length) -m found
    http-request return status 411 if !METH_GET !METH_OPTIONS !has_length
    http-request deny deny_status 413 if { req.body_size gt 24576 }
    default_backend be_kratos

# DO NOT add backends for Hydra :4445 or Kratos :4434 here.
# Admin APIs must stay on loopback. If you need remote access,
# expose them via a separate internal listener with its own auth.
backend be_forseti
    server forseti 127.0.0.1:3000 check
backend be_hydra
    server hydra  127.0.0.1:4444 check
backend be_kratos
    server kratos 127.0.0.1:4433 check
```

---

## Forseti's internal listener

Separate from the public frontends above, Forseti binds a second HTTP listener on `[internal].bind` (no default — operator-configured). It exists for one purpose today: receiving Kratos's webhook events at `POST /internal/audit/kratos`, authenticated with a shared bearer (`[audit].webhook_token`). On the built-in OAuth build it also serves token introspection at `POST /oauth2/introspect`, authenticated as a confidential OAuth client.

Bind it to loopback when Kratos and Forseti share a host, or to a private interface (or pod-network address inside a container) when they don't. **Never expose this on a public interface, and never add it to the haproxy frontends above** — the public proxy must not route to it. CSRF middleware is not applied on this listener; the bearer token is the trust boundary.

`/healthz` and `/readyz` stay on the public listener, so load balancers don't need to know about the second port.

`[proxy].trust_forwarded_for` does not apply here. The internal listener has its own `[internal].trust_forwarded_for`, default `false`, so its audit `ip_hash` and the POSIX rate-limit key come from the TCP peer. Its callers are machines (Kratos, enrolled hosts) that don't go through your proxy, and trusting their `X-Forwarded-For` would let them pick their own audit IP and limiter bucket. Turn it on only if a proxy you control sits in front of this listener; the hop count follows `[proxy].trusted_hops`.

---

## Native identity build

On the native identity build (see [Native identity backend](./operator-guide-native.md)) there is no Kratos to route. What changes in the sketches above:

- **`/self-service/*` is Forseti's.** Flow starts (`/self-service/{kind}/browser`), form submits, the verification mail link, logout and the upstream provider callback (`/self-service/methods/oidc/callback/<id>`, the redirect URI registered at each provider) are served by Forseti at the root of its host. There is no Kratos public URL to expose: drop the `/kratos/*` ACL, the rules that use it, the rewrite and the backend in Shape (1), and the Kratos subdomain in Shape (2). Do not rewrite or strip `/self-service/` in front of Forseti.
- **The provider callback is a cross-site GET.** It arrives from the provider's site carrying `code` and `state` in the query and Forseti's `forseti_upstream_state` cookie (path `/self-service/methods/oidc/callback`, `SameSite=Lax`). Pass the query string and the cookie through unchanged.
- **The session cookie is Forseti's.** It is `forseti_session`, or `__Host-forseti_session` when `[self].url` is https. The `__Host-` prefix means `Secure`, `Path=/` and no `Domain`, so the cookie is host-only on Forseti's hostname and is never shared with another subdomain. Whether cookies are `Secure` follows the scheme of `[self].url`, not `X-Forwarded-Proto`.
- **Login throttling is built in.** Forseti limits `POST /self-service/login` per client IP itself (`[identity].login_ip_rate_per_minute` and `login_ip_rate_per_hour`) and password attempts per email address. A proxy-level throttle is optional; the per-IP buckets need `[proxy].trust_forwarded_for` and `trusted_hops` set to tell clients apart behind the proxy.
- **The internal listener** has no audit webhook receiver; it carries the POSIX resolver and `/metrics`.
- **A long `return_to` sits in the request line.** Flow starts keep a `return_to` of up to 8192 bytes and drop a longer one. It arrives percent-encoded in the query of `/login` and `/self-service/login/browser`, and an OAuth sign-in whose request carries an `id_token_hint` puts a login challenge of a few KB there. The proxy's buffer for the request line and headers has to fit it: nginx's `large_client_header_buffers` defaults to 8 KB per line (raise it, for example to `4 16k`); haproxy's `tune.bufsize` defaults to 16 KB for the whole request head.

---

## Built-in OAuth build

On the built-in OAuth build (see [Built-in OAuth server](./operator-guide-native-oauth.md)) there is no Hydra to route. What changes in the sketches above:

- **The OAuth endpoints are Forseti's.** `/oauth2/authorize`, `/oauth2/auth`, `/oauth2/auth/resume/{flow_id}`, `/oauth2/token`, `/oauth2/device/auth`, `/oauth2/revoke`, `/oauth2/sessions/logout`, `/userinfo`, `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server` and `/.well-known/jwks.json` are served by Forseti at the root of its host, and the issuer is `[self].url`. Drop the `/hydra/*` ACL, the rules that use it, the rewrite and the backend in Shape (1), and the Hydra subdomain in Shape (2). Do not strip or rewrite `/oauth2/` in front of Forseti.
- **Introspection stays internal.** `POST /oauth2/introspect` is served on the internal listener only. Don't route any public path to it; resource servers that introspect need their own route into the internal network.
- **Cookies on `/oauth2`.** `forseti_op` (the remembered sign-in; `__Host-forseti_op` with `Path=/` when `[self].url` is https, `forseti_op` with `Path=/oauth2` on http) and `forseti_flow` (binds one pending request to the browser that started it, one cookie per request with `Path=/oauth2/auth/resume/{flow_id}`, 30 minutes) are host-only, `HttpOnly`, `SameSite=Lax`, `Secure` when `[self].url` is https. `forseti_flow` is only accepted together with `forseti_browser`, or `__Host-forseti_browser` when `[self].url` is https (`Path=/`, 30 days), which the authorization endpoint sets. Pass all three through unchanged, and keep the resume path as the browser sees it: a cookie path that doesn't match the request path is never sent.
- **Rate limits are built in** for the authorization, logout, token, device authorization, revocation, userinfo and JWKS endpoints, per client IP; they need `[proxy].trust_forwarded_for` and `trusted_hops` set to tell clients apart behind the proxy. Introspection's limit keys on `[internal].trust_forwarded_for`.
- **No admin port.** There is nothing like Hydra's `:4445` to keep off the public frontends.

---

## Recommendation

Ship Shape (1). It's the only one that:

- Keeps everything same-origin (no CORS to configure, no cookie-domain widening)
- Uses host-only cookies (tightest scope)
- Survives corporate networks (only 443 exposed)
- Lets you serve `https://accounts.example.com` as the single URL users see — `oauth2.accounts.example.com` leaks implementation detail
- Is explicitly endorsed in Hydra's production guide

Migrate to (2) only when there's a concrete need — different rate-limit tiers per service, independent WAF rules, splitting Hydra to its own cluster. Until then the extra DNS records and CORS config buy you nothing. Skip (3) entirely.

---

## Content-Security-Policy

Forseti sets its own `Content-Security-Policy` on every public response:
`object-src`, `base-uri`, `frame-ancestors` (configurable via `[security]`),
and `form-action` — the last one built from Kratos's public URL, Hydra's
public URL, the issuer origin (`[hydra].issuer`), the built-in social
providers, and `[security].extra_form_action`. It deliberately omits
`default-src` / `script-src` / `style-src` / `img-src`. On the native
identity build `form-action` carries no Kratos origin: the flow forms post to
Forseti itself, which `'self'` covers, and each configured upstream
provider's issuer origin (`https://github.com` for GitHub) is added on the
pages that show its button. On the built-in OAuth build `form-action` carries
no Hydra origin; the `form_post` response page adds the client's redirect URI
origin for that one response.

Chrome and Safari check `form-action` against every hop of a form
submission's redirect chain, Firefox against none. No OAuth client origin
appears in the header: every handoff back to Hydra answers with a document
carrying a declarative refresh, which ends the submission on Forseti's own
origin, so nothing the client does afterwards is governed by the policy. A
stale `[hydra].issuer` still shows up as a sign-in page that "does nothing" —
the browser blocks the hop into Hydra while the server logs it cleanly; see
the operator guide's
[CSP `form-action` requirement](./operator-guide-mcp.md#fronting-the-issuer-front-proxy-vs-haproxy).

If you layer additional directives at the proxy, they must allow Forseti's
inline `<head>` scripts: a pre-paint theme resolver (reads the saved
light/dark/system choice and sets the `dark` class before first paint) and a
couple of input-handling helpers. Either permit inline scripts
(`script-src 'unsafe-inline'`) or, if you need a strict policy, inject a
per-request nonce. The pre-paint theme script is the one inline script that
cannot be moved to an external file without reintroducing a flash of the wrong
theme on load. Never emit a proxy-side `form-action` narrower than Forseti's
own, or you reintroduce the silent consent block described above.
