# Application Flows

This document covers every user- and admin-facing flow in Forseti. Forseti is a thin Rust/Askama UI in front of [Ory Kratos](https://www.ory.sh/kratos/) (identity, sessions, recovery, verification, 2FA) and [Ory Hydra](https://www.ory.sh/hydra/) (OAuth2/OIDC). Most server-side state lives in Ory — Forseti renders, forwards cookies, and resolves challenges.

Diagrams are [Mermaid](https://mermaid.js.org/) sequence diagrams. Code references use `file:line` form against the current `master` tree.

---

## Authentication Flows

All user-facing auth flows are server-rendered by Forseti but driven by Kratos. Forseti never holds credentials — it forwards the browser's `Cookie` header to Kratos, fetches the flow JSON, projects it into Askama view-models (`flow_json::project` in `src/flow_json.rs`; `GroupedNodes`, `InputView`, `ScriptView` in `src/flow_view.rs`), and renders a form whose `action` points directly back at Kratos's public API. Submissions go browser → Kratos; Kratos sets/clears the session cookie and 303s back to Forseti's `ui_url` for the next step.

Kratos returns 404/410 when a flow ID is unknown or expired and 403 when a settings flow needs a privileged re-auth. Both are surfaced as `FlowFetch::Gone` / `FlowFetch::PrivilegedRequired` (`src/backend/identity.rs:242`) and trigger a clean restart — handlers redirect the browser back to Kratos's `/self-service/<kind>/browser` init endpoint, preserving `return_to` / `aal` / `refresh`. The page URL of a running flow carries only `?flow=<id>`, so for login, registration, recovery and verification `FlowFetch::Gone` and `FlowOutcome::Reinit` carry the expired flow's own `return_to`: Kratos puts it in `error.details.return_to` of the 410, which it answers only after checking the flow's CSRF cookie. `restart_return_to` (`src/auth/mod.rs`) uses it when the query has none and `safe_return_to` leaves it unchanged, so reloading a stale sign-in page keeps the app's OAuth request. A 404 or 403 carries none, and settings pages always start over at their own path.

Forseti's own CSRF (a double-submit cookie token, `src/csrf.rs`) only protects Forseti-owned POST endpoints (`/logout`, settings revocation, oauth consent submit). Kratos forms carry their own `_csrf` hidden input rendered straight from the flow JSON — Kratos validates it itself.

### Native identity build

With `--features identity-native` the same handlers (`src/auth/*`, `src/settings/*`) render the same templates, but `IdentityImpl` is `NativeBackend` (`src/identity_native/mod.rs`) and the flows live in Forseti's `identity_flows` table. Each flow is stored as a row with a JSON context; `flow_document` (`src/identity_native/flows.rs:1009`) builds a Kratos-shaped document from it (`src/identity_native/ui.rs`) and `get_flow` (`src/identity_native/backend.rs:76`) runs it through the same `flow_json::project`, so node names, states and message ids match the Kratos fixtures in `tests/fixtures/kratos_flows/`.

Shared machinery, used by every flow below:

- **Routes** (`router`, `src/identity_native/routes.rs:46`, mounted in the CSRF-protected public router): `GET /self-service/{kind}/browser` (`init`, `src/identity_native/routes.rs:171`) creates a flow and 303s to `/{kind}?flow=<id>`; `POST /self-service/{kind}?flow=<id>` (`submit`, `src/identity_native/routes.rs:358`) handles the form; `GET /self-service/{verification,recovery,logout}` (`link`, `src/identity_native/routes.rs:205`) serves the mail link, the admin recovery link and logout; `GET /self-service/methods/oidc/callback/{provider}` (`callback`, `src/identity_native/routes.rs:303`) takes the upstream provider's redirect back (see [Upstream sign-in (native build)](#upstream-sign-in-native-build)). Every path except the callback's provider segment is literal; there is no `{kind}` parameter. `flow_init_url` returns the relative init URL (`src/identity_native/backend.rs:72`), so the handlers' redirects land on Forseti.
- **Init** (`init_flow`, `src/identity_native/flows.rs:768`): `return_to` is kept only when `safe_return_to` leaves it unchanged and it fits 8192 bytes (`RETURN_TO_MAX_BYTES`, checked in `init`), enough for an `/oauth/login` URL whose Hydra login challenge carries an `id_token_hint`; a longer one is dropped. Login, registration, recovery and verification flows are bound to the SHA-256 of the browser's `forseti_csrf` token; settings flows to the session and identity.
- **Submit** (`submit_flow`, `src/identity_native/flows.rs:1171`): `check` (`src/identity_native/flows.rs:868`) loads the flow and compares kind, expiry and binding; the form's `csrf_token` is checked with `csrf::verify_csrf`; then `dispatch` (`src/identity_native/flows.rs:519`) hands a provider submit on a login, registration or settings flow to `flows/upstream.rs` and everything else to the per-kind module. The engine returns a `SubmitOutcome` (show the flow again, or redirect with cookies), the audit rows, and an optional after-effect; the route writes the audit rows with the request's `AuditCtx` and runs the after-effect. A flow that timed out unfinished and is bound to this browser (`Checked::TimedOut`) goes to its kind's init URL with its `return_to` (`restart_url`), which starts a new flow or sends a signed-in browser on; the verification flow of a provider sign-up goes to the registration init URL, since no identity exists to mail a code to. Refresh and second-factor login flows, bound to a session as well, restart too, without their `refresh` and `aal`. `get_flow` reports the `return_to` in the same cases only. Every other expired flow (finished, another browser's, opened with an admin recovery code, or without a browser binding, as settings flows, bound to a session, and address-change flows, bound to an identity, are) and a missing one go to `/error?id=self_service_flow_expired`, a foreign one that has not expired to `/error?id=security_csrf_violation` (`src/identity_native/errors.rs`).
- **Sessions** (`src/identity_native/session.rs`): `create` (`:179`) issues the `forseti_session` cookie (`__Host-` prefixed on https), `step_up` (`:335`) raises the AAL and rotates the token, `refresh` (`:359`) records an AAL1 method, so it advances `authenticated_at`, rotates the token and keeps the AAL. Both go through `record_method`: a session that is AAL1 before the write gets `expires_at` at now plus the lifespan, one already at AAL2 keeps its `expires_at` whatever the method (NIST SP 800-63B-4 5.1 and 2.2.3), and the caller's cookie `Max-Age` is the time left. The method list keeps the newest entry per method and AAL, so one method at AAL1 and at AAL2 are both kept. Each stored method carries an optional provider id (set for `oidc`). `whoami` (`:476`) answers `InsufficientAal` for an AAL1 session of an identity with TOTP or a security key, which drives the existing step-up (Kratos's `highest_available`). A verified address is no second factor: Kratos's `code.mfa_enabled` has no counterpart (NIST SP 800-63B-4 §3.1.3.1). The same section rules out sign-in by emailed code; `code_passwordless_enabled` offers it as a deliberate deviation, off by default.
- **Mail**: codes and their outbox rows are written in one transaction (`send_code`, `src/identity_native/codes.rs`); `spawn_worker` (`src/identity_native/mail.rs`) renders each row through `MailTemplates` (`src/identity_native/mail_templates.rs`) and sends it through `EmailSender`, which calls `Transport::send_multipart` (HTML plus text) or `Transport::send_text` when the template level has no HTML part (`src/mailer.rs`; one `Transport` is built at boot in `build_state` and shared with the invite, claim-email and domain-challenge sends). The locale is decided at enqueue by `mail_locale`: the identity's `preferred_language`, else the locale of the request (`RequestMeta`, built by the route from `ReqLocale`), else `en` (the dashboard's `verify_known_email` has no request); it is sealed in the payload, and a payload without one renders in `en`. A provider sign-up mails a code before any identity exists (`send_signup_code`, `src/identity_native/codes.rs`), so code and outbox rows may carry no identity and use the request's locale. `Transport::send` keeps polymail's `SendError` as the source of its error; for a notice, `mailbox_refused` looks in a `HardBounce` for an enhanced status that names a dead mailbox, and `record` then abandons the row after that one try. A code mail retries whatever the error.
- **Flow hooks** (`[[identity.hooks]]`, `src/identity_native/hooks/`): every registration, login, settings, recovery and verification completion point calls `completion::blocking` and `completion::queue` (`src/identity_native/flows/completion.rs`) with the flow kind and the method (registration `password`, `passkey`, `oidc`; login `password`, `passkey`, `oidc`, `code`, and for the second factor `totp`, `lookup_secret`, `webauthn`; settings `profile`, `password`, `totp`, `lookup_secret`, `webauthn`, `passkey`, `oidc`; recovery and verification `code`). `blocking` runs the matching blocking `after` hooks in config order through `run_hooks` while the request holds no DB connection, transaction or row lock. An interrupt (a `can_interrupt` hook answering a 4xx other than 429, or 501, with Kratos's `messages` body) saves the messages on the flow, each under the node its `instance_ptr` names (`#/traits/email` is `traits.email`; `#/`, an empty pointer, or a node the screen does not show or shows hidden puts it on the flow) with id 0, so the text is shown as sent, and 303s to the flow's page. Any other failure 303s to `/error?id=webhook_request_failed` (`src/identity_native/errors.rs`) and leaves the flow unfinished. `queue` writes the async hooks' outbox rows once the completion's writes are stored, never after a stop. Login hooks run after the credential check and before the session is stored, with the session as it will be stored in `ctx.session` (`session::stepped` for a step-up); a stop issues no session or leaves the session at AAL1, leaves the checked credential spent (TOTP step, backup code, mailed code, WebAuthn challenge and counter), and, for a password, clears the failure charge as a correct password does. After the hooks pass, a password sign-in re-checks the identity and credential version under the row lock as before, a passkey, code or provider sign-in re-reads the identity and refuses one no longer active and verified with 4000006, and every sign-in and step-up but the password one checks that the identity still holds the credential it used (the verified address a code went to, the WebAuthn key, the TOTP or backup-code credential), else answers `/error?id=self_service_flow_expired` with no session or no step-up. A concurrent save of the flow does not drop interrupt messages: the flow is reloaded and they are saved again, up to three times. Refresh flows run no hook. Registration runs `can_interrupt` hooks before the identity is stored, with `ctx::unsaved_registration` (id `00000000-0000-0000-0000-000000000000`); the other blocking hooks run after it is stored and, for a password or passkey sign-up, after the verification code is queued, and before the session. A failure there keeps the identity, issues no session and still writes `identity.created`. A registration ctx carries no session. A provider sign-up from a login flow fires registration hooks, a provider sign-in on a registration flow fires login hooks, and sign-in-to-link fires the login hooks of the method that signed in; the link it lands on (`provider_link_landing`) fires nothing.
  - Settings (`settings::before_change` and `after_change`, `src/identity_native/flows/settings.rs`): `can_interrupt` hooks run before the change is stored, the other blocking hooks after it is stored and before the flow is marked `success`, then the async hooks are queued. Each runs with `ctx.session` the submitting session and `ctx.identity` the identity as it will be: a profile save carries the new names and the current address (an address change is applied by its verification code), a credential change the identity row as it is; no credential material is in the ctx. Methods: profile save `profile`; password change and the first password on a recovery handoff `password`; TOTP enrolment and unlink `totp`; backup-code confirm and disable `lookup_secret`; security key add and remove `webauthn`; passkey add and remove `passkey`; provider link (`settings_callback`) and unlink (`settings_start`) `oidc`. Generating backup codes stores nothing and fires nothing. After the `can_interrupt` hooks pass, the session must still be live (else the settings sign-in) and, for every change but a names-only profile save, within the privileged window (else the refresh login); the store's writer check (`store::admit`) and the per-change checks re-check the rest (a taken address, an existing TOTP, the backup codes still on the flow, the last sign-in method, a removed key or link). A stop there stores nothing and sends no notice. A failure of a later blocking hook keeps the change, its notice, audit row and cookies (a TOTP or first security key step-up), marks the flow `success`, queues no async hook and 303s to `/error?id=webhook_request_failed`.
  - Recovery (`check_code`, `src/identity_native/flows/recovery.rs`): all blocking hooks run once the code is accepted (spent, the address marked verified, a never-verified identity reset) and before the flow is finished and the session issued, with `ctx.identity` the identity the session would be for (after a reset, the new one) and no `ctx.session`, as in Kratos. A stop issues no session and no handoff and sends no `RecoveryCompleted` notice; the spent code, the verified address, the revoked sessions and a reset stand, the after-effect of a mailed code still runs (it ends the OP sessions and grants, or deletes a reset identity), and every stopped mailed recovery writes `password.recovered` marked failed. After the hooks pass the identity must still be active and hold the address, else `/error?id=self_service_flow_expired`. Async hooks are queued once the session is stored. An admin-minted code fires the same hooks when it is entered.
  - Verification (`completed`, `src/identity_native/flows/verification.rs`): all blocking hooks run once the address is verified and the flow is `passed_challenge` (or finished, for a reset), with `ctx.identity` the identity that now holds the verified address and no `ctx.session`, as in Kratos. This covers a code entered with the identity's session, one entered without it (including the never-verified reset, whose ctx is the new identity) and an address change (the new address, after the old one is notified). The verification stands whatever the hooks answer: an interrupt shows the messages on the verification flow, a failure 303s to `/error?id=webhook_request_failed`, and the audit row and a reset's after-effect still go out; async hooks are queued only when the blocking ones pass. A provider sign-up's code fires the registration hooks instead; the mail link (`GET /self-service/verification?flow=&code=`) only prefills the code.
  - `before` hooks (`open_flow`, `src/identity_native/flows.rs`): every blocking `before` hook of the kind runs, in config order and holding no DB connection, against the flow as it will be stored (`ctx::before`: `flow`, `request_*`, no `identity` or `session`), all within 20 s of the request's start (`RequestMeta::hooks_until`, `completion::within`; past that they count as failed), and the row is inserted only when they pass. Flows that run them: every init (`init_flow`: login, including refresh and second-factor flows, registration, recovery, verification; settings through `create_settings_flow`), the recovery handoff's settings flow, the login flow sign-in-to-link starts and the registration flow a provider callback moves to (email needed, or a refused sign-up showing 4000007), as Kratos's `NewLoginFlow`, `NewRegistrationFlow` and settings `NewFlow` run them. Follow-up verification flows (after a sign-up, an address change, a provider sign-up by typed address) and the admin recovery-code flow run none, as Kratos's post-hook verification flows. A refusal stores no flow: `init_flow` answers `InitOutcome::Refused`, a callback step `SubmitOutcome::Refused`, and the route renders the error page directly (`hook_refusal_page`, `src/auth/error.rs`): `403` with the messages as sent for an interrupt, `502` with `webhook_request_failed` for a failure, no redirect and no flow cookie (the CSRF middleware's cookie is set as on any response). A handoff's `before` hooks get what the recovery's `after` hooks left of the 20 s. A refused recovery handoff keeps the recovery session and 303s to `/settings/password`, whose own settings init runs the hooks again. Init routes run the hooks after their per-IP limiter (and the registration limiter) admits the request.
  - SAML (`run_flow_hooks`, `src/identity_native/flows/external.rs`, called by `src/saml/flow.rs`): before a just-in-time identity is created, the `can_interrupt` `registration` hooks for method `saml` run with the zero identity id; at the sign-in, for a just-created identity the other blocking `registration` hooks run without a session, then the blocking `login` hooks with the session as it will be stored, then the session is stored and the async hooks of both are queued. The blocking hooks go through `completion::within`: 20 s for a sign-in, or 10 s before the identity is created and 10 s after it. `ctx.flow` stands for the SAML round trip: its id is the state nonce of `/sso/{slug}`, its `request_url` and `ctx.request_url` the callback URL without `code`. Without a matching hook the callback issues the session through `establish_browser_session` as before. A refusal issues no session (and, before creation, creates nothing), writes `saml.login.failed` with reason `hook_interrupted` or `hook_failed`, and renders the same error page. The `/sso/confirm` link leg issues no session and fires nothing.
  - Admin actions, CLI verbs, `verify_known_email` and account deletion go through the backend, not a flow, and fire nothing.
- **Never verified**: `identities.first_verified_at` is set the first time the address is proven (a mailed code, or a verified creation) and never cleared. It gates TOTP enrolment, backup codes and provider links, and decides whether a recovery, or a verification code entered without the identity's session, resets the account (Recovery and Verification, native build, below).

### Registration

`GET /registration` — `registration` handler at `src/auth/registration.rs:33`.

If the user already has a session, the handler short-circuits to `safe_return_to(query.return_to, "/")` (`src/web.rs:41`). Otherwise:

- No `?flow=` → 302 to `<kratos_public>/self-service/registration/browser?return_to=...` (`flow_init_url`, `src/ory/kratos_backend.rs:83`). Kratos creates the flow, sets the continuity cookie, and 303s back to `/registration?flow=<id>`.
- `?flow=<id>` present → fetch the flow JSON (`get_flow`, `src/ory/kratos.rs:64`) and render `templates/registration.html` via `render_registration` (`src/auth/registration.rs:76`).

The template renders a single form whose `action` is Kratos's `<kratos_public>/self-service/registration?flow=<id>` (extracted by `flow_json::project` at `src/flow_json.rs:37`). Kratos's `selfservice.flows.registration.after.<method>.hooks: [session]` (`infra/kratos/kratos.yml`) auto-logs the new identity in for every method, so the browser lands on `/` immediately after a successful submit. Each method also ships a `web_hook` that fires Forseti's `/internal/audit/kratos?action=identity.created` receiver (on the internal listener — `[internal].bind`, defaults to `127.0.0.1:8081`) to record the event in the audit log. The Default-org floor is applied lazily on the user's first authenticated request — see "Default floor on first authenticated request" below.

Kratos's progressive-registration mode means the form shape depends on which step the user is at — the first POST returns the same flow with additional method groups (password, passkey, webauthn). The template handles both shapes via `GroupedNodes::from_flow`.

#### Password registration

Profile fields (`traits.email`, `traits.name.first`, `traits.name.last`) come back in the `default` group; the password input + submit live in the `password` group. The template renders them as one combined form (`templates/registration.html:31-72`).

#### Passkey / WebAuthn registration

If Kratos's `passkey` or `webauthn` method is enabled (it is — `infra/kratos/kratos.yml:41-57`), the flow JSON includes a `<script>` node pointing at `<kratos_public>/.well-known/ory/webauthn.js`. Forseti collects those via `Flow::webauthn_scripts` (`src/flow_view.rs:163`) and renders them verbatim, then includes `templates/partials/webauthn_helper.html` which:

1. Disables a passkey create button, with an inline note, when its creation options demand a platform authenticator and the browser reports none. Without WebAuthn support, it disables every passkey and security-key button.
2. Surfaces the first `DOMException` among the values Kratos's script logs into a visible banner above the form (Kratos's `webauthn.js` swallows them into `console.error`).

The trigger button's `onclick` comes straight from Kratos (`InputView::onclick`, `src/flow_view.rs:12`) — either a legacy literal JS string or the `onclickTrigger` enum mapped to `window.<name>(event)`.

#### OIDC / social registration

The Kratos config ships OIDC providers commented out (`infra/kratos/kratos.yml:60-90`) — no real credentials in the playground. When enabled, providers surface as `groups.oidc` and the template renders one button per provider beneath an "Or continue with" divider (`templates/registration.html:75-86`). Submitting redirects the browser through Kratos's OAuth dance with the upstream IdP; the same `session` hook auto-logs the resulting identity in.

**What the upstream email is worth.** The pinned jsonnet mappers (`forseti-config/src/modify.rs`) decide this, and there are two shapes. All four supported providers gate the `email` trait on `claims.email_verified`, so an address the upstream didn't verify never becomes a trait — the identity schema requires `traits.email`, so registration fails validation and Kratos re-renders the form for the user to supply an address themselves. Apple, and Google for `@gmail.com` addresses or tokens carrying `hd` (Workspace), additionally emit `identity.verified_addresses`, which Kratos honours in `processRegistration` to store the address already-verified; any other Google address, and GitHub and Microsoft, go through `/verification`.

Two things to hold onto when touching this. Kratos merges mapper traits with the user-submitted registration form and the *form* wins, which is why `verified_addresses` must sit behind the same gate as the trait — ungated, an address the user typed on the bounce-back form would match it. And the carry-over runs at identity creation only: it does nothing on login, nothing on linking a provider to an existing identity, and nothing retroactive.

```mermaid
sequenceDiagram
    participant U as User
    participant B as Browser
    participant P as Forseti
    participant K as Kratos

    U->>B: navigate /registration
    B->>P: GET /registration
    P->>K: whoami (cookie)
    K-->>P: 401 (no session)
    P-->>B: 302 /self-service/registration/browser
    B->>K: GET /self-service/registration/browser
    K-->>B: 303 /registration?flow=abc (Set-Cookie: csrf)
    B->>P: GET /registration?flow=abc
    P->>K: GET /self-service/registration/flows?id=abc (cookie)
    K-->>P: flow JSON (ui.nodes, methods)
    P-->>B: rendered form (action=kratos)
    U->>B: fill email + password, submit
    B->>K: POST /self-service/registration?flow=abc
    K->>K: create identity, run after.password hook=session
    K-->>B: 303 / (Set-Cookie: ory_kratos_session)
    B->>P: GET /
    P->>K: whoami
    K-->>P: session
    P-->>B: dashboard
```

Edge cases:

- Validation errors (password too short, email taken) come back on the same flow with `messages` on individual nodes; rendered inline beside each input.
- Expired flow (10m, `infra/kratos/kratos.yml:119`) → `FlowFetch::Gone` → restart redirect with the flow's `return_to`.
- Unverified email after registration: the `session` hook lets the user in regardless, but `Session::needs_verification` (`src/backend/identity.rs:350`) drives a banner on the dashboard pointing at `/verification`.
- CSRF violation on submit → Kratos redirects to `/error?id=<error_id>` (`flows.error.ui_url`, `infra/kratos/kratos.yml:93-94`), handled by `error_page` (`src/auth/error.rs:36`).

#### Native build

`GET /self-service/registration/browser` and `POST /self-service/registration` sit behind the `[auth].registration_*` limiters. `submit` (`src/identity_native/flows/registration.rs:30`) has two steps, as Kratos's progressive registration: step 1 (`profile`, `:81`) validates and stores the traits on the flow, leaving out a value over its limit (names 256 characters, the address 320) while keeping its message; step 2 (`credential`, `:96`) checks the password policy (length, similarity to the address, optional breach check), hashes it with Argon2id and inserts the identity and its password credential in one transaction (`store::create_with_first_credential`, `src/identity_native/store.rs:475`). A taken address gives message 4000007 and returns to step 1. Step 2 also takes a passkey instead of a password: a non-empty `passkey_register` goes to `passkey_signup` (`:120`), which applies the same step and traits guard, takes the flow's passkey ceremony, verifies the registration and creates the identity with the uuid sealed in the ceremony as its id (it is the passkey's user handle) together with its key row. A failed ceremony or an already registered credential id gives 4040002 and creates nothing. Both paths end in `create_account` with their method (`password` or `passkey`) on the session and in `identity.created`, which runs the registration hooks around the insert (Flow hooks, above). `verification` then creates a verification flow in `sent_email` with the same `return_to` and queues the code mail, and an AAL1 session is issued. The registering browser holds the new session, so its code only verifies; the same code entered in another browser resets the identity, drops the `return_to` and sends that browser to recovery without a session (Verification, native build, below), so an OAuth authorization started in the registering browser is not completed and the client asks again. The route sets the session cookie, writes `identity.created` and 303s to `/verification?flow=<id>`. Both steps carry the configured providers' `provider` submits (message 1040002); a sign-up through one of them is described under [Upstream sign-in (native build)](#upstream-sign-in-native-build).

A registration submit from a browser that holds a live session gets, after the CSRF check, the redirect the init gives that browser (`signed_in_detour`, `src/identity_native/flows.rs`): a 303 to the flow's `return_to`, else `/`. Nothing is created or mailed, no session is issued, no audit row is written, and the flow is unchanged.

With `[identity].registration_enabled = false` (`IdentityBackend::registration_enabled`, answered from config on the native build and `true` on the Kratos build) `init_flow` (`src/identity_native/flows.rs`) answers a registration init with a 303 to `/error?id=self_service_flow_disabled` before the signed-in redirect, and `submit_flow` answers every registration submit the same way before it loads the flow (`Dispatch::SignIn`), so a flow opened before the switch went off can't finish its password, passkey, provider or email-needed step. The error is Kratos's `ErrRegistrationDisabled` ("registration flow disabled", "Registration is not allowed because it was disabled.", `src/identity_native/errors.rs`). The login page, `/o/{slug}`, `/join/confirm` and `/invite/accept` ask the same method and drop their registration links, the last three offering sign-in instead (plain `/login` on the `/o/{slug}` fallback), and the four `/claim-email` handlers redirect to `/login`.

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as Forseti
    participant DB as Forseti DB

    B->>P: POST /self-service/registration?flow=abc (traits)
    P->>DB: save traits on flow
    P-->>B: 303 /registration?flow=abc (password step)
    B->>P: POST /self-service/registration?flow=abc (password)
    P->>P: can_interrupt hooks (zero identity id)
    P->>DB: identity + credential (one transaction)
    P->>DB: verification flow, code + outbox row
    P->>P: other blocking hooks
    P->>DB: session, async hook rows
    P-->>B: 303 /verification?flow=def (Set-Cookie: forseti_session)
```

### Login

`GET /login` — `login` handler at `src/auth/login.rs:42`.

The handler accepts three meaningful query params: `flow`, `return_to`, `aal`, `refresh`. The short-circuit in `login` skips the rest if the user already has a session, except in two carve-outs:

1. `aal=aal2` requested but the current session is at `aal1` (step-up). This fires for an OAuth client's `acr_values`, **and** for the 2FA enforcement bounce — any enrolled identity whose AAL1 session is 403'd by Kratos's `session.whoami.required_aal: highest_available` gets redirected here by `RequireSession` (see [AAL enforcement model](#aal-enforcement-model) below). Without this carve-out the user would loop between the protected page (or `/oauth/login`) and `/login`.
2. `refresh=true` (privileged-session re-auth bouncing back from `/settings/password` or similar). Without this the user would livelock at `privileged_session_max_age`.

Both fall through to `flow_init_url` (`src/ory/kratos_backend.rs:83`) so Kratos starts a flow that demands the appropriate credential.

Render path matches registration: render `templates/login.html` via `render_login` (`src/auth/login.rs:123`). The flow JSON's `action` URL points at `<kratos_public>/self-service/login?flow=<id>` and the form submits directly.

Kratos's `selfservice.flows.login.after.{password,passkey}.hooks` (`infra/kratos/kratos.yml`) fires Forseti's `/internal/audit/kratos?action=auth.login` receiver (on the internal listener — `[internal].bind`, defaults to `127.0.0.1:8081`) on successful primary-credential auth. AAL2 step-up methods (`totp`, `lookup_secret`, `webauthn`) intentionally don't fire — they're an upgrade on an existing session, not a fresh sign-in.

#### Password login

`groups.default` carries the `identifier` (email) input and the hidden CSRF token; `groups.password` carries the password field + submit. A "Forgot password?" link to `/recovery` is hand-rendered next to the password label (`templates/login.html:81`).

#### Passkey / WebAuthn login

Same shape as registration — the flow JSON contains the helper script node plus a trigger button whose `onclick` calls `window.oryPasskeyLogin()` / `window.oryWebAuthnLogin()`: `flow_json` builds the call from the node's `onclickTrigger` name and passes no arguments (`src/flow_json.rs:192`). The buttons stay enabled without a platform authenticator, because a phone or a USB key can hold the passkey; `webauthn_helper.html` disables them only without WebAuthn support.

#### OIDC login

Same `groups.oidc` rendering as registration. Clicking a provider button POSTs to Kratos which redirects to the upstream IdP and back.

#### Code-method login

`infra/kratos/kratos.yml:31-34` has `code` enabled, so the login flow can offer a "send me a magic link" shortcut as a single submit button in `groups.code` (rendered at `templates/login.html:39-41`). Kratos handles the email + return roundtrip; Forseti just renders whatever's in the flow.

#### 2FA / AAL2 step-up

When an OAuth client requests `acr_values=aal2` (handled in `oauth_login`, `src/oauth/login.rs:31` — out of scope for this section), or when something else demands a stronger session, the user lands on `/login?aal=aal2&return_to=...`. The handler forces Kratos to issue a fresh login flow with `aal=aal2` in the init URL (`src/ory/kratos_backend.rs:83`). Kratos then renders TOTP / lookup_secret / webauthn nodes in `groups.other` (no dedicated group slot — they fall through `GroupedNodes::from_flow` at `src/flow_view.rs:99`). The template's `groups.other` branch (`templates/login.html:99-117`) renders these generically.

#### AAL enforcement model

The reference Kratos config sets both `session.whoami.required_aal: highest_available` and `selfservice.flows.settings.required_aal: highest_available` (`infra/kratos/kratos.yml:14,125`). That makes the step-up above mandatory for any enrolled identity, not just when an OAuth client asks for it:

- **whoami 403 → step-up.** With `whoami.required_aal: highest_available`, Kratos returns 403 for an AAL1 session whenever the identity has a second factor enrolled. The `RequireSession` extractor (`src/extractors.rs:31`) maps that 403 to a 303 redirect at `/login?aal=aal2&return_to=<path>`, built by `aal2_step_up_url` (`src/auth/mod.rs:33`). So a password-only login bounces to the step-up the first time it touches any protected page. A user with no second factor stays at AAL1 and is never bounced.
- **settings demands AAL2.** With `settings.required_aal: highest_available`, an AAL1 session can't open the settings flow at all once the identity is enrolled. This is the bypass-closer: without it, an AAL1 session (password-only, or an email-recovery session) could open `/settings/2fa` and *remove* the second factor, dropping the identity's highest-available AAL back to `aal1` and defeating enforcement. With it, you must already be AAL2 to touch any credential.
- **OAuth bridge.** A login through `/oauth/login` for an enrolled user hits the same whoami 403 path, so the step-up is forced even when the RP didn't send `acr_values=aal2`.

Enforcement is entirely Kratos config — Forseti only translates the 403 into a redirect. The exception is `/admin/*`, which runs its own AAL2 check in code (`src/admin/mod.rs::require_admin`) regardless of Kratos config.

```mermaid
sequenceDiagram
    participant U as User
    participant B as Browser
    participant P as Forseti
    participant K as Kratos

    U->>B: navigate /login
    B->>P: GET /login
    P-->>B: 302 /self-service/login/browser
    B->>K: GET /self-service/login/browser
    K-->>B: 303 /login?flow=abc
    B->>P: GET /login?flow=abc
    P->>K: GET /self-service/login/flows?id=abc
    K-->>P: flow JSON
    P-->>B: rendered form

    alt password
        U->>B: identifier + password, submit
        B->>K: POST /self-service/login?flow=abc
        K-->>B: 303 / (Set-Cookie: session aal1)
        Note over B,K: enrolled user → next protected page<br/>whoami 403 → /login?aal=aal2 step-up
    else passkey
        U->>B: click "Sign in with passkey"
        B->>B: webauthn.js navigator.credentials.get()
        B->>K: POST /self-service/login?flow=abc (credential)
        K-->>B: 303 / (Set-Cookie: session aal1)
    else OAuth client demanding aal2
        B->>P: GET /login?aal=aal2&return_to=/oauth/login?...
        P->>K: init flow with aal=aal2
        K-->>B: 303 /login?flow=xyz (TOTP/webauthn nodes)
        U->>B: TOTP code, submit
        B->>K: POST /self-service/login?flow=xyz
        K-->>B: 303 return_to (Set-Cookie: session aal2)
    end
```

Edge cases:

- Already-signed-in + plain `/login` → redirect to `safe_return_to` (`src/web.rs:41`). `safe_return_to` rejects scheme-relative URLs, embedded backslashes, and any absolute URL whose origin doesn't match `cfg.self_.url` — open-redirect defence.
- Flow expired (10m, `infra/kratos/kratos.yml:116`) → `FlowFetch::Gone` → restart with the flow's `return_to`.
- Wrong password → flow re-renders with `messages` on the password node.
- Account doesn't exist → Kratos returns a generic "credentials invalid" message on `flow_messages` (no user enumeration).

#### Native build

`POST /self-service/login` is limited per client IP (`[identity].login_ip_rate_per_minute` / `_per_hour`). `init_flow` (`src/identity_native/flows.rs:841`) creates one of three flows, and `submit` (`src/identity_native/flows/login.rs:68`) picks the matching path:

- **Password** (no session): `password_login` (`:272`). The per-address attempt counter is checked before the lookup (each `KeyedQuota` in `Limiters`, `src/identity_native/mod.rs`, tracks at most `rate_limit::MAX_KEYS`, 100,000 keys; `rate_limit::sweep_all` drops expired ones every 60 s); unknown address and wrong password both run one Argon2 verify and answer 4000006; an unverified address answers 4000010, only after the password verified. On 4000010 `templates/login.html` links to `/verification` with the flow's `return_to`; that browser holds no session for the account, so entering the mailed code there verifies the address and resets the account, the `return_to` is dropped, and the password is then set through recovery. Success marks the flow spent and issues an AAL1 session (`[{password, aal1, now}]`) in one transaction under the identity row lock (`issue_after_password`), only while the identity is active and its password credential still has the version read before the verify; a password change or recovery (`store::verify_recovered` bumps the version) committed in between answers 4000006 with audit reason `stale`, refunds the attempt and leaves the flow usable. Then it audits `auth.login`.
- **Code** (no session, `method=code`, only with `[identity].code_passwordless_enabled`; without it the submit answers 4010002 like any non-password method): `code_login` in the same file. The password screen then carries a `method=code` submit (label 1010015) that `templates/login.html` renders under the credential form. An `identifier` takes recovery's path, `verification::request_code` with purpose `login`: the per-address mail limiter is charged first, the address is looked up only when it admits, and an active identity with a verified address gets a code bound to the login flow and its `login_code` mail (no link) in one transaction; any other address, or a refused limiter, gets `retire_code`. Every address moves the flow to `sent_email` and sees the same page: message 1010014, the identifier hidden, a hidden `method=code`, the `code` input (label 1070013), the `method=code` submit (1070009, the primary button) and `resend=code` (1070008), which asks again. A `code` without `resend` is checked by `use_login_code` (8 characters, 5 attempts per code, the per-address `code_guesses` limiter; wrong codes answer 4010008 and never touch `identity_auth_failures`); a match on an identity that is still active and holds that verified address marks the flow spent, issues an AAL1 session with method `code` and audits `auth.login`. An identity with a second factor then steps up as after a password.
- **Second factor** (`aal=aal2` on an AAL1 session): `second_factor` (`:701`) takes `totp_code`, `lookup_secret` or a security-key assertion in `webauthn_login`, counted per identity. A TOTP step at or below the last accepted one is refused (`consume_totp`, `:789`); a backup code is marked used with a compare-and-swap (`consume_lookup`, `:815`). `lookup::match_unused` compares every row of the set in constant time: a `sha256:` row against the hash of the entered code, any other row against its MAC under every `cookie_secret` entry. Success calls `session::step_up`, which raises the session to AAL2, moves it to a new token and restarts its lifespan; no `auth.login` row, as on the Ory build. The screen offers no code, and `method=code` here answers 4010002. For an identity with no second factor the flow carries only message 1010004.
- **Refresh** (`refresh=true` on a session): `refresh` (`:575`) takes the password of the session's identity, checked by `verify_current_password` (`:537`: the per-address limiter, the password failure count, one Argon2 verify), or `refresh_passkey` (`:627`) one of its passkeys, and `reauthenticated` (`:138`) calls `session::refresh`: the same session gets a new `authenticated_at` and a new token in the `Set-Cookie`, and keeps its AAL; an AAL1 session's `expires_at` moves to now plus the lifespan, an AAL2 session keeps its `expires_at` and the cookie's `Max-Age` is the time left; then it audits `auth.login`. When a concurrent step-up or re-authentication moved the token first, the submit redirects without a cookie if the session's `authenticated_at` is at or after the moment this submit began, and to `/error?id=self_service_flow_expired` otherwise. The refresh screen also offers the configured `oidc` providers linked to the identity (see [Upstream sign-in (native build)](#upstream-sign-in-native-build)).

**WebAuthn.** `NativeBackend.webauthn` is the relying party built from `[self].url` (`relying_party`, `src/identity_native/webauthn.rs:335`): `Some` for https or `http://localhost`, else `None`, and then no WebAuthn node is emitted anywhere. Each render mints the challenge its screen needs (`offer_ceremonies`, `src/identity_native/flows.rs:1297`, through `offer`, `src/identity_native/webauthn.rs:84`): the options JSON goes into the flow document, and the webauthn-rs state is sealed onto the flow row with its mint time, bound to the flow id and to one of two slots (passkey, key). A slot is reused for 300 seconds, then the next render mints it again (`REMINT_AFTER`). A submit calls `take` (`:126`) first, which clears the slot and saves the flow before anything is verified, so a challenge is used once, and accepts one minted less than 600 seconds ago (`ACCEPT_FOR`), if the flow hasn't expired first. The options carry a `timeout` of 300 seconds, so a prompt opened when the page loads fits that window. Sign-in, re-authentication, sign-up, security keys and settings share both limits.

| Screen | Nodes | Trigger in `static/webauthn.js` | Submit |
|---|---|---|---|
| Login, first step | `passkey_login_trigger`, `passkey_login`, `passkey_challenge` | `oryPasskeyLogin` | `passkey_login` (`src/identity_native/flows/login.rs:438`) |
| Login, refresh, identity has a passkey | the same three; password inputs only with a password | `oryPasskeyLogin` | `refresh_passkey` (`:627`) |
| Login, AAL2, identity has a security key | `webauthn_login_trigger`, `webauthn_login` | `oryWebAuthnLogin` | `use_key` (`:838`) in `second_factor` |
| Registration, step 2 | `passkey_register_trigger`, `passkey_register`, `passkey_create_data` | `oryPasskeyRegistration` | `passkey_signup` (`src/identity_native/flows/registration.rs:120`) |
| Settings | `webauthn_register_displayname`, `webauthn_register_trigger`, `webauthn_register`, `webauthn_remove`, `passkey_register_trigger`, `passkey_settings_register`, `passkey_create_data`, `passkey_remove` | `oryWebAuthnRegistration`, `oryPasskeySettingsRegistration` | `keys_method` (`src/identity_native/flows/settings.rs:575`) |

The script reads the options from its node, calls `navigator.credentials.create` or `.get`, writes the result as JSON into the hidden field and calls `form.submit()`. That sends no submit button, so every submit path picks the WebAuthn branch by its non-empty field, whatever `method` says.

- **Passkey sign-in** (`passkey_login`): the user handle and credential id in the assertion are the client's until the signature verifies. The key row is loaded by credential id and must be kind `passkey` with `identity_id` equal to the user handle; then the per-identity passkey budget is charged (`passkey_budget`, `:432`; a throttled attempt answers 4000006 like a bad credential), the assertion is verified against the stored key (`finish_discoverable_authentication_v2`) and `keys::apply_use` (`src/identity_native/store/keys.rs:433`) stores the new counter with a compare-and-swap on the row version. Only after that are an inactive identity (4000006) and a never-verified address (4000010) refused. Success issues an AAL1 session with method `passkey` and audits `auth.login`; whoami still demands AAL2 from an identity with a second factor.
- **Security key** (`use_key`): shares the second-factor budget with TOTP and backup codes. The ceremony holds the key set as it was at render time, so after verification `record_use` (`:858`) loads the row again by credential id and requires the session's identity and kind `webauthn` before `apply_use`. Success continues into `step_up` with method `webauthn`.
- **Passkey re-authentication** (`refresh_passkey`): same re-read through `record_use` with kind `passkey`, then `session::refresh` on the same session.
- **Counters**: webauthn-rs refuses a counter that does not advance past the one in the stored key, and `apply_use` refuses one that does not advance past the row's `sign_count` (both 0 is accepted). Either way the audit reason is `counter`.

The password screen carries a `provider` submit (message 1010002) per configured provider; the second-factor screen carries none. The flow's `session_id` ties second-factor and refresh flows to the session that started them; another session's submit is refused as foreign. A submit on a login flow without a `session_id` from a browser that holds a live session gets, after the CSRF check, the redirect `init_flow` gives that browser (`signed_in_detour`, `src/identity_native/flows.rs`): a 303 to the flow's `return_to`, else `/`. No credential is checked, no session is issued, no audit row is written, and the flow stays unfinished; its page still renders. A `return_to` carrying an OAuth login challenge continues that challenge on the existing session.

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as Forseti
    participant DB as Forseti DB

    B->>P: POST /self-service/login?flow=abc (identifier, password)
    P->>DB: Argon2 verify
    P->>P: blocking login hooks (session not stored yet)
    P->>DB: issue session (aal1), async hook rows
    P-->>B: 303 return_to (Set-Cookie: forseti_session)
    Note over B,P: identity with TOTP: whoami InsufficientAal → /login?aal=aal2
    B->>P: POST /self-service/login?flow=xyz (totp_code)
    P->>DB: step_up: aal2, new token
    P-->>B: 303 return_to (Set-Cookie: forseti_session=new)
```

### Upstream sign-in (native build)

On the Ory build Kratos runs the provider round trip (see [OIDC / social registration](#oidc--social-registration) and [OIDC login](#oidc-login)). On the native build Forseti does, for the providers in `[[identity.oidc_providers]]`.

`Upstream` (`src/identity_native/upstream.rs:82`) is built at boot by `from_config` (`:129`) without network I/O. `authorize_url` (`:292`) derives the PKCE verifier and the nonce from `state` under the `upstream-pkce` key, so the browser carries nothing secret; `exchange` (`:328`) redeems the code: `oidc` through `discovery::exchange_code_with` and `id_token::verify_claims` (the provider's `id_token_signed_response_alg` when set, else RS256/384/512, PS256/384/512, ES384; ES256 only when pinned; `aud` must be the client alone and `azp`, when present, the client; the address is kept only with `email_verified` as `true` or the string `"true"`), GitHub through its token endpoint, `/user` and `/user/emails` (the address marked primary and verified). Discovery is cached for an hour and the JWKS for 10 minutes, with one forced key refresh per minute on an unknown `kid` and the stale copy served for 60 s after a failed refresh; each outbound request times out after 5 s. Links live in `identity_oidc_links`, primary key `(provider, subject)`, `UNIQUE (identity_id, provider)`.

**Start** (`start`, `src/identity_native/flows/upstream.rs:224`). `dispatch` sends here a submit with `method=oidc`, or without `method` but with `provider`, `link` or `unlink` (`is_upstream_submit`, `:117`):

- login password screen and registration: `hop` (`:456`) to the named provider;
- refresh login: `refresh_start` accepts only a configured `oidc` provider linked to the session's identity (GitHub or anything else: 4000006, no hop, nothing stored) and hops with `reauthenticate`, which adds `max_age=0`;
- second-factor login: 4010002;
- registration showing the email-needed screen: `email_needed_submit` (`:273`);
- settings: `settings_start` (`:374`).

`hop` stores a fresh random `state` in `Context.oidc_state` and the server's unix time in `Context.oidc_started_at` with a compare-and-swap save, sets the signed `forseti_upstream_state` cookie (`state_cookie`, `:62`: salt `forseti::identity::upstream-state::v1`, 600 s, `Path=/self-service/methods/oidc/callback`, `HttpOnly`, `SameSite=Lax`, `Secure` on https; payload `{p, k, f, s}`: provider, flow kind, flow id, `state`) and 303s to the authorization endpoint. An unconfigured provider or a failed discovery answers 9000002 on the flow, with no cookie and no audit row.

**Callback** (`callback`, `src/identity_native/routes.rs:309`, its own per-IP bucket of 60 per minute and 600 per hour; `upstream_callback`, `src/identity_native/flows/upstream.rs:549`). Checks, in order:

1. the provider in the path is configured;
2. the state cookie verifies and names this provider;
3. the query's `state` equals the cookie's (constant time);
4. the cookie's flow kind is login, registration or settings, and the flow passes `check` (binding, or session ownership for settings and refresh flows);
5. the flow's `oidc_state` equals `state` and is consumed, with `oidc_started_at`, in a compare-and-swap save (`consume_state`), so a replayed callback stops here;
6. `answer` (`:640`): for an `oidc` provider, `iss` must equal the configured issuer when present and must be present when discovery advertises `authorization_response_iss_parameter_supported` (RFC 9207); GitHub's is ignored;
7. no provider `error`, a non-empty `code`, and a successful exchange.

Failures of 1 to 5 go to `/error?id=security_csrf_violation`; a login or registration flow of this browser that timed out unfinished to its init URL with its `return_to`; a missing or otherwise expired flow to `/error?id=self_service_flow_expired`; `check`'s `NoSession` to `/login?return_to=/settings` and `Aal2Required` to the step-up. Failures of 6 and 7 put 9000002 on the flow and audit `auth.login_failed` (`issuer_mismatch`, `upstream_error`, `exchange_failed`). A response clears the state cookie only once checks 1 to 3 passed, whatever the outcome from there; a request that fails 1 to 3 leaves the cookie, so a cross-site request to the callback path cannot break the genuine callback (RFC 9700 4.2.4).

| Flow | Condition | Outcome |
|---|---|---|
| login or registration, flow without a `session_id` | the browser holds a live session | `signed_in_detour` after check 4, before check 5: 303 `return_to`, else `/`; nothing exchanged, created or linked, no session, no audit row, flow not spent |
| login or registration, no session | link exists, identity active, `first_verified_at` set | `linked_sign_in` (`:702`): flow spent, AAL1 session with method `oidc` and the provider, `auth.login`, 303 `return_to` |
| same | link exists, identity inactive | 4000006, `auth.login_failed` |
| same | link exists, never verified | 4000010, `auth.login_failed` |
| same | no link, provider-verified address, free, not on `[admin].allowed_emails` | `unlinked_sign_in` takes a token from each `[auth].registration_*` bucket of `POST /self-service/registration` (per client IP, then global; `rate_limit::SharedBuckets`), then `store::create_with_link` (identity verified, link, one transaction), `signed_up` (`:1109`): session, `identity.created` and `auth.login`, 303 `return_to` |
| same | no link, provider-verified address, a registration bucket empty | plain `429` with `Retry-After`, nothing created, no audit row, flow not spent |
| same | no link, address held by an active identity with `email_verified_at` set, not admin-allowlisted | `sign_in_to_link` (`:931`): flow spent, new login flow (same binding, `Context.identifier` and `Context.link_hint` set, `return_to` the link landing, below), the pending-link cookie, 303 to the login page, nothing linked, no audit row, no session |
| same | no link, address held by an inactive or unverified identity, admin-allowlisted, or the pending link over 1024 bytes | `refuse` (`:886`): flow spent, new registration flow (same binding and `return_to`) showing 4000007, `auth.login_failed`, no session |
| same | no link, no verified address | `email_needed` (`:1096`): flow spent, new registration flow with `ctx.email_needed` and the provider account sealed to it (purpose `flow-upstream`, bound to that flow id) |
| same | a concurrent callback linked the provider account first | 9000002 (`link_taken`), no session |
| refresh login | `oidc` provider, link owned by the session's identity, `auth_time` no earlier than `oidc_started_at` minus 60 s and no later than now plus 60 s (`fresh_login`) | `refresh_callback` (`:1170`): `login::reauthenticated` with `oidc` and the provider, new token in the `Set-Cookie`, lifespan restarted on an AAL1 session and kept on an AAL2 one, stored AAL kept, `auth.login` with `refresh: true`, 303 `return_to` |
| refresh login | another identity's or no link, not an `oidc` provider, missing `auth_time` or one outside that window, identity inactive | 4000006, `auth.login_failed` |
| refresh login | address not verified | 4000010, `auth.login_failed` |
| settings link | window still open, `first_verified_at` set, provider account free | `settings_callback` (`:1227`), `store::link_for` under `admit`: `identity.oidc.linked`, a `provider_linked` notice, flow `success` (1050001), 303 `return_to` |
| settings link | privileged window lapsed during the hop | 303 `/login?refresh=true&return_to=<page>`, nothing linked |
| settings link | provider account linked to another identity, or this provider already linked | 4000007 |
| settings link | never verified | 4000010 |
| settings link | SAML is the session's only first factor (`session::saml_only`) | 9000005 |

With `[identity].registration_enabled = false`, `unlinked_sign_in` creates nothing and skips the registration buckets. No address is a refusal. An admin-allowlisted address is refused as above. Otherwise it reads the holder with `store::row_by_email`: none is a refusal with reason `registration_disabled`, and a holder goes to `held_address`, the same function the `EmailTaken` answer uses, so an active holder with a verified address still gets `sign_in_to_link` and any other holder a refusal with `account_exists`. A refusal while closed is a 303 to `/error?id=self_service_flow_disabled` with its `auth.login_failed` row, not a new registration flow; the original flow is not spent. `signup_code_submit` answers the same redirect before it mails or spends a code, with `registration_disabled`. The linked rows of the table are unchanged, and SAML just-in-time creation (`admin_create_identity_verified`) doesn't read the switch.

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as Forseti
    participant DB as Forseti DB
    participant U as Upstream provider

    B->>P: POST /self-service/login?flow=abc (provider=google)
    P->>DB: ctx.oidc_state = state (compare-and-swap)
    P-->>B: 303 authorization endpoint (Set-Cookie: forseti_upstream_state)
    B->>U: sign in
    U-->>B: 302 /self-service/methods/oidc/callback/google?code&state
    B->>P: GET callback (state cookie)
    P->>P: cookie, state, flow check, consume oidc_state, iss
    P->>U: token request (code, PKCE verifier, client secret)
    U-->>P: ID token
    P->>DB: link_owner(google, sub)
    alt linked
        P->>DB: session (oidc, google, aal1)
    else no link, verified address
        P->>DB: create_with_link, session
    end
    P-->>B: 303 return_to (Set-Cookie: forseti_session, state cookie cleared)
```

**Sign-in-to-link.** `sign_in_to_link` sets the pending-link cookie (`link_cookie`, `:73`: `__Host-forseti_provider_link` on https, `forseti_provider_link` on http, salt `forseti::identity::provider-link::v1`, 900 s, `Path=/`, `HttpOnly`, `SameSite=Lax`, `Secure` on https; payload `{p, s, a}`: provider, subject, the provider-verified address; the codec's timestamp is the mint time; no identity id). `pending_link_cookie` (`:898`) refuses a payload over 1024 bytes, and `link_landing` (`:921`) drops `return_to` from the landing URL when the URL would pass `RETURN_TO_MAX_BYTES`. `flow_document` (`src/identity_native/flows.rs:1303`) puts 1010016 (`link_message`, `:977`, type `info`, context `duplicateIdentifier` and `provider` with the display name) before the flow's messages on every render of a first-factor login flow with `link_hint`, so it stays after a failed submit.

The landing, `GET /self-service/methods/oidc/link` (`provider_link`, `src/identity_native/routes.rs:370`, behind the flow-init per-IP bucket), takes `RequireSession`: no session goes to `/login?return_to=<landing>`, an AAL1 session of an identity with TOTP or a security key to the step-up, each back to the landing with the cookie untouched. `provider_link_landing` (`src/identity_native/flows/upstream.rs:1033`), in order:

1. no cookie that verifies within 900 s: 303 to `return_to` (same-origin and within `RETURN_TO_MAX_BYTES`, else `/`), no audit row;
2. the session carries an AAL1 method (password, passkey, provider, recovery code, SAML, or a re-authentication) completed at or after the mint second (`first_factor_since`, `:1014`; both timestamps are Forseti's clock, no skew), else `stale_authentication`. A session from before the provider sign-in, or one whose only newer entry is a second-factor step-up, links nothing; `RequireSession` still demands the second factor. A session SAML alone vouches for (`session::saml_only`) links nothing either (`saml_session`);
3. the session's identity is active (`invalid_credentials`), its address verified (`email_unverified`) and its normalised address equals the cookie's (`address_mismatch`); the provider is still configured (`provider_not_configured`);
4. `store::link_for` with `verified_only` under `admit` (`address_not_verified`, `signed_out`). `Linked`: the `provider_linked` notice, `identity.oidc.linked` (`landing_event`, `:441`, no flow id), 303 `return_to`. `Taken`: `store::link_owner` of the subject; the session's identity is a replay or a concurrent landing, 303 `return_to` with no notice and no row; another identity is `link_taken`; none means the identity links the provider under another subject, `provider_already_linked`.

Every answer clears the cookie. A refusal renders the error boundary with `409`, the title `error-boundary-provider-link-title` and one of four bodies (`kratos-9000005` for `saml_session`, `elsewhere` and `has-other` for the two `Taken` cases, `not-confirmed` for every other refusal of steps 2 to 4), and writes a failed `identity.oidc.linked` row with the reason; no row carries the subject or the cookie's address.

**Email-needed.** The new registration flow renders `Registration::EmailNeeded` (`traits.email` and the provider submit), which `auth/registration.rs` recognises by its shape. `email_needed_submit` (`:273`) uses the provider account sealed on the flow and ignores the provider in the form. A malformed address goes back with the field message; a taken address gets 4000007, as password registration answers it. An address on `[admin].allowed_emails` is not tested here, so the screen does not reveal the allowlist. Otherwise the registration flow is spent, a verification flow with the same binding is stored with the account sealed to it, and a code without identity is mailed (`send_signup_code`), then 303 `/verification?flow=<id>`. `check` (`src/identity_native/flows.rs:956`) lets only the bound browser use that flow. A submit on it from a browser that holds a live session, with a code or asking for a new one, gets the `signed_in_detour` redirect: 303 to the flow's `return_to`, else `/`; nothing is created or mailed, the code stays unspent and the session stays. `signup_code_submit` (`:324`): an empty code mails a new one unless the address now has an account; a code mailed to the flow's address without identity runs `create_with_link` (the allowlist is checked again; `EmailTaken` gives 4000007, `LinkTaken` 9000002), then `signed_up`. No identity or link exists before the code.

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as Forseti
    participant DB as Forseti DB
    participant M as Mail worker

    B->>P: GET callback (no verified address)
    P->>DB: spend flow; registration flow def (email_needed, sealed account)
    P-->>B: 303 /registration?flow=def
    B->>P: POST /self-service/registration?flow=def (traits.email)
    P->>DB: verification flow ghi (same binding, sealed account), code without identity
    M->>M: send code
    P-->>B: 303 /verification?flow=ghi
    B->>P: POST /self-service/verification?flow=ghi (code, same browser)
    P->>DB: create_with_link (verified), session
    P-->>B: 303 return_to (Set-Cookie: forseti_session)
```

**Link and unlink in settings** (`settings_start`, `:339`). Both need the privileged window (else the refresh redirect). `link=<id>` additionally needs `first_verified_at` (else 4000010) and hops as above. `unlink=<id>` posts with no provider hop: an unconfigured provider gets the settings 4000001 "no strategy" text; `store::delete_link` (`src/identity_native/store.rs:1470`) locks the identity row and deletes only while a password or a link to another configured provider remains. `Deleted` queues a `provider_unlinked` notice, audits `identity.oidc.unlinked` and marks the flow `success`; `LastMethod` answers 4000001 "Unable to remove the last sign-in method."; `NotLinked` the "no strategy" text. The settings screen offers `link=<id>` (1050002) for each configured provider not linked and `unlink=<id>` (1050003) for a linked one only under the same guard; `Identity.sole_sign_in_is_oidc` carries the guard to `/settings/linked-providers`. Links to a provider removed from config get no button and do not count for the guard.

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as Forseti
    participant DB as Forseti DB
    participant U as GitHub

    B->>P: POST /self-service/settings?flow=abc (link=github)
    P->>P: privileged window, first_verified_at
    P-->>B: 303 github.com/login/oauth/authorize (Set-Cookie: forseti_upstream_state)
    B->>U: authorize
    U-->>B: 302 /self-service/methods/oidc/callback/github?code&state
    B->>P: GET callback
    P->>U: token, /user, /user/emails
    P->>DB: privileged window again, link_for (admit)
    P-->>B: 303 return_to (settings saved)
    B->>P: POST /self-service/settings?flow=xyz (unlink=github)
    P->>DB: delete_link (password or another configured link remains)
    P-->>B: 303 return_to
```

**Discovery and CSP.** `probe_oidc_provider_ids` (`src/identity_native/backend.rs:112`) returns the configured ids, so `idp_hint` and `idp_hints_supported` work as on the Ory build. `oidc_providers::flow_auth_origins` adds each configured provider's issuer origin (`https://github.com` for GitHub) to `form-action` on the flows that show its button.

### Recovery (Password Reset)

`GET /recovery` — `recovery` handler at `src/auth/recovery.rs:30`.

No session check — recovery is for users who can't sign in. The handler is a thin wrapper around `get_flow` / `flow_init_url`, rendering `templates/recovery.html` via `render_recovery` (`src/auth/recovery.rs:68`).

Two visible flow states drive the template (`templates/recovery.html:5-12`):

- `choose_method` — initial email input.
- `sent_email` — code input + "we sent a code to your inbox" notice.

Kratos's playground SMTP target is Mailcrab (`infra/kratos/kratos.yml:167-169` — compose service named `mailslurper` for backwards compatibility, actually runs `marlonb/mailcrab`), so dev mail lands there.

After a correct code submission, Kratos creates a privileged session and **redirects the browser to `/settings?flow=<settings_flow_id>`** (the recovery-after-password hook). That's where the handoff begins.

#### Settings handoff after recovery

`settings_hub` at `src/settings/mod.rs:70` is the landing target. It inspects the flow's `request_url` via `settings_section_from_flow` (`src/settings/mod.rs:198`); when the URL contains `/self-service/recovery` (or `internal_context.recovery_link_token` is present), the section resolves to `password` and the user is forwarded to `/settings/password?flow=<id>`.

`render_settings` (`src/settings/mod.rs:357`) checks `is_recovery_handoff` (`src/settings/mod.rs:167`) and, when true, renders `templates/settings_password_handoff.html` instead of the usual settings layout. That template is intentionally chrome-less — no top nav, no sidebar — and shows a live countdown of Kratos's `privileged_session_max_age` (15m, `infra/kratos/kratos.yml:98`) computed via `privileged_deadline_rfc3339` (`src/settings/mod.rs:191`). The escape hatch is a single "Sign out without changing" button that POSTs to `/logout`.

The handoff template strictly belongs to the recovery flow even though it lives under `templates/settings_*` — it bridges a successful `/recovery` into a forced password change, and is the only `/settings/*` view rendered without authentication chrome.

##### Recovery for 2FA users — step-up before reset

Email recovery alone does **not** bypass 2FA. With `selfservice.flows.settings.required_aal: highest_available` (`infra/kratos/kratos.yml:125`), the session Kratos mints after a recovery-code submission is **AAL1**, and an AAL1 session cannot touch credentials — not the password, not the second factor. So an enrolled user landing on the password-handoff page is bounced to `/login?aal=aal2` before they can submit a new password.

The full path is: email recovery → AAL1 session → step up with the second factor *or* a `lookup_secret` recovery code (either satisfies AAL2) → back to the focused password page → reset. Forseti keeps the password handoff intact across the step-up by preserving the `?flow=<settings_id>` in the step-up's `return_to`, so the user returns to `settings_password_handoff.html` after clearing AAL2 rather than a generic settings or dashboard view.

This is also why an email inbox is *not* enough to defeat 2FA: whoever controls the inbox gets only an AAL1 session, which can't strip the second factor (settings is AAL2-gated) and can't reset the password without first presenting a real second factor or recovery code. A user who has lost their device, has no recovery codes, and forgot their password is locked out of self-service by design — the escape hatch is an admin-minted recovery link/code (`admin_create_recovery_code`, `src/ory/kratos.rs:733`), see the operator guide's break-glass section.

```mermaid
sequenceDiagram
    participant U as User
    participant B as Browser
    participant P as Forseti
    participant K as Kratos
    participant M as Mailcrab

    U->>B: click "Forgot password?"
    B->>P: GET /recovery
    P-->>B: 302 /self-service/recovery/browser
    B->>K: GET /self-service/recovery/browser
    K-->>B: 303 /recovery?flow=abc
    B->>P: GET /recovery?flow=abc
    P->>K: GET flow
    P-->>B: rendered form (state=choose_method)
    U->>B: enter email
    B->>K: POST /self-service/recovery?flow=abc
    K->>M: send recovery code email
    K-->>B: 303 /recovery?flow=abc (state=sent_email)
    B->>P: GET /recovery?flow=abc
    P-->>B: rendered form (code input)
    U->>B: enter code, submit
    B->>K: POST /self-service/recovery?flow=abc
    K->>K: create privileged session + settings flow
    K-->>B: 303 /settings?flow=<settings_id> (Set-Cookie: session)
    B->>P: GET /settings?flow=<id>
    P->>K: GET settings flow
    P->>P: settings_section_from_flow → "password"
    P-->>B: 302 /settings/password?flow=<id>
    B->>P: GET /settings/password?flow=<id>
    P->>K: GET settings flow
    P->>P: is_recovery_handoff → true
    P-->>B: settings_password_handoff.html (countdown, focused mode)
    U->>B: enter new password, submit
    B->>K: POST /self-service/settings?flow=<id>
    K-->>B: 303 / (settings saved)
    B->>P: GET /
    P-->>B: dashboard
```

Edge cases:

- Expired code → `flow_messages` carries the error; user can request a new code.
- Privileged window lapses before the user submits the new password → JS replaces the countdown with "Your recovery window expired. Start again" linking to `/recovery` (`templates/settings_password_handoff.html:94-100`).
- `/recovery` accessed by an already-signed-in user → no short-circuit; Kratos handles re-auth itself.
- Other sessions: accepting the code ends none. The `password.recovered` webhook is audit-only; the identity's other Kratos sessions and Forseti's app sessions in other browsers end when the new password is set on the handoff page (`password.changed`, Settings below). `recovery.after` carries no `revoke_active_sessions` hook because Kratos also runs it for the admin recovery link the SAML bridge redeems.
- Admin-issued recovery codes: operators can mint a one-shot code via the admin UI (`admin_create_recovery_code`, `src/ory/kratos.rs:733`) and hand it over out-of-band — same `/recovery` flow, code path only.

#### Native build

`POST /self-service/recovery` shares a per-IP limit with verification submits. `submit` (`src/identity_native/flows/recovery.rs:23`) has two inputs:

- **Email**: `request_code` (`src/identity_native/flows/verification.rs:89`) moves the flow to `sent_email` for every address. A code (8 Crockford base32 characters, 15 minutes, 5 guesses, at most 15 guesses per address per hour across codes) and its mail are queued only for an active identity with that address and while the address is under its hourly mail quota; otherwise the flow's earlier code is dropped. The mail carries the code only, no link. On a flow with `admin_code` set, `submit` first saves the flow with the flag cleared, so a mailed code is never redeemed as an admin code; when another request saved the flow since it was loaded (`Saved::Changed`), it shows the page and neither replaces the code nor mails.
- **Code**: `check_code` (`:42`) spends one guess. A match goes through `recovered_identity` (`:171`), which marks the address verified (a mailed code proved the mailbox) and either revokes every live session of a verified identity, clears its password failure count and drops its recovery and sign-in codes, or resets a never-verified identity into a new one (below), in one transaction (`store::verify_recovered`); an admin code changes none of that and clears every failure count instead, so a second factor disabled after 100 failures comes back only through an admin code or a second-factor reset; then the flow is marked spent, `finish_and_issue` revokes the session the request's cookie names (`Submission::session_token`, `session::revoke_by_token`), whichever identity it belongs to, an AAL1 session with method `code_recovery` is issued, and `handoff` (`:194`) creates a settings flow with `recovery_handoff` set, the recovery flow's `return_to` and a `request_url` containing `/self-service/recovery`, so `settings_section_from_flow` routes it to the password page and the handoff template shows as on the Ory build. Saving the new password goes on to that `return_to`, else to the dashboard; an admin code's flow has none. The route writes `password.recovered` and 303s to `/settings?flow=<id>`. When a hook stops a mailed recovery, or no session can be issued, the row is written marked failed, with the `error` "recovery not completed after the code was accepted"; a stopped admin code, which ended nothing, and a wrong code write none. Once the session is issued, `check_code` queues a `recovery_completed` notice (`NativeBackend::queue_notice`, `src/identity_native/mail.rs`) to the identity's address, for a mailed or an admin code, unless the code reset a never-verified identity. A password set on the handoff flow (`recovery_handoff`) sends no `password_changed` notice after it. For a mailed code of a verified identity `check_code` also returns `AfterEffect::EndOpSessions` with no session to keep, whether or not a hook then stops the recovery, so the route calls `end_op_sessions_for_subject` for the whole subject and a grant whose OP session ended earlier goes too. The new Forseti session has no OP session yet and stays.

An identity with TOTP still needs AAL2 for settings, so the recovery session steps up first, exactly as above. A submit past the privileged window goes to the refresh login and back to the handoff page, not to the flow's `return_to` (`refresh_required`, `src/identity_native/flows/settings.rs`). That needs `privileged_session_minutes` below 15: by default the window and the handoff flow both last 15 minutes, and a submit past the flow's own lifetime ends on `/error?id=self_service_flow_expired`.

**Never-verified reset.** For a mailed code, `store::verify_recovered` (`src/identity_native/store.rs:1367`) takes the identity row lock and reads `first_verified_at`. When it is null, the same transaction revokes the identity's live sessions, deletes every credential (password, TOTP, backup codes, passkeys and security keys), every provider link and its `oidc_links` first-seen rows, the offline passphrase, the identity's codes and its pending address-change flows, sets the old row's `email_norm` to `reset:<id>` and its state to inactive, and inserts a new active identity with a new id, the same address, `email_verified_at` and `first_verified_at` now, and no names, language or metadata. The address is never free, so a concurrent sign-up for it finds it taken. A `sub` is never reassigned to another End-User (OIDC Core 5.7), and the new id is the one `recovered_identity` returns, so the session and the handoff are the new identity's. `check_code` returns `AfterEffect::AccountReset` with both ids and the address, and the route (`submit`, `src/identity_native/routes.rs:345`) runs `delete_reset_identity`: `delete_identity` on the old id with `DeleteReason::Reclaim`, the new identity as the actor, and `unverified_reset` and `replacement_identity_id` in the `identity.reclaimed` row. That removes memberships, profile, POSIX rows and resource claims, ends the old subject's OP sessions and grants, and notifies clients with an account-deletion webhook; `Reclaim` skips the sole-owner guard. When the deletion fails, the route logs at `error` and calls `end_op_sessions_for_subject` on the old id with no kept session and `GrantRevocation::Revoke`, writing a failed `sessions.bulk_revoked` row when that is partial; the inactive row is left for `unverified-prune`, which refuses it while it is the sole owner of an organization with other members (`delete-identity --force` removes it then). Only then does the recovering browser get its cookie; the handoff asks for a new password. `password.recovered` is the new identity's and carries `unverified_reset`, `previous_identity_id`, `sessions_revoked`, `methods_removed`, `links_removed` and `offline_access_removed`. If the flow cannot be finished after a reset, the audit row, marked failed, and the after-effect still go out and the browser gets the expired-flow error. A verified identity's recovery revokes its sessions, ends its OP sessions and grants and resets nothing else. An admin code (below) neither verifies nor resets, and revokes only the session the recovering browser held. A verification code entered without the identity's session goes through `verify_recovered` without the session revocation, so only a reset revokes there, and a verified identity keeps its codes.

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as Forseti
    participant DB as Forseti DB
    participant H as Hydra

    B->>P: POST /self-service/recovery?flow=abc (mailed code)
    P->>DB: use code; verify_recovered (row lock)
    alt first_verified_at is null
        P->>DB: revoke sessions, delete credentials, links, offline secret, codes, pending changes
        P->>DB: old row inactive under reset:<id>; insert new verified identity with the address
    else verified
        P->>DB: revoke sessions, set email_verified_at
    end
    P->>DB: session (code_recovery, aal1), settings handoff flow
    P->>H: reset only: delete the old identity (end OP sessions, revoke grants, webhooks)
    P-->>B: 303 /settings?flow=<settings_id> (Set-Cookie: forseti_session)
```

**Admin recovery code.** `admin_create_recovery_code` (`src/identity_native/backend.rs:273`) calls `admin_code` (`src/identity_native/flows/recovery.rs:212`): it refuses an inactive identity, drops the identity's earlier recovery codes, and creates a recovery flow in `sent_email` with no binding, a code that is returned instead of mailed, and the link `<self>/self-service/recovery?flow=<id>`. `GET /self-service/recovery?flow=` (`link`) only sets the CSRF cookie and sends the browser to `/recovery?flow=<id>`; a GET never binds, and an unbound flow renders for any browser (it shows no identity data). The first CSRF-valid submit binds the flow to that browser's token (`adopt`, `src/identity_native/flows.rs:966`, a compare-and-swap on a NULL binding); later browsers get the expired-flow error. A code from an admin proves no mailbox, so it leaves the address's verified state alone.

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as Forseti
    participant DB as Forseti DB
    participant M as Mail worker

    B->>P: POST /self-service/recovery?flow=abc (email)
    P->>DB: code + outbox row (one transaction)
    M->>M: send code
    P-->>B: 303 /recovery?flow=abc (sent_email)
    B->>P: POST /self-service/recovery?flow=abc (code)
    P->>DB: use code, session (code_recovery, aal1), settings flow
    P-->>B: 303 /settings?flow=<settings_id> (Set-Cookie: forseti_session)
```

### Email Verification

`GET /verification` — `verification` handler at `src/auth/verification.rs:32`.

Same shape as recovery — wrapper around `get_flow` / `flow_init_url`. Renders `templates/verification.html` via `render_verification` (`src/auth/verification.rs:108`).

Three template states (`templates/verification.html:5-15`):

- `choose_method` — email input. Skipped for logged-in users (see below).
- `sent_email` — code input.
- `passed_challenge` — success message. When the flow carries a `return_to` (registration started from an OAuth login or an invite link, and Kratos threads it onto the verification flow), the page offers it as the primary "Continue" (`continue_href`, `src/auth/verification.rs`), so the user resumes the OAuth login or lands back on the invite instead of the dashboard. The target is pinned to Forseti's own origin with `safe_return_to` on top of Kratos's `allowed_return_urls` check; without one, the footer link below is shown as before.

**Logged-in short-circuit.** The handler does an optional `whoami` (`src/auth/verification.rs:43`). When the request carries a valid session and the flow is sitting at `choose_method` with an unverified address on that identity, Forseti POSTs `method=code` + the session email + the flow's CSRF token to Kratos's `ui.action` server-side (`verify_known_email`, `src/ory/kratos.rs:178`), then bounces the browser back to the same flow ID — by then Kratos has transitioned the flow to `sent_email` and the user lands directly on the code-entry screen. Failure (transport, CSRF mismatch, etc.) falls through to the regular template render, so the worst-case UX is the form they'd see today. The footer's back link follows the same signal: `is_logged_in` switches "Back to sign in" → "Back to dashboard".

Verification is **not enforced** at sign-in time (`infra/kratos/kratos.yml:122-128`). The playground deliberately uses a soft prompt: `Session::needs_verification` (`src/backend/identity.rs:350`) returns true while any of the identity's `verifiable_addresses` has `verified=false`. The dashboard renders a banner that links to `/verification`, and the profile page (`templates/settings_profile.html`) surfaces a "Not verified · Send verification email →" hint below the email field via the `email_verified` flag on `SettingsProfileTemplate`. Operators who need hard enforcement (banks, healthcare) can add `{ hook: show_verification_ui }` to each registration method.

Users who registered through Apple, or through Google with a Gmail or Workspace address, never see either prompt — their address arrives already verified (see [OIDC / social registration](#oidc--social-registration)), so there's nothing for them to confirm. Other Google addresses, GitHub and Microsoft users get the banner like password registrations do.

Kratos's verification config has `after.default_browser_return_url: /` (`infra/kratos/kratos.yml:107-108`), so a successful submission without a `return_to` lands the user back on the dashboard.

```mermaid
sequenceDiagram
    participant U as User
    participant B as Browser
    participant P as Forseti
    participant K as Kratos
    participant M as Mailcrab

    Note over U,K: After registration: identity exists, email unverified
    U->>B: click "Verify email" banner
    B->>P: GET /verification
    P-->>B: 302 /self-service/verification/browser
    B->>K: GET browser init
    K-->>B: 303 /verification?flow=abc
    B->>P: GET /verification?flow=abc
    P->>K: whoami (logged-in session detected)
    P->>K: GET flow (state=choose_method)
    P->>K: POST flow.ui.action {method:code, email, csrf_token}
    K->>M: send verification code
    K-->>P: 200 (flow advanced to sent_email)
    P-->>B: 302 /verification?flow=abc
    B->>P: GET /verification?flow=abc
    P->>K: GET flow
    P-->>B: rendered form (state=sent_email)
    U->>B: enter code, submit
    B->>K: POST /self-service/verification?flow=abc
    K->>K: mark address verified=true
    K-->>B: 303 / (state=passed_challenge on flow)
```

Edge cases:

- Magic link clicked from email → Kratos handles the GET directly and bounces the browser to `/verification?flow=<id>` already in `passed_challenge` state.
- Expired link → `/error?id=<error_id>`, handled by `error_page`. `extract_error_strings` (`src/auth/error.rs:80`) maps `self_service_flow_expired` → "Link expired".
- Reused link → same expired-link path (Kratos's flow.error.ui_url).

#### Native build

`submit` (`src/identity_native/flows/verification.rs:23`) takes an email or a code. A flow carrying a sealed provider account goes to `upstream::signup_code_submit` (see [Upstream sign-in (native build)](#upstream-sign-in-native-build)), an address-change flow to `address_change_submit` (below). Otherwise an email goes through `request_code` (`:89`), as recovery does, but mails only an address that is not verified yet. A code goes to `check_code` (`:120`), with the browser's live session that `check` resolved, if any. In a browser holding a session of the code's identity, a match sets `email_verified_at` (and `first_verified_at`, if unset) for the identity and address the code was mailed to (and only that one), moves the flow to `passed_challenge` (`passed`, `:289`, which retries the save until it lands) and audits `verification.completed`; no session is issued. In any other browser (signed out, or signed in as another identity) the match goes through `recovery::recovered_identity`, as a mailed recovery code does, and a never-verified identity is reset into a new identity that holds the verified address (Recovery, native build, above). `reset_to_recovery` (`:166`) then marks the flow spent with `finish_without_return_to` (`src/identity_native/flows.rs:243`), which in the same write drops the flow's `return_to` (it may carry the registrant's OAuth request) and the messages of earlier submits, so the flow's page continues to `<self>/`. It audits `verification.completed` on the new identity with `previous_identity_id` and the reset counts, returns `AfterEffect::AccountReset`, whose route step deletes the old identity as recovery's does, and 303s to `/recovery` with no session and no cookie: any browser may finish a plain verification flow, so a session here would be a login CSRF, signing whoever follows a mailed link in to the account of whoever mailed it. The owner sets a password through a recovery flow bound to their own browser. The recovery page carries no note about the reset. An identity verified before is only marked verified, with no session; a code whose identity is inactive or holds another address now answers 4070006 and changes nothing. A code without identity belongs to a provider sign-up and verifies nothing here. The flow is not bound to a browser on submit; the code is the proof. A second submit on a flow in `passed_challenge` shows the flow again and changes nothing.

- **Logged-in short-circuit**: `verify_known_email` (`src/identity_native/backend.rs:104`) calls `request_for_known` (`src/identity_native/flows/verification.rs:306`), which does the email step in-process for the session's address.
- **Mail link**: the mail carries `<self>/self-service/verification?flow=<id>&code=<code>`. `GET` on it (`link`, `src/identity_native/routes.rs:201`) shares the per-IP flow-start bucket (60 per minute, 600 per hour) and neither verifies nor spends a guess: `prefill_verification_code` (`src/identity_native/flows.rs:1219`) seals the code into the flow for the browser that followed the link, and the page shows it filled in for the user to submit. For an address-change flow, `address_change_detour` (`src/identity_native/flows.rs:704`) first sends a browser without a session to sign in, and an AAL1 session of an identity with TOTP to the step-up, both returning to the flow.
- **Registration** creates the flow already in `sent_email` with the code queued, and sends the browser straight to `/verification?flow=<id>`.

**Address change.** A settings email change (Settings, native build, below) creates a verification flow with `ctx.address_change`, the identity id and the new address, and mails the code to the new address; the identity keeps its current address until then. `check` (`src/identity_native/flows.rs:895`) accepts a submit on that flow only from a live session of that identity (no session: sign in first; AAL1 with TOTP: step up first; another identity: foreign). `address_change_submit` (`src/identity_native/flows/verification.rs:204`) mails a fresh code to the pending address on an empty code; a code whose row names the same identity and address runs `store::apply_address_change` (`src/identity_native/store.rs:822`) under `admit`: the new address, `email_verified_at` now, `first_verified_at` if unset, and every code of the identity retired, in one transaction. A taken address answers 4000007, a gone or inactive identity 4070006, a session that ended in between the sign-in redirect. Audits `verification.completed` with `address_change: applied`.

```mermaid
sequenceDiagram
    participant B as Browser (signed in)
    participant P as Forseti
    participant DB as Forseti DB

    B->>P: POST /self-service/settings?flow=abc (traits.email=new)
    P->>DB: names; drop older pending changes; change flow def, code, outbox row (one transaction)
    P-->>B: 303 return_to (address unchanged)
    B->>P: GET /self-service/verification?flow=def&code=7K3M9QXA (mail link)
    P->>P: address_change_detour: session of this identity at the needed AAL
    P-->>B: 303 /verification?flow=def&code=7K3M9QXA
    B->>P: POST /self-service/verification?flow=def (code)
    P->>DB: apply_address_change (admit, row lock)
    P-->>B: 303 /verification?flow=def (passed_challenge)
```

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as Forseti
    participant DB as Forseti DB

    B->>P: GET /self-service/verification?flow=abc&code=7K3M9QXA (mail link)
    P->>DB: seal code into flow (prefill)
    P-->>B: 303 /verification?flow=abc&code=7K3M9QXA
    B->>P: POST /self-service/verification?flow=abc (code)
    P->>DB: use code, set email_verified_at
    P-->>B: 303 /verification?flow=abc (passed_challenge)
```

### Logout

`POST /logout` — `logout` handler at `src/auth/logout.rs:26`. POST-only on purpose so link prefetchers, scanners, and pasted URLs cannot terminate a session.

Steps:

1. Verify Forseti's own double-submit CSRF token (`csrf::verify_csrf`, `src/csrf.rs`). 403 on mismatch.
2. Forward the cookies to Kratos's `/self-service/logout/browser` (`fetch_logout_url`, `src/ory/kratos.rs:1180`). Kratos returns `{ logout_url: "...&logout_token=..." }` — the URL embeds a single-use token.
3. End the Hydra login sessions this browser signed in to, best-effort (`op_sessions::end_op_sessions_for_browser`, `src/oauth/op_sessions.rs`). `/oauth/login` records each accepted Hydra `sid` against the subject and the Kratos session in `hydra_login_sessions`, because Hydra only sends back-channel logout when a login session is revoked by `sid` and has no API to list a subject's sessions. Each recorded `sid` is revoked at Hydra, or at the built-in OAuth server, which notifies every client with a `backchannel_logout_uri`; the subject's sessions in other browsers and its consent grants stay, so offline refresh tokens survive a plain logout (Back-Channel Logout 1.0 §2.7). Logout then sweeps the subject's `sid`s whose recorded Kratos session is no longer active, such as one the browser rotated away from (`op_sessions::sweep_dead_browser_sessions`); a failed Kratos lookup skips the sweep. The account switcher (both the switcher and the consent-screen "not you?") ends one Kratos session's `sid`s the same way.

   A security event ends `sid`s and also revokes their grants (RFC 9700 §4.14.2): single-session revoke and revoke-others on the Sessions page, the admin single-session revoke, and a password change (which spares the current browser). `/oauth/consent` records each accepted consent request against its `sid` in `hydra_consent_grants`, and ending a `sid` this way revokes each recorded grant at Hydra by `consent_request_id`, falling back to Hydra's consent listing by login session when none is recorded. Admin disable, identity delete and account self-deletion end every recorded `sid` of the subject, then revoke the subject's login and consent sessions as a backstop for sessions recorded before the table existed; those subject-wide revokes kill the grants but send no back-channel logout.
4. 302 the browser to that URL. Kratos clears its session cookie (`ory_kratos_session`, or `__Host-ory_kratos_session` where the Kratos config sets it) and 303s to `selfservice.flows.logout.after.default_browser_return_url` (= `/login`, `infra/kratos/kratos.yml:110-112`).

If Kratos is unreachable the handler still redirects to `/login` so the user sees *something* — their session cookie stays intact, they can retry.

This is the Kratos session logout. OAuth client logout (RP-initiated, Hydra) is handled by `/oauth/logout` (`src/oauth/logout.rs:42`) and is out of scope here.

```mermaid
sequenceDiagram
    participant U as User
    participant B as Browser
    participant P as Forseti
    participant K as Kratos
    participant H as Hydra

    U->>B: click "Sign out"
    B->>P: POST /logout (cookie, _csrf)
    P->>P: verify_csrf
    P->>K: GET /self-service/logout/browser (cookie)
    K-->>P: { logout_url: "...&token=xyz" }
    P->>H: revoke this browser's recorded sids (best-effort; back-channel logout fires)
    P->>H: revoke sids of the subject's dead Kratos sessions
    P-->>B: 302 <logout_url>
    B->>K: GET <logout_url>
    K-->>B: 303 /login (Set-Cookie: ory_kratos_session=; Max-Age=0)
    B->>P: GET /login
    P-->>B: rendered login flow
```

Edge cases:

- CSRF mismatch → 403 "CSRF check failed".
- No session cookie on request → `fetch_logout_url` returns `Ok(None)` (handles the 401/403 from Kratos), handler redirects to `/login`.
- The "Sign out without changing" button in the recovery handoff template POSTs to `/logout` with the same CSRF token — same path.

#### Native build

`POST /logout` runs the same handler and the same OP-session steps. `fetch_logout_url` (`src/identity_native/backend.rs:64`) returns `/self-service/logout?token=<mac>`, where the token is an HMAC of the session id under the logout subkey (`logout_url`, `src/identity_native/session.rs:756`). `GET /self-service/logout` (`link`, `src/identity_native/routes.rs:201`) calls `logout` (`src/identity_native/flows.rs:1245`): a token matching the cookie's session revokes it; the response clears the session cookie and 303s to `/login`. A browser without a session gets the same redirect; a wrong token goes to `/error?id=security_csrf_violation`.

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as Forseti
    participant H as Hydra

    B->>P: POST /logout (cookie, _csrf)
    P->>H: revoke this browser's recorded sids
    P-->>B: 302 /self-service/logout?token=mac
    B->>P: GET /self-service/logout?token=mac
    P->>P: revoke session
    P-->>B: 303 /login (Set-Cookie: forseti_session=; Expires=1970)
```

---

## Settings & Account Management Flows

All `/settings/*` paths require a Kratos session — `whoami` is the first thing
every handler does, and an empty result redirects to `/login?return_to=<path>`.
The settings sub-pages (except `/settings/sessions` and `/settings/linked-providers`'s
revoke endpoints) are powered by Kratos *settings flows*: a server-side
state object identified by a `flow` query parameter. Kratos's
`selfservice.flows.settings.ui_url` is configured to `/settings`, so any
flow Kratos itself initialises lands there first.

Common machinery lives in `src/settings/mod.rs:277` (`fetch_settings_subpage`) and is
shared by Profile, Password, 2FA, and Linked Providers. It enforces three
behaviours uniformly:

- No `flow` query param → redirect to Kratos's browser-init URL with
  `return_to` pointing back at this same sub-page so Kratos drops a fresh
  flow and bounces the user home.
- Flow is `Gone` → re-init (same redirect dance).
- Flow demands a privileged session (`session_refresh_required`) → redirect
  to `/login?refresh=true&return_to=<sub-page>`. Kratos re-auths the existing
  session and ships them back. The privileged window is 15 minutes
  (`privileged_session_max_age`).

CSRF cookies are issued via `csrf::ensure_csrf_cookie` on every render and
verified on every POST handler defined in this app (Kratos handles its own
CSRF for the flow form itself, since the form action is Kratos's public URL).

### Native build

The pages and `fetch_settings_subpage` are the same; the flow comes from `init_flow` (`src/identity_native/flows.rs:841`) through `create_settings_flow` (`src/identity_native/flows.rs:680`). One flow holds every group (profile, password, TOTP, backup codes once TOTP or a security key is enrolled, passkeys and security keys when the relying party is available, and the provider link and unlink submits), is tied to the session and identity that opened it, and carries the page URL as `return_to`. GET and POST refuse an AAL1 session of an identity with a second factor, as `whoami` counts it (`Person::second_factor`, `src/identity_native/flows.rs:599`; `PrivilegedRequired(Aal2Required)`, then the step-up), and another session's flow is refused as foreign. Backup codes are offered only with TOTP or a security key.

`POST /self-service/settings` is limited per client IP. A `link` or `unlink` submit goes to `flows/upstream.rs` (see [Upstream sign-in (native build)](#upstream-sign-in-native-build)); every other submit to `submit` (`src/identity_native/flows/settings.rs:48`), which dispatches on `method`:

- `profile` (`:252`): a name change saves at once. A new address needs the privileged window (else 303 to `/login?refresh=true&return_to=<page>`), a session that SAML alone doesn't vouch for (else 9000005, below), the per-identity change quota and the address's mail quota (9000001 when either is spent). The address itself does not change: `store::update_profile` (`src/identity_native/store.rs:745`) writes the names, drops the identity's earlier pending address changes with their codes, and stores an address-change verification flow (`address_change_flow`, `src/identity_native/flows.rs:762`) with its code and outbox row for the new address, in one transaction. The identity keeps its address, verified mark and sign-in until that code is entered (Email Verification, native build, above). A taken address gives 4000007 and writes nothing. Audits `profile.updated`, with `address_change: requested` when an address was asked for.
- `password` (`change_password`, `:354`): privileged window, for a password that needs no current one a session that SAML alone doesn't vouch for (else 9000005), change quota, then the current password, then policy, breach check, Argon2id hash and credential replace. `asks_current_password` (`:324`) asks for `current_password` when the identity has a stored password credential, unless `handoff_exempt` (`:317`) holds: the flow is a recovery handoff and the password credential, if any, was last written before the flow was issued. The submit and the screen (`flow_document`, which shows the input with label 9000004 and `autocomplete="current-password"`) both read the credential's write time through `password_written_at` (`:307`) and apply this rule. `login::verify_current_password` charges it as a re-authentication: the per-address limiter, the password failure count and one Argon2 verify (the dummy verify when the count refuses). A missing or wrong value, or one the count refuses, gets 4000006 on the `current_password` node; the limiter or a full hashing pool gets 9000001. Each refusal audits `password.changed` marked failed with reason `missing_credentials`, `invalid_credentials`, `throttled`, `disabled` or `busy`. `store::write_credential` revokes the identity's other live sessions and deletes its recovery and sign-in codes in the transaction that stores the password, behind the writer's identity row lock and live-session check, sparing the writer's session (`session::revoke_live_in`, `codes::retire_sign_in_codes`). Saving the flow clears `recovery_handoff`. Audits `password.changed`; the route then calls `end_op_sessions_for_subject` sparing the current session, so the other browsers' OP sessions and grants end too.
- `totp` (`totp_method`, `:423`): a code for the pending secret sealed on the flow stores the credential (the enrolment step counts as used), raises the current session to AAL2 with a new token (the lifespan restarts only when the session was AAL1; an AAL2 session keeps its `expires_at` and the cookie's `Max-Age` is the time left) and audits `mfa.totp.enrolled`; an identity without `first_verified_at` gets 4000010 instead. `totp_unlink` deletes TOTP, and the backup codes unless a security key remains (`keys::remove_totp`, `src/identity_native/store/keys.rs`), and audits `mfa.totp.disabled`. When a TOTP row went and no security key remains, the same transaction revokes the identity's live sessions whose AAL is not `aal2` (`session::revoke_below_aal2`); the submitting session is AAL2 and stays.
- `webauthn` and `passkey` (`keys_method`, `:575`): the 2FA page posts one form with `method=webauthn`, so the action is the one non-empty field among `webauthn_register`, `passkey_settings_register`, `webauthn_remove` and `passkey_remove`; none or several give 4000001. Both actions need the privileged window and the change quota. `add_key` (`:593`) refuses a passkey from a session that SAML alone vouches for (9000005), needs `first_verified_at`, takes the ceremony from its slot, verifies it (`register_key` / `register_passkey`; a passkey's user handle must be the identity id) and stores the row through `keys::add` (`:183`), where a credential id already registered anywhere gives 4000007. A first security key raises the session to AAL2 with a new token. `remove_key` (`:668`) deletes through `keys::remove` (`:305`), scoped to the identity and the kind: the last way to sign in is refused, and the last security key or TOTP takes the backup codes with it, and the identity's sessions below AAL2 too, in the same transaction. A passkey is no second factor, so removing one revokes nothing. Audits `mfa.webauthn.added` / `mfa.webauthn.removed` with `kind`.
- `lookup_secret` (`lookup_method`, `:492`): regenerate keeps 10 new codes of 24 characters sealed on the flow and shows them; confirm clears them from the flow, then stores `sha256:` and the hex SHA-256 of the identity id, a NUL byte and each normalised code (`lookup::config_for`, `src/identity_native/lookup.rs`) (`mfa.lookup.regenerated`), so one set can be stored only once; both answer 4000010 without `first_verified_at`. Disable deletes them (`mfa.lookup.disabled`).

`session::saml_only` (`src/identity_native/session.rs`) is true for a session with a `saml` method and no other AAL1 method, and for one whose method list doesn't parse. Such a session can't gain a way to sign in that outlives the organization's connection: a new address, a first password, a passkey and a provider link (`settings_start`, `settings_callback` and the sign-in-to-link landing) are refused with 9000005 after the window check. A re-authentication adds an AAL1 method to the session and lifts it; a recovery session has method `code_recovery`. Names, TOTP, security keys, backup codes, a password change with the current password, and every removal pass.

After a stored password change, TOTP enrolment or unlink, backup code confirm or disable, or key add or remove, the submit calls `NativeBackend::queue_notice` (`src/identity_native/mail.rs`): `password_changed` (skipped while `handoff_exempt` holds), `second_factor_added` / `second_factor_removed` for TOTP, backup codes and security keys, `passkey_added` / `passkey_removed` for passkeys. `lookup_secret_confirm` queues one `second_factor_added` whether or not it replaced a set; `lookup_secret_regenerate` stores nothing and queues nothing; `lookup_secret_disable` queues `second_factor_removed` only when a set was deleted. A provider link or unlink queues `provider_linked` / `provider_unlinked` (see the upstream section). Applying an address change (`store::apply_address_change` returns the row before and after) queues `address_changed` to the old address, the admin `reset_second_factors` queues `second_factor_removed` when it deleted anything, and the admin `remove_password` queues `password_changed` when a password went. A wrong password or second factor on the charge that disabled the password (`Charge::disables_password` in `src/identity_native/failures.rs`) queues `password_disabled` from `settle()` in `flows/login.rs`, after the verdict and not at charge time, so a correct 100th attempt sends nothing. A notice is an outbox row with `kind = "notice"` and the sealed payload `{"notice": "<event>", "locale": "<tag>"}`, queued only when the address is verified; the worker renders the notice's template in that locale with `[brand].name`, the row's `created_at` in UTC and `<self>/recovery`. A notice skips the code expiry and the cap of 10 attempts: `record` abandons it when a send fails `NOTICE_RETRY_HOURS` (24) or more after `created_at`. Admin actions have no request, so their notices use the identity's `preferred_language` or `en`. `address_changed` closes with `[brand].support_email`, or the administrator of `[brand].name` when none is set, instead of the recovery URL. Queueing runs after the change commits and logs a failure instead of returning it.

The profile, password, TOTP, backup-code and provider-link writes go through `store::admit`, which takes the identity row lock and re-checks inside the write's transaction that the session is still live and, for TOTP, backup codes and links, that `first_verified_at` is set; a session revoked in between gets the sign-in redirect and nothing is written. A stored change marks the flow `success` (message 1050001) and redirects to the flow's `return_to`, or back to the flow without one; a concurrent save of the flow is reloaded and retried.

### Settings overview

`GET /settings` — handler `settings_hub` (`src/settings/mod.rs:70`). Two modes:

1. **Hub mode** (no `flow` param): renders `templates/settings.html`, a tiled
   landing page with cards for Profile, Password, 2FA, Active Sessions,
   Linked Providers.
2. **Routing mode** (`?flow=<id>`): Kratos always lands its settings flow on
   `/settings`. The handler calls `get_flow` and inspects `request_url` to
   work out which sub-page the user was actually heading to
   (`settings_section_from_flow`, `src/settings/mod.rs:198`), then 302s to
   `/settings/<section>?flow=<id>`. Fallback target is `/settings/profile`
   for flows we can't classify.

Recovery hand-offs go through routing mode: the recovery flow's
`request_url` carries `/self-service/recovery/...`, so the section resolver
funnels them to `/settings/password` (see the handoff flow below).

### Profile

`GET /settings/profile` — handler `settings_profile` (`src/settings/profile.rs:28`),
template `templates/settings_profile.html`.

Renders the `profile` node group of the Kratos settings flow (traits — email,
display name, anything from the identity schema). Form action posts directly
to Kratos's public `/self-service/settings?flow=<id>` endpoint; Kratos
re-renders or completes server-side. On success Kratos re-issues the same
flow with a "Your changes have been saved" message and stays on the same UI URL.

Ory calls (via `fetch_settings_subpage`):

- `kratos::whoami` (`src/ory/kratos.rs:44`)
- `flow_init_url` for `FlowKind::Settings` (`src/ory/kratos_backend.rs:83`) when
  no flow ID is present
- `kratos::get_flow` (`src/ory/kratos.rs:64`)

### Password

`GET /settings/password` — handler `settings_password` (`src/settings/password.rs:50`),
template `templates/settings_password.html`. Same pattern as Profile, but
renders the `password` node group. Submitting hits Kratos directly; Kratos
enforces password policy (min length, breached-password check if configured)
and surfaces error messages through the flow's `ui.nodes[*].messages`.

Branch — **recovery hand-off** (`is_recovery_handoff`, `src/settings/mod.rs:167`):
when the settings flow was issued by Kratos's `recovery.after.password` hook
the renderer swaps in `templates/settings_password_handoff.html` instead.
This is a focused-mode card layout (no top nav, no settings sidebar) with a
live 15-minute countdown surfaced from the flow's `issued_at` +
`privileged_session_max_age`. On `state == "success"` we 303 to `/` rather
than staying on the settings UI (Kratos doesn't set
`after.password.default_browser_return_url`, so without this redirect the
user would sit on the handoff page after success). Detection signals
(any one suffices):

- `request_url` contains `/self-service/recovery`
- `internal_context` carries `recovery_link_token`, `RecoveryFlow`, or
  `recovery_flow`
- explicit `return_to=/settings/password` is treated as the regular settings path

Privileged-session refresh: changing a password requires a recent
authentication. If the flow comes back with `PrivilegedRequired` the user is
redirected to `/login?refresh=true&return_to=/settings/password`.

After a successful change Kratos's `settings.after.password` hook posts
`password.changed` to `/internal/audit/kratos` with the browser's Kratos
session id (`metadata.kratos_session_id`, from `ctx.session` in
`infra/kratos/audit_event.jsonnet`). The receiver
(`end_other_browsers_after_password_change`, `src/audit/kratos_webhook.rs`)
first calls `KratosBackend::admin_revoke_identity_sessions_except`
(`kratos::admin_revoke_identity_sessions_except`, `src/ory/kratos.rs`): it
walks `GET /admin/identities/{id}/sessions?active=true` through every
`Link: rel="next"` page (Kratos sends relative links, resolved by
`ory::next_link` against the request URL) and sends `DELETE
/admin/sessions/{id}` for each session but this browser's; a 404 counts as
done, and every revoke is tried before a failure is reported. It then ends the
user's other browsers' Hydra `sid`s and revokes their grants, sparing this
browser (RFC 9700 §4.14.2). A failure in either step is logged at `warn` and
the other step still runs. A change made through recovery lands here too,
since the new password is set in this settings flow; `password.recovered`
alone changes nothing, and the SAML bridge signs in through it. A recovery
abandoned before the new password is set therefore leaves the other sessions
signed in. Without a session id in the payload both steps are skipped with a
warning.

```mermaid
sequenceDiagram
    actor U as User
    participant P as Forseti
    participant K as Kratos
    U->>P: GET /settings/password
    P->>K: whoami(cookie)
    K-->>P: session
    alt no flow yet
        P-->>U: 302 → kratos /self-service/settings/browser?return_to=…/settings/password
        U->>K: GET browser-init
        K-->>U: 302 → /settings/password?flow=<id>
    end
    U->>P: GET /settings/password?flow=<id>
    P->>K: get_flow(settings, id)
    alt session not privileged
        K-->>P: 403 session_refresh_required
        P-->>U: 302 → /login?refresh=true&return_to=/settings/password
    else flow ok
        K-->>P: flow JSON
        P-->>U: render settings_password.html
        U->>K: POST /self-service/settings?flow=<id> (new password)
        K-->>U: 200 (success) or re-render with errors
    end
```

### Linked Providers (OIDC)

`GET /settings/linked-providers` — handler `settings_linked_providers`
(`src/settings/linked_providers.rs:64`), template `templates/settings_linked_providers.html`.

Renders the `oidc` node group of the settings flow. Each enabled provider
shows up as either a "Link" or an "Unlink" button (Kratos emits the right
one based on the identity's existing OIDC credentials). All buttons render
as secondary (outline) — no single provider is promoted to primary, since
there's no obvious "default" choice in this context.

Submission goes to Kratos. The link flow round-trips through the provider's
OAuth dance (Kratos redirects, the IdP sends the user back to Kratos, Kratos
issues a final 303 to the UI URL); the unlink flow is a single POST.

Same privileged-session and gone-flow handling as Profile/Password.

On the native build the same page renders the native settings flow's `link` and `unlink` nodes, the buttons post to Forseti, and the "last sign-in method" state comes from `Identity.sole_sign_in_is_oidc` (`sole_credential`, `src/settings/linked_providers.rs:334`) instead of the Kratos credential configs; the round trip is under [Upstream sign-in (native build)](#upstream-sign-in-native-build). After a link the browser lands on the page's `return_to`, a new flow, so the page shows the linked state rather than message 1050001.

### Sessions

`GET /settings/sessions` — handler `settings_sessions` (`src/settings/sessions.rs:58`),
template `templates/settings_sessions.html`. **Does not use the Kratos
settings flow machinery** — it talks to Kratos's session APIs directly.

Renders one row per active session. Kratos's `/sessions` endpoint returns
*other* sessions only (the cookie used for the call identifies "this"
session and is excluded), so the handler synthesises a row for the current
session from `whoami` and stamps a "Current" badge on it
(`session_to_view`, `src/settings/sessions.rs:115`).

Ory calls:

- `kratos::whoami`
- `kratos::list_my_sessions` (`src/ory/kratos.rs:331`)

`POST /settings/sessions/{id}/revoke` — `settings_sessions_revoke`
(`src/settings/sessions.rs:152`). Verifies CSRF, re-checks the session, calls
`kratos::revoke_session` (`src/ory/kratos.rs:344`), ends the Hydra login
sessions that Kratos session signed in to and revokes their grants, since
revoking a session is a security event (see [Logout](#logout)), and 303s
back to the list with a flash cookie set ("Session signed out." / "Could not
sign out that session."). When the OAuth sessions or grants were not all
ended, the success flash gets "Some sessions could not be ended." appended
(`op_sessions::flash_with_partial_end`, `src/oauth/op_sessions.rs:483`), and
the audit row carries `op_sessions_revoked: false`.

`POST /settings/sessions/revoke-others` — `settings_sessions_revoke_others`
(`src/settings/sessions.rs:188`). Calls `kratos::revoke_other_sessions`
(`src/ory/kratos.rs:357`) which returns the count of revoked sessions, then
ends every recorded Hydra `sid` of the user except this browser's and revokes
their grants; flash message reflects the number, with the same partial-end
sentence appended when needed.

Flash messages are cookie-based one-shots (`flash::store_flash` /
`flash::take_flash`) scoped to the path.

### Authorized apps

`GET /settings/authorized-apps` — handler `settings_authorized_apps`
(`src/settings/authorized_apps.rs:55`), template
`templates/settings_authorized_apps.html`. Forseti-owned (no Kratos settings
flow); reads Hydra's consent sessions and Forseti's `app_authorizations`.

Renders one row per OAuth2 client the user has granted access to.
`authorizations` (`src/settings/authorized_apps.rs:109`) adds a bare row,
without scopes, for each app in `app_authorizations` that has no live consent,
because a deletion tells that app too; a client that no longer exists is left
out, and a failed lookup renders the error page. Hydra
returns one row per consent *session* (the user may have re-consented or
granted from multiple browser sessions); `collapse_sessions_to_apps`
(`src/settings/authorized_apps.rs:175`) folds them by `client_id`, keeping
the newest `handled_at` and the union of granted scopes. Each row shows the
client name, the `logo_uri` image (or a placeholder), client URI, scope chips (using the
descriptions configured in `oauth.scope_descriptions`), the relative grant
timestamp, and a "Verified" badge when Forseti's metadata row reads
`is_admin_vouched() || is_reviewed_cimd()`. `apply_metadata` overlays the
rows. A URL-shaped client_id is titled by its host, with the document's
`client_name` on a "Calls itself" line under it, as on the consent screen;
that rests on the id alone, so it holds without a row and when the metadata
query fails (logged). A self-registered client (`cimd`, `dcr`, any URL-shaped
id) and one without a row show the placeholder, because the `logo_uri` would
make the browser call the client's server; after a failed query every app does. On the built-in server, the claim names granted through the
`claims` request parameter (`ConsentSession.granted_claims`, read from
`oauth_consent_grants.granted_claims`) follow the scope chips as one raw-name
chip each, unioned across both targets and the client's grants. Hydra
supplies none, so its rows show scope chips only. The data export lists the
same names under `claims` on each grant in `hydra_consents`, with the key
left out when a grant has none.

Ory calls:

- `kratos::whoami`
- `HydraBackend::list_consent_sessions_by_subject` (`src/ory/hydra.rs:941`)

`POST /settings/authorized-apps/{client_id}/revoke` —
`settings_authorized_apps_revoke` (`src/settings/authorized_apps.rs:264`).
Verifies CSRF, re-checks the session, calls
`HydraBackend::revoke_consent_sessions_for_client` (`src/ory/hydra.rs:1041`) — which
hits Hydra's `DELETE /admin/oauth2/auth/sessions/consent?subject=…&client=…` —
deletes the app's `app_authorizations` row (`app_authorizations::forget`), and
303s back to the list with a flash. Audited as
`action::OAUTH_CONSENT_REVOKED` (`src/audit/mod.rs:116`) with the client
ID as the target and `reason=settings_self_serve` in metadata.

**Hydra constraint:** revocation is per-client, not per-scope. The user
can't narrow a grant from this page — to drop a scope they revoke and let
the app re-prompt with the smaller scope set on next sign-in.

**`app_authorizations`** (`subject`, `client_id`, `authorized_at`; `src/oauth/app_authorizations.rs`) lists the apps a user authorized and hasn't revoked. A row outlives the grant, so a deletion still tells an app whose grants a disable, a password removal or a session revoke ended.

- Written by `record` in `finalize_consent` before the accept; a failed write rejects the consent with `temporarily_unavailable`. `record_live` copies the live consents before Forseti ends them: in `end_op_sessions_for_browser` and `end_op_sessions_for_subject` (`src/oauth/op_sessions.rs`), best-effort there, and per subject when a saved claim org ends a client's grants on Hydra.
- Removed when the user revokes the app, when the client is deleted on `/admin/clients` (`forget_client`), and at the end of an identity deletion (`forget_subject`).
- Hydra doesn't list consents given under `skip_consent`, so `record_live` can't see those; the write in `finalize_consent` covers them.

### Resource claims (`/settings/resource-claims`)

Self-service values for registry rows that name an upstream issuer, client id and value template (see the operator guide, "Self-service resource claims"). Forseti-owned, no Kratos settings flow: Forseti is a public OIDC client of the row's issuer, and the verified value goes into `metadata_admin.<claim>` through the Kratos admin API. Handlers in `src/settings/resource_claims.rs`, routes in `src/settings/mod.rs`.

`GET /settings/resource-claims`: `settings_resource_claims` (`src/settings/resource_claims.rs:118`), template `templates/settings_resource_claims.html`. Rows come from `resource_registry::list_self_service` (`src/resource_registry.rs:353`, enabled rows with a self-service claim) filtered by `visible_to` (`src/resource_registry.rs:367`: default-org rows for everyone, named-org rows for members). `kratos::admin_get_identity` plus `Identity::metadata_admin_has_key` (`src/backend/identity.rs:310`) decide Linked / Not linked. A value input shows only when the template has `{uuid}`. The response extends CSP `form-action` with the issuer origins (`app::allow_form_action_to`, `src/app.rs:997`) because the start POST 303s there.

`POST /settings/resource-claims/{id}/start`: `settings_resource_claims_start` (`src/settings/resource_claims.rs:308`), CSRF-checked, behind a per-IP bucket of 30 per 10 minutes (`resource_claims_router`, `src/settings/mod.rs:130`) and a per-identity `KeyedQuota` of 10 per 10 minutes. A session outside the privileged window (`recently_authenticated`, `src/settings/mod.rs`) gets a 303 to `/login?refresh=true&return_to=<page>` before the per-identity quota is charged, with no audit row. `usable_row` (`src/settings/resource_claims.rs:203`) re-checks enabled, configured and visible. The submitted value must match the template (`claim_template::Template::matches`, `src/claim_template.rs:80`). Discovery (`oidc_rp::discovery::discover`, `src/oidc_rp/discovery.rs:152`) requires the document's `issuer` to equal the configured one and every endpoint on the issuer's origin. A fresh `state` goes into the signed `forseti_claim_link` cookie (`{s,i,r,v}`: state, identity, row, value; 10 minutes, `Path=/settings/resource-claims`, `SameSite=Lax`); the PKCE verifier and nonce are HMACs of `state` under `oidc_rp::link_key(cookie_secret)` (`src/oidc_rp/mod.rs:25`), so the cookie carries no secret.

`GET /settings/resource-claims/callback`: `settings_resource_claims_callback` (`src/settings/resource_claims.rs:397`) and `finish_link` (`src/settings/resource_claims.rs:415`), per-IP bucket of 60 per 10 minutes (`src/settings/mod.rs:145`). Every outcome clears the link cookie. A missing or invalid cookie is logged (`link_missing`) and not audited; with a verified cookie, every failure writes `resource.claim.link_failed` with its reason, in check order: `no_session` (no bounce through login, the code would sit in the return URL), `state_mismatch`, `identity_mismatch`, `upstream_error`, `code_missing`, `not_available` / `template_invalid` / `invalid_value` (the row is re-read; nothing about it is taken from the cookie), `discovery_failed`, `issuer_missing` (no `iss` although discovery sets `authorization_response_iss_parameter_supported`, RFC 9207 section 2.4), `issuer_mismatch` (another `iss`), `exchange_failed`, `jwks_failed`, `id_token_invalid` (`oidc_rp::id_token::verify`, `src/oidc_rp/id_token.rs:121`: the row's pinned algorithm or RS256/384/512, PS256/384/512, ES384 (ES256 only when pinned), `iss`, `aud` (one audience, the client), `azp` (the client when present), `exp`, `iat`, nonce), `sub_unrenderable`, `value_mismatch`, `write_failed`. Success writes the key with `kratos::admin_set_metadata_admin_key` (`src/ory/kratos.rs:687`) and audits `resource.claim.linked` (critical).

`POST /settings/resource-claims/{id}/remove`: `settings_resource_claims_remove` (`src/settings/resource_claims.rs:578`), CSRF-checked, not rate-limited, same `usable_row` gate. `kratos::admin_remove_metadata_admin_key` (`src/ory/kratos.rs:699`) patches out the key and reports whether it held a value: if so, `resource.claim.removed` (critical); if not, "nothing to remove" and no audit row. Failures are logged, not audited.

```mermaid
sequenceDiagram
    autonumber
    actor U as Browser
    participant P as Forseti
    participant I as Upstream issuer
    participant K as Kratos admin

    U->>P: GET /settings/resource-claims
    P->>P: list_self_service + visible_to
    P->>K: GET /admin/identities/{id}
    K-->>P: metadata_admin
    P-->>U: rows (Linked / Not linked), CSP form-action += issuer origins

    U->>P: POST /settings/resource-claims/{id}/start (CSRF, value)
    P->>P: recent sign-in (else 303 /login?refresh=true), per-IP + per-identity limits, usable_row, template.matches(value)
    P->>I: GET {issuer}/.well-known/openid-configuration
    I-->>P: issuer, authorization/token/JWKS endpoints (same origin)
    P-->>U: 303 authorization_endpoint?state, nonce, code_challenge (S256) + Set-Cookie forseti_claim_link
    U->>I: sign in, consent
    I-->>U: 302 /settings/resource-claims/callback?code&state[&iss]

    U->>P: GET /settings/resource-claims/callback (cookie)
    P->>P: verify cookie, session, state, identity; re-read row
    P->>I: GET discovery document
    P->>I: POST token_endpoint (code, code_verifier, client_id)
    I-->>P: id_token
    P->>I: GET jwks_uri
    P->>P: verify ID token, render template with sub, compare to value
    P->>K: GET identity, PATCH add /metadata_admin/{claim} (whole object when null)
    P->>P: audit resource.claim.linked
    P-->>U: 303 /settings/resource-claims (flash) + clear cookie

    U->>P: POST /settings/resource-claims/{id}/remove (CSRF)
    P->>P: usable_row
    P->>K: GET identity, PATCH remove /metadata_admin/{claim}
    P->>P: audit resource.claim.removed (if it was set)
    P-->>U: 303 /settings/resource-claims (flash)
```

The admin side is the claims page, `claims_update` (`src/admin/resources.rs:698`): `validate_self_service` (`src/admin/resources.rs:567`), then `resource_registry::set_claims_and_self_service` (`src/resource_registry.rs:529`) runs the both-direction claim conflict check and the UPDATE in one transaction.

### 2FA / Passkeys

`GET /settings/2fa` — handler `settings_2fa` (`src/settings/two_factor.rs:73`), renderer
`render_2fa` (`src/settings/two_factor.rs:86`), template `templates/settings_2fa.html`.

A single settings flow aggregates three Kratos node groups; each renders as
its own card on the page:

- **TOTP** (`totp` group) — Kratos emits `totp_qr` (image data URL) +
  `totp_secret_key` + a `totp_code` confirm input on first enrolment. Post-
  enrolment those nodes are replaced by a `totp_unlink` submit. Detection:
  `totp_enrolled = flow.has_node("totp", "totp_unlink")`.
- **Recovery codes** (`lookup_secret` group) — Kratos emits
  `lookup_secret_regenerate` / `lookup_secret_disable` / `lookup_secret_reveal`
  or a `lookup_secret_confirm` button, depending on the flow state. After
  generation or reveal, the page lists the codes returned in `flow.lookup_codes`.
  A flow offering the reveal button does not yet contain codes to display.
- **WebAuthn / Passkeys** (`webauthn` + `passkey` groups merged) — Kratos
  emits a `webauthn_register_displayname` text input and a `button`-typed
  trigger node that fires the WebAuthn JS via `onclickTrigger`. The flow
  also carries `script` nodes (Kratos's own JS helpers) which are dumped
  via `Flow::webauthn_scripts` and reattached to the page. Enrolment
  state is `webauthn_enabled = !webauthn_nodes.is_empty()`.

Primary CTA promotion (`promote_primary`, `src/settings/two_factor.rs:162`) keeps the
intent readable:

| Section | Primary | Secondary |
| --- | --- | --- |
| TOTP | `totp_code` (Verify) | `totp_unlink` |
| Lookup | `lookup_secret_confirm`, `lookup_secret_regenerate` | `lookup_secret_disable`, `lookup_secret_reveal` |
| WebAuthn | `webauthn_register_displayname` (Add key) | per-key unlink buttons |

All three sections submit to the same flow form action — Kratos disambiguates
on the `method` hidden field (`totp` / `lookup_secret` / `webauthn` /
`passkey`).

Privileged session required (same gate as `/settings/password`); same
gone/missing-flow init dance.

### Password handoff (recovery)

Already covered in [Password](#password). Recap: this is the focused-mode
variant of `/settings/password` rendered when the settings flow originated
from `/recovery`. Template
`templates/settings_password_handoff.html`. Key differences from the
regular password page:

- No top nav, no settings sidebar (the user is on a one-shot path).
- Live countdown driven by `privileged_deadline_rfc3339`
  (`src/settings/mod.rs:191`) reading `flow.issued_at + 15m`.
- A secondary "Sign out without changing" form posts to `/logout`.
- On `state == "success"` we 303 to `/` instead of re-rendering.

### Account self-deletion

Danger zone for the signed-in user — permanent identity removal plus a
signed webhook fan-out to every OAuth2 client that registered a
deletion endpoint. Handlers in `src/settings/account.rs`; the deletion
itself is `identity::delete::delete_identity` (`src/identity/delete.rs`),
shared with the admin page, the `delete-identity` CLI, email reclaim and
`unverified-prune` (see [Identity deletion](#identity-deletion)); saga
state in `src/webhook/`; the outbox is `webhook_outbox`. Payloads are RFC 8417 Security Event Tokens signed EdDSA (Ed25519) or ES384 (P-384), per `[webhook].signing_alg`, by the Forseti-owned key at `[webhook].signing_key_path`, whose public half is published as JWKS at `/.well-known/webhook-jwks.json`.

Direction is one-way: **Forseti → apps**. Apps can clear their local
copy of user data, but they can't initiate identity deletion — that's
gated to the user (or an operator via `/admin/identities` or
`forseti delete-identity`).

`GET /settings/account` — handler `settings_account`
(`src/settings/account.rs:61`), template `templates/settings_account.html`.
Just the danger-zone landing page; only requires an active Kratos
session.

`GET /settings/account/delete` — handler `settings_account_delete`
(`src/settings/account.rs:73`), template
`templates/settings_account_delete_confirm.html`. Gated behind
`fetch_settings_subpage` (same `?refresh=true` flow as
`/settings/password`) so landing here means the user has freshly
re-authenticated within the privileged window. Renders the list of
apps that will be notified: `notified_clients` (`src/identity/delete.rs:260`),
the union of the live consent sessions and `app_authorizations`,
filtered by `client.metadata.forseti.account_deletion_url`.

`POST /settings/account/delete` — handler
`settings_account_delete_submit` (`src/settings/account.rs:119`). Saga:

```mermaid
sequenceDiagram
    autonumber
    participant User as User
    participant Forseti as Forseti
    participant DB as Forseti DB
    participant Kratos as Kratos
    participant Hydra as Hydra
    participant Worker as Webhook worker
    participant App as Downstream app

    User->>Forseti: POST /settings/account/delete (CSRF + confirm_email)
    Forseti->>Forseti: verify CSRF, privileged session, email match
    Forseti->>DB: sole-owner guard (orgs_where_sole_owner_with_other_members)
    Forseti->>Hydra: list_consent_sessions_by_subject(user_id)
    Forseti->>DB: app_authorizations of user_id
    Forseti->>Hydra: get_client per recorded app without a live consent (404 skipped)
    alt every lookup answered
        Hydra-->>Forseti: clients + metadata.forseti.account_deletion_url
    else a lookup failed
        Hydra--xForseti: error
        Forseti-->>User: error page; identity untouched, no outbox rows
    end
    Forseti->>DB: enqueue PENDING outbox row per (client, URL) with signed SET as payload
    Forseti->>Hydra: end the subject's OP sessions, grants kept (a failure aborts the rows, identity untouched)
    Forseti->>Kratos: admin_delete_identity(user_id)
    opt Kratos delete failed
        Forseti->>Kratos: admin_get_identity_optional(user_id)
    end
    alt deleted, or the lookup finds no identity
        Forseti->>DB: PENDING → CONFIRMED for event_id
        Forseti->>Hydra: revoke the subject's login sessions again, then its consent sessions
        Forseti->>DB: delete memberships, POSIX, profile, OIDC links, app authorizations, invites, keep the usernames reserved, NULL created_by/added_by references (best-effort, orphans reported)
        Forseti->>DB: audit row account.self_deleted, critical (audit_fallback stderr on Err)
        Forseti-->>User: 303 /login?msg=account_deleted + Set-Cookie clearing ory_kratos_session
        Worker->>DB: drain CONFIRMED rows where next_attempt_at ≤ now
        Worker->>App: POST <url> with compact JWS body (application/secevent+jwt), Accept application/json + X-Forseti-Event header
        alt 2xx
            App-->>Worker: 202 Accepted
            Worker->>DB: delivered_at = now
        else failure
            App-->>Worker: 400 {err, description} / 5xx / transport error
            Worker->>DB: attempts +=1, last_error = status and err, next_attempt_at = backoff(...)
            note over Worker,DB: After 12 attempts OR 72h: state = DEAD
        end
    else the lookup finds the identity
        Forseti->>DB: PENDING → ABORTED for event_id
        Forseti-->>User: error page; identity still exists
    else the lookup fails too
        Forseti->>DB: failed audit row, critical
        Forseti-->>User: error page; rows stay PENDING for reconcile_pending
    end
```

Key invariants (`TODO.md` §1):

- The worker only ever drains `CONFIRMED` rows. `PENDING` is invisible
  to it — guarantees no app is notified before Kratos has actually
  removed the identity.
- Rows a crash or an unanswered Kratos lookup left in `PENDING` are
  resolved by `reconcile_pending` (`src/webhook/outbox.rs`), which
  `spawn_reconcile` runs in the background when the server starts and every
  60 s after that: rows older than 5 minutes are reconciled against Kratos.
  If the identity is gone, flip to `CONFIRMED`; if it still exists, flip to
  `ABORTED`; without an answer they stay `PENDING`.
- A delivered row keeps `state = 'CONFIRMED'` with `delivered_at` set. `idx_webhook_outbox_drain` indexes `(state, next_attempt_at) WHERE delivered_at IS NULL`, so the drain, `reconcile_pending`, `dead_letter_count` and `list_dead` filter on `delivered_at IS NULL` to use it. `prune_finished` (`src/webhook/outbox.rs`), on the 60 s tick of `spawn_reconcile`, deletes rows delivered and `ABORTED` rows created more than `RETENTION_DAYS` (30) ago; `DEAD` rows stay.
- The outbox `payload` column stores a compact JWS: an RFC 8417 Security Event Token signed EdDSA (Ed25519, RFC 8037) or ES384 (P-384) by the Forseti-owned key loaded at boot (`webhook::SigningKey::load_or_generate`, `src/webhook/signing.rs`). Claims (`sign_set`): `iss` = Forseti's self URL without a trailing slash (`discovery::issuer`, the same value as the `issuer` of `/.well-known/forseti-configuration`), `aud` = receiver client_id, `jti` = event_id UUID, `sub_id` = `{ "format": "iss_sub", "iss", "sub" }` naming the deleted subject (SSF 1.0 section 3.1, RFC 9493), and a single empty object under `events` at the RISC URI `https://schemas.openid.net/secevent/risc/event-type/account-purged`. `sub_id.iss` is `OAuthBackend::issuer` as configured (`[hydra].issuer`, else `public_url`; the built-in server's issuer), signed untouched because receivers compare it byte for byte with their id_tokens. There is no `exp`. Header `typ` is `secevent+jwt` per RFC 8417 §2.3 and `kid` is deterministic (Ed25519: base64url(SHA-256(public key))[..16]; P-384: the RFC 7638 thumbprint) so receivers' JWKS caches survive Forseti restarts.
- Receivers verify against the JWKS published at `GET /.well-known/webhook-jwks.json` (handler `webhook::jwks_endpoint`): the signing key first, then any verification-only keys from `[webhook].verification_jwks_path` (`webhook::load_verification_jwks`, `src/webhook/jwks.rs`). Cache-Control is set to a day; with the deterministic `kid`, a Forseti restart doesn't invalidate any caches.
- Each delivery carries one Forseti-specific header,
  `X-Forseti-Event: <event_id>`, for body-less dedupe across
  retries. There's no separate transport-level signature — the
  JWS itself binds `iat` + `jti`, and the payload is signed once
  at enqueue time (not re-signed per retry).
- The worker's reqwest client has redirects disabled and a 10s
  request timeout. `account_deletion_url` is validated at admin
  save time to reject `http://`, loopback, link-local, RFC1918,
  IMDS, CGNAT, and unique-local IPv6 targets — defence in depth
  against SSRF through a confused-deputy admin action.
- Signing key rotation is operator-driven: drop a fresh PEM at `[webhook].signing_key_path` and restart. Because the public JWK shape is served from the Forseti-owned file, receivers' JWKS caches refetch on the next `kid` miss with no shared-secret-style coordination needed. At boot `webhook::check_queued_kids` (`src/webhook/outbox.rs`) refuses to start while a `PENDING` or undelivered `CONFIRMED` row carries a `kid` the JWKS would not publish.
- Retry: `1m * 2^attempt` with ±25 % jitter, capped at 6 h. Max 12
  attempts or 72 h max age, whichever fires first → `DEAD`.
- The same worker drains operator flow hook rows (`kind = 'hook'`, native build, queued `CONFIRMED` by `NativeBackend::enqueue_hook` in `src/identity_native/hooks/deliver.rs`). It branches on `kind` in `deliver` (`src/webhook/worker.rs`): a hook row goes through the unguarded `outbound::client(true)` without `validate_webhook_url`, with the stored method and body, `Content-Type: application/json`, `Ory-Webhook-Trigger-Id` (the row's `event_id`) and a new `Ory-Webhook-Request-Id` per attempt, and no `X-Forseti-Event`. Static and auth headers come from the configured hook the row's `hook_ref` names (`NativeBackend::hook_resolver`, handed to `spawn_worker`); a row whose `hook_ref` no longer resolves, or any hook row on the Ory build, goes to `DEAD` at once with `hook is no longer configured`. Retries, the 10 s timeout and `DEAD` follow the SET rules above. Delivery empties a hook row's `payload` (`record_outcome`), which can hold identity traits; a SET row keeps its own.
- On a refusal the worker reads at most 4 KiB of the body and stores the RFC 8935
  `err` code behind the status in `last_error` (`refusal_code`, `src/webhook/worker.rs`),
  only when it is 1 to 64 characters of `[a-z_]`, since the text is untrusted
  and rendered on `/admin/webhooks`. A `400` is retried like any other failure.
- No client with an `account_deletion_url` → no outbox writes; only the Kratos delete
  runs.
- A failed `list_consent_sessions_by_subject`, `app_authorizations` read or client lookup aborts the saga
  *before* the destructive call; a client that is gone (404) is skipped. Silently proceeding with an empty
  target list would destroy the Kratos identity while every integrator
  retained a stale copy with no notification — a compliance regression.
  The read-only confirm page (`list_apps_to_notify`) still degrades
  gracefully on the same Hydra failure since rendering an incomplete
  app list is harmless on the GET path.
- The `account.self_deleted` audit row uses `audit::log_critical`. On
  insert failure the row is emitted to stderr as a structured
  `audit_fallback` tracing event so compliance log scrapers can recover
  it. The Kratos identity is already destroyed at that point — `Err`
  cannot unwind the saga, but the additional log line makes the loss
  visible in the primary log stream beyond the fallback target.
- Success response clears the `ory_kratos_session` cookie via a
  `Set-Cookie: ory_kratos_session=; Path=/; HttpOnly; SameSite=Lax[;
  Secure]; Expires=Thu, 01 Jan 1970 00:00:00 GMT` header on the
  `/login?msg=account_deleted` redirect (`Secure` flag conditional on
  `self_.is_https()`). On https a second header clears
  `__Host-ory_kratos_session` the same way. The past `Expires` mirrors
  `clear_flash_cookie` — fixed RFC 1123 string in the epoch, no `time` crate dep. Works in
  the path-prefixed single-host topology (recommended); in split-origin
  deployments the browser scopes Kratos's cookie to Kratos's origin and
  the header is a no-op (the stale cookie sticks until the next request
  to Kratos returns 401).

Admin observability:

- `/admin/webhooks` — `webhooks::show` (`src/admin/webhooks.rs:129`),
  template `templates/admin/webhooks.html`. Lists DEAD rows with
  per-row requeue (back to `CONFIRMED`, attempts=0, `created_at` = now, so
  the row gets its full `max_age_hours` again) and discard
  (hard delete). POSTs to `/admin/webhooks/{id}/requeue` /
  `/admin/webhooks/{id}/discard`.
- `/admin/status` surfaces a count banner when `dead_webhook_count > 0`
  so operators see the problem even without opening `/admin/webhooks`.

### License activation

Forseti-owned settings page that activates a commercial-tier license blob signed by the offline `signet` issuer or its shop. No Kratos flow involved — the license is per-installation, not per-identity.

`GET /settings/license` — handler `settings_license` (`src/commercial/settings_page.rs:71`), template `templates/commercial/license.html`. Renders the current `LicenseStatus` (Unlicensed / Active / Grace / Expired) plus the activation textarea. Grace state surfaces a yellow banner counting down to the hard-gate date; Expired surfaces a red banner.

`POST /settings/license/activate` — handler `activate` (`src/commercial/settings_page.rs:201`). Decodes the base64 blob, verifies the ML-DSA-65 + Ed25519 composite signature with the handle's `signetlib::Verifier` (built once from `src/commercial/pubkey.der` and `src/commercial/web-pubkey.der`; a v1 Ed25519-only blob is refused as an unsupported format), classifies against the wall clock, upserts the singleton `forseti_license` row, and atomically swaps the in-memory `ArcSwap<LicenseStatus>` on `AppState`. Emits `audit::action::LICENSE_ACTIVATED` on success; verification failures log at `warn!` and surface a non-technical message via the flash cookie.

```mermaid
sequenceDiagram
    autonumber
    participant Admin
    participant Forseti
    participant DB as Forseti DB
    Admin->>Forseti: POST /settings/license/activate (blob)
    Forseti->>Forseti: verify::decode_and_verify(verifier, blob)
    alt valid signature
        Forseti->>DB: UPSERT forseti_license (singleton)
        Forseti->>Forseti: license.swap(classify(...))
        Forseti-->>Admin: 303 /settings/license (flash: activated)
    else bad signature / malformed / v1 format
        Forseti-->>Admin: 303 /settings/license (flash: error)
    end
```

`POST /settings/license/deactivate` — handler `deactivate` (`src/commercial/settings_page.rs:267`). DELETEs the singleton row, swaps the handle back to `LicenseStatus::Unlicensed`, emits `audit::action::LICENSE_DEACTIVATED`.

**Gate at call sites**: `state.license.feature(Feature::Orgs)` returns `Allowed | GraceReadOnly | Locked`. Locked branches render `templates/commercial/upsell.html` via `commercial::upsell::render_upsell`. GraceReadOnly is the soft-gate signal — GET handlers can keep rendering, but POSTs that mutate gated state should refuse with the upsell page.

### RP-initiated account management (`/handoff`)

External OAuth clients deep-link users into settings surfaces via the `/handoff` bridge. Forseti validates the request, sets a signed cookie that drives the "Continuing from <App>" banner above the navigation, and 302s to the per-action settings route.

```mermaid
sequenceDiagram
    actor User
    participant App as External app (Hydra client)
    participant Forseti as Forseti /handoff
    participant Hydra
    participant Settings as Forseti /settings/*

    User->>App: click "Set up 2FA"
    App-->>User: 302 /handoff?referrer=X&referrer_uri=...&action=2fa
    User->>Forseti: GET /handoff?...
    Forseti->>Hydra: GET /admin/clients/X
    Hydra-->>Forseti: OAuth2Client { name, logo_uri, redirect_uris, client_uri }
    Forseti->>Forseti: origin(referrer_uri) ∈ origins(redirect_uris ∪ client_uri)
    alt valid
        Forseti->>Forseti: write audit app.referrer.entered
        Forseti-->>User: 302 /settings/2fa<br/>Set-Cookie: forseti_app_referrer=<signed>
        User->>Settings: GET /settings/2fa
        Settings-->>User: HTML (banner above nav)
    else unknown client
        Forseti-->>User: 400 Bad Request
    else client not vouched or origin mismatch
        Forseti->>Forseti: write audit app.referrer.entered (failed)
        Forseti-->>User: 400 Bad Request
    end
```

`GET /handoff` — handler `handoff_enter` (`src/handoff/mod.rs`). Query params: `referrer` (Hydra `client_id`), `referrer_uri` (absolute URL), `action` (verb mapped to a path via the whitelist in `action_target`). Validates the client via `HydraBackend::get_client` and origin-matches the URI against the client's `redirect_uris` and `client_uri`. Sets `forseti_app_referrer` (signed HMAC-SHA256, 1h TTL, deterministic key from `cfg.self_.url`) and 302s to the action target. Both referrer params are co-required; if neither is set, the endpoint acts as a stable deep-link target with no banner (useful for Forseti-internal emails).

`GET /handoff/return` — handler `handoff_return`. Reads the cookie's stored `referrer_uri`, clears the cookie, 302s to that URI. Writes `app.referrer.returned`. The "Return to <App>" anchor on the banner targets this.

`POST /handoff/dismiss` — handler `handoff_dismiss`. CSRF-protected. Clears the cookie globally and redirects to `return_to` (path-only, validated) or `/settings`. The "×" dismiss button.

**Action whitelist** (`action_target` in `src/handoff/mod.rs`):

| Verb | Route |
| ---- | ----- |
| `2fa`, `totp`, `mfa` | `/settings/2fa` |
| `password` | `/settings/password` |
| `profile` | `/settings/profile` |
| `sessions` | `/settings/sessions` |
| `linked_providers`, `linked-providers` | `/settings/linked-providers` |
| `authorized_apps`, `authorized-apps` | `/settings/authorized-apps` |
| missing / unknown | `/settings` |

Destructive surfaces (account deletion) are intentionally absent — users navigate there from inside Forseti's nav, not via external deep-links.

**Banner rendering**. The cookie payload is read by the `ReferrerBanner` axum extractor (`src/handoff/mod.rs`) and threaded into each settings template struct as `referrer_banner: Option<ReferrerBannerView>`. `templates/base.html` declares an empty `{% block referrer_banner %}{% endblock %}` above `<header>`; settings templates override the block with `{% include "_referrer_banner.html" %}`. Other templates (dashboard, admin, orgs) don't override the block — the cookie persists but the banner only paints on settings pages in v1.

**Trust model**. `referrer_uri` is origin-bound to the client's registered URIs at entry time. The banner's "Return" URL comes from the cookie (signed) — a tampered cookie value fails HMAC verification and the banner silently doesn't render. `client_name` and `logo_uri` are read from Hydra at entry, not from query params, so a malicious link can't spoof the brand. Cookie is HttpOnly + SameSite=Lax + Secure when Forseti is HTTPS.

**Validation failures** for a registered client audit at `warning` severity with `metadata.error` set to `client_not_vouched` or `referrer_uri_origin_mismatch`, visible on `/admin/audit` so operators can spot misconfigured integrators. A failed `get_client` (unknown `referrer`, or Hydra down) only logs a `tracing::warn!`: the endpoint is anonymous, and a row per request would let anyone fill the table.

## OAuth2 / Hydra Flows

Forseti acts as Hydra's login + consent UI. Hydra issues challenges
(`login_challenge`, `consent_challenge`, `logout_challenge`); Forseti
resolves them against the Kratos session and accepts/rejects them via
Hydra's admin API. The Hydra wrappers live in `src/ory/hydra.rs`.

### Built-in OAuth build

With `--features oauth-native`, `OAuthImpl` is `NativeOAuth` (`src/oauth_native/mod.rs:65`) and the same `/oauth/login`, `/oauth/register`, `/oauth/consent`, `/oauth/logout` and `/oauth/device` handlers run unchanged against its `OAuthBackend` impl (`src/oauth_native/backend.rs:11`). The challenges are Forseti's own: requests live in `oauth_authorize_requests`, and every state change is a conditional `UPDATE ... WHERE state = <expected>`, so of two concurrent accepts or resumes exactly one wins.

- **Authorize** (`authorize_get`, `src/oauth_native/routes.rs:160`; GET at `/oauth2/authorize` and `/oauth2/auth`, a POST is answered with a 303 to the same request as a GET, `authorize_post`, `:194`): a URL-shaped `client_id` first goes through `resolve_cimd` (`:180`), which calls `oauth::cimd::resolve` with the client IP; `resolve` charges the CIMD per-IP limit (`AppLimits::cimd_ip`) only for a `client_id` without a metadata row, or with one that has no `cimd_doc_hash` (see [CIMD authorization shim](#cimd-authorization-shim-get-oauth2authorize)); a request with a repeated parameter skips it. Then `authorize_request` (`:201`): `validate` (`src/oauth_native/authorize.rs:294`) checks the client and redirect URI first (a failure there is a 303 to `/error` with `error` and `error_description` from `PageError::describe`, as Hydra sends its `urls.error`; the texts are fixed and never repeat the request), then everything else answers at the redirect URI with `iss`. `checked_redirect_uri` (`:796`) takes the client's only registered URI for a request without `redirect_uri` and without `openid`, and the request and code rows store `redirect_uri_sent = 0`. An `id_token_hint` must pass `NativeOAuth::verify_hint`, have the requesting `client_id` as its single audience (`logout::hint_audience`) and carry a `sub`, else `invalid_request` at the redirect URI. `login_step` (`:949`) reads the login session of the `forseti_op` cookie (`__Host-forseti_op` with `Path=/` on https, `Path=/oauth2` on http, `sessions::read_op_cookie`; logout reads it the same way) and decides skip, show login, `/oauth/register` (`prompt=create`) or `login_required`. Before that, `prompt=create` while `IdentityBackend::registration_enabled` is `false` is `invalid_request` at the redirect URI, and the discovery route passes the same flag to `discovery::document`, which then leaves `create` out of `prompt_values_supported`; `NativeOAuth::fetch_discovery` always lists it. `challenge::create` (`src/oauth_native/challenge.rs:305`) stores the request, and the browser gets a 303 to `/oauth/login?login_challenge=...` (or `/oauth/register`) plus a `forseti_flow` cookie with `Path=/oauth2/auth/resume/{flow_id}` binding that one request to it (`challenge::bind`, `:258`): its payload is the SHA-256 of the browser's signed `forseti_browser` value (`__Host-` prefixed on https, `Path=/`, 30 days), which `sessions::browser_value` mints when the browser has no valid one.
- **Login accept** (`accept_login`, `src/oauth_native/challenge.rs:526`): takes a `LoginAccept` whose `auth_time` the login handler reads off the identity session (`reauth::session_auth_time`, now when absent). A fresh login stores that time, capped at now, as the login result's and the new login session's `auth_time`; a skipped login keeps the stored session's. When the stored request carries an `id_token_hint` that no longer verifies, was issued to another client or names another `sub` (`matches_hint`, `:641`), the request is rejected with `login_required` instead, skipped or not. Otherwise it moves the request to `login_accepted`, writes the login session for a fresh login, and returns `/oauth2/auth/resume/{flow_id}?verifier=...` as `redirect_to`. The Hydra impl drops `auth_time`; Hydra stamps its own.
- **Resume** (`resume`, `src/oauth_native/routes.rs:349`; `challenge::resume`, `src/oauth_native/challenge.rs:914`): a path id that isn't the verifier's request is refused, and only a browser holding a valid binding cookie for that path whose payload matches its own `forseti_browser` value (`challenge::is_bound`, `:305`) may consume the verifier; a refused resume consumes nothing. A rejected request from `/oauth2/authorize` is the exception: its verifier is consumed by any browser, which gets the stored error at the redirect URI, never a code or `forseti_op`. From `login_accepted`, `to_consent` (`:1003`) computes the consent skip (`grants::consent_skip`, `src/oauth_native/grants.rs:118`, which gets the requested audiences without those consent can't grant (`grantable_audience`; a failed read means no skip), ignores `auto_granted` grants and needs every requested `claims` name covered by the grant's scope or its `granted_claims`, `ClaimsRequest::covered_by` in `src/oauth_native/claims.rs`), sets `forseti_op` for a fresh remembered login and redirects to `/oauth/consent?consent_challenge=...`. From `consent_accepted`, `issue_code` (`:1070`) stores the code against the grant `accept_consent` (`:820`) wrote, and `response::success` (`src/oauth_native/response.rs:36`) delivers `code`, `state` and `iss` by query redirect or `form_post`. After the consume, in the same transaction, `issue_code` locks the request's `oauth_login_sessions` row with a no-op `UPDATE` (`sessions::session_lock`), for a fresh login and a skipped one alike. Revocation (`sessions::revoke_by_sid`, `revoke_for_subject`) deletes the session before its unredeemed codes, so it either finds the code or stops it, and no code is left under a `sid` a back-channel logout can no longer reach. A missing row deletes the request's consent grant and answers `access_denied` with "The sign-in session ended.", and a missing grant `access_denied` with "The consent was revoked.", both at the redirect URI with `state` and `iss`. A rejected request goes back through `deliver_rejection` (`:1133`). The code, error and device responses clear the binding cookie.
- **Login and consent reads** (`get_login_request`, `get_consent_request`, `src/oauth_native/challenge.rs:510`, `:707`): a live request already past the challenge's step answers `ChallengeGone` with the stored authorize request URL as `redirect_to` (`pending_or`, `gone`, `:488`, `:503`), so a reload restarts the request on the live OP session. Accept and reject of such a challenge answer `ChallengeError::Used`. Reads, accepts and rejects of an expired request answer `ChallengeExpired` until maintenance deletes the row a day after its expiry; an unknown or deleted one is `ChallengeError::Unknown`.
- **Consent accept** (`accept_consent_request`, `src/oauth_native/backend.rs:41`, into `accept_consent`): `finalize_consent` passes the handler's `GrantPath` through the trait; a grant reached on the no-screen path (`GrantPath::Auto`) without an earlier grant is stored with `auto_granted = 1` and never backs a later consent skip.
- **Token** (`token`, `src/oauth_native/token_endpoint.rs:345`): `authenticate_client` (`:256`) authenticates the client by its registered method (Basic with an empty secret counts as a bare `client_id`, so it authenticates only a `none` client, as in fosite), `Lifetimes::for_client` (`src/oauth_native/lifetimes.rs`) picks the token lifetimes for the client and grant, then the code is redeemed (`redeem_code`, `src/oauth_native/tokens.rs:404`; `redirect_uri` byte for byte, or absent when the code row has `redirect_uri_sent = 0`), the refresh token rotated (`refresh`, `:610`) or the device code redeemed (`redeem_device_code`, `:427`; both redemptions share `consume`, `:450`), then `mint` (`src/oauth_native/token_endpoint.rs:525`) signs the `at+jwt` access token and, with `openid`, the ID token. A replayed code or refresh token deletes the refresh tokens of its family; a replayed authorization code or refresh token also sets the grant's `tokens_revoked_at`. A refresh token expires at the latest at the grant's `handled_at` plus `[oauth].refresh_token_max_age_secs`, and a refresh past that is `invalid_grant`.
- **Revocation and introspection** (`src/oauth_native/revocation.rs`): `revoke` (`:63`, `POST /oauth2/revoke`) puts an access token of the caller on the `oauth_revoked_tokens` denylist by `jti` until `exp` plus 60 s and, when it carries `gid`, deletes the grant's refresh tokens through `tokens::revoke_grant_refresh` (`src/oauth_native/tokens.rs:316`), or hands anything else to `tokens::revoke_refresh` (`:275`), which deletes the caller's refresh token family and sets the grant's `tokens_revoked_at`. `introspect` (`revocation.rs:195`, `POST /oauth2/introspect`) is mounted on the internal listener (`routes::internal_router`, `src/oauth_native/routes.rs:163`) for confidential clients. Userinfo and introspection read both through `live_grant` (`revocation.rs:139`).
- **Keys** (`src/oauth_native/keys.rs`, `src/oauth_native/mod.rs`): the loaded `KeySet` sits in an `ArcSwapOption`. `reload_keys` (`mod.rs:150`) reloads at most once per 2 s; `verify_jwt` and `verify_hint` (`:174`, `:188`) reload once on an unknown `kid` and retry, `published_keys` (`:234`) reloads when the stored `kid` list differs, and the hourly maintenance pass reloads too. `keys::rotate` (`keys.rs:241`), behind `forseti rotate-oauth-key` (`src/lib.rs:201`), checks every row opens under the seal, then retires the active row and inserts a new one in one transaction. `keys::remove` (`keys.rs:257`), behind `forseti remove-oauth-key` (`src/lib.rs:228`), reads the row's status and deletes it only when it is retired, in one transaction; an unknown `kid` and an active key are refused.

On `oauth-native` the ungated `src/oauth/cimd.rs` runs inside the authorize handler; the Hydra-only shim (`src/oauth/cimd_shim.rs`) is not mounted.

```mermaid
sequenceDiagram
    participant RP as Relying party
    participant B as Browser
    participant F as Forseti (/oauth2/*)
    participant L as Forseti (/oauth/login, /oauth/consent)
    RP->>B: redirect to /oauth2/authorize?...
    B->>F: GET /oauth2/authorize
    F->>F: validate, store request
    F->>B: 303 /oauth/login?login_challenge=... + forseti_flow (Path=/oauth2/auth/resume/{flow_id}) (+ forseti_browser)
    B->>L: GET /oauth/login
    L->>F: accept_login_request (in process)
    L->>B: redirect to /oauth2/auth/resume/{flow_id}?verifier=...
    B->>F: GET /oauth2/auth/resume/{flow_id} (binding and browser cookies)
    F->>B: 303 /oauth/consent?consent_challenge=... (+ forseti_op)
    B->>L: GET /oauth/consent, user approves
    L->>F: accept_consent_request (in process)
    L->>B: continue to /oauth2/auth/resume/{flow_id}?verifier=...
    B->>F: GET /oauth2/auth/resume/{flow_id} (binding and browser cookies)
    F->>B: 303 redirect_uri?code=...&state=...&iss=... (clears forseti_flow)
    B->>RP: callback
    RP->>F: POST /oauth2/token
    F->>RP: access_token (at+jwt), id_token, refresh_token
```

**Device flow** (`src/oauth_native/device.rs`). `POST /oauth2/device/auth` (`device::authorize`, `:386`) authenticates the client, refuses `audience` and `resource` with `invalid_target` (RFC 8707 section 2; the row has no column for them), checks the device grant and scope, and stores an `oauth_device_codes` row (device code hashed, user code `XXXX-XXXX`, 600 s, interval 5 s, at most 1000 `pending` rows per client); the POSIX module calls the same code in process (`device::start`, `poll_token`). A device row is `pending` until one of its requests settles it as `approved` or `denied`. On `/oauth/device` confirm, `NativeOAuth::accept_user_code_in_browser` normalises the typed code (`device::accept_user_code`) and `challenge::accept_user_code` (`src/oauth_native/challenge.rs:405`) stores a flow row with `response_mode = device` for the pending, unexpired row and leaves the row as it is; the flow's `redirect_uri` holds the device code hash (`FlowRow::device_code_hash`), and the flow expires with the device code. It returns the flow id and the login URL; the 303 to it carries a `forseti_flow` binding for that flow (plus `forseti_browser` when the browser has none), as the authorization endpoint sets one. A refused code sets no cookie. Each confirmation of a pending code, in any browser, starts a flow of its own, so a code confirmed and abandoned (closed tab, lost cookie, another account) can be confirmed again. Their number is bounded by the per-IP limit on `/oauth/device`, the signed-in session it needs and the device code's 600 s. Login and consent run unforked, but consent skip is never consulted and `accept_consent` refuses an automatic accept. Every resume of a device flow, a rejected one included, needs the binding like a code flow's (the login URL of a confirmed code doesn't complete in another browser, so the RFC 8628 section 3.3.1 confirmation can't be skipped) and sets no `forseti_op`; a flow whose code is no longer `pending` ends at `to_consent` (`:1003`) on `/oauth/device/done?error=1` instead of a consent screen. `approve_device` (`:1181`) locks the flow's login session as `issue_code` does, moves the device row from `pending` to `approved` with a conditional `UPDATE` naming the flow in `flow_id`, then stores a code row keyed by the device code hash, in one transaction. When the login session is gone it deletes the flow's consent grant, leaves the device row `pending` and ends on `/oauth/device/done?error=1`. `deny_device` (`:1262`) moves it to `denied` the same way only for a denial at the consent screen (`access_denied`); any other rejected flow, a login rejection or a server-side failure, ends on the error page and leaves the row `pending` for the code's other flows. The first approval or denial of any of a code's flows wins: a later one finds no `pending` row, stores nothing, drops the consent grant its flow wrote and ends on `/oauth/device/done?error=1`, as does an expired row. A denial at the consent screen that settled the row answers `/oauth/device/done?cancelled=1`, an approval `/oauth/device/done`; each clears the binding. Anyone signed in who holds the code can deny it, as the PAM cancel path lets a non-target deny a PAM session. The poll at the token endpoint answers `authorization_pending` while the row is `pending` and redeems an approved one once through `redeem_device_code`; RFC 8628 errors, with `slow_down` raising the interval by 5 s. `/oauth/device` approves a PAM code only for the account its POSIX `device_sessions` row names, and any other client's code through the backend (see [Browser verification leg](#browser-verification-leg)).

**Logout** (`src/oauth_native/logout.rs`). `GET|POST /oauth2/sessions/logout` (`get`, `post`, `:129`, `:142`) parses the parameters (`Params::parse`, `:95`: 16 KiB cap, `state` up to 2048 bytes, no repeats) and `open` (`:194`) stores an `oauth_logout_requests` row: with an `id_token_hint` (`NativeOAuth::verify_hint`, signature, issuer and `typ`, `exp` ignored) the hint's `aud`, `sid` and `sub`, a matching `client_id`, a registered http(s) `post_logout_redirect_uri`, and as `browser_sid` the `forseti_op` session when it is another session of the hint's `sub`; without one the `forseti_op` session, and with a `client_id` a redirect URI that client registers (`check_redirect`, `:281`). A redirect URI with neither is refused, a `client_id` without a redirect URI ignored. The row's `hinted` column says whether a hint named the session: `get_logout_request` reports it as `rp_initiated`, so a request by `client_id` follows the browser-session rules of `ending` (`src/oauth/logout.rs:253`), where another signed-in user is refused and never counts as a stale hint. Every refusal is a 303 to `/error?error=invalid_request` with a fixed `error_description` (`Refused::description`), a failed lookup a plain `/error`, a request with no session to end a 303 to `/signed-out`, success a 303 to `/oauth/logout?logout_challenge=...`. The shared `/oauth/logout` POST calls `accept_logout_request` (`:383`), which ends the session, then `browser_sid` if it still belongs to the request's subject, consumes the row once, and returns the redirect URI with `state` if still registered, else `/signed-out`, with the front-channel logout URLs of both session ends joined, exact duplicates removed. A stale hint (see [OAuth Client Logout](#oauth-client-logout-rp-initiated)) calls `reject_logout_request` (`:354`) instead, which consumes the row and ends no session. `continue_nav::continue_after_logout` (`src/oauth/continue_nav.rs:76`) renders the continue page with one hidden iframe per http(s) URL and a 3 s refresh delay when there is at least one; the Hydra adapter returns no URLs, since Hydra renders its own.

**Back-channel logout.** `revoke_login_session_by_sid` (`src/oauth_native/backend.rs:211`) is `logout::end_session` (`src/oauth_native/logout.rs:505`) with its front-channel URLs discarded: it reads the session and the clients with a grant under the `sid` and a `backchannel_logout_uri` or `frontchannel_logout_uri` (`recipients`, `:452`), deletes the session (`sessions::revoke_by_sid`), and only if that call deleted the row spawns one delivery per back-channel recipient into a tracked `JoinSet` (`spawn_deliveries`, `:520`) and returns the front-channel URLs, each with `iss` and `sid` appended (`frontchannel_url`, `:493`). `Delivery::send` (`:578`) checks the target with `outbound::check_target`, signs a `logout+jwt` (`jwt::logout_token_claims`, `src/oauth_native/jwt.rs:142`: `iss`, `aud`, `iat`, `exp` 120 s, `jti`, `sub`, `sid`, `events`) and POSTs `logout_token=` with a 3 s timeout; a failure logs the client id and host and audits `oauth.backchannel_logout.failed`, without retry. `drain_deliveries` (`src/oauth_native/mod.rs:241`) waits up to 5 s for them at server shutdown and before `delete-identity` and `unverified-prune` exit. `revoke_login_sessions_for_subject` sends none.

```mermaid
sequenceDiagram
    participant RP as Relying party
    participant B as Browser
    participant F as Forseti (/oauth2/sessions/logout)
    participant L as Forseti (/oauth/logout)
    participant C as Clients' backchannel_logout_uri
    participant FC as Clients' frontchannel_logout_uri
    RP->>B: redirect to /oauth2/sessions/logout?id_token_hint=... (or client_id=...)&post_logout_redirect_uri=...&state=...
    B->>F: GET
    F->>F: verify_hint or read the forseti_op session, check client and redirect URI, store request
    opt no hint and no live forseti_op session
        F->>B: 303 /signed-out, or on to / while signed in to Forseti
    end
    F->>B: 303 /oauth/logout?logout_challenge=...
    B->>L: GET, confirm, POST
    L->>F: accept_logout_request (in process): end_session(sid), end_session(browser_sid)
    F--)C: POST logout_token=<logout+jwt> (detached, 3 s, once)
    L->>B: continue page with hidden iframes, refresh after 3 s (0 s without frames)
    B->>FC: GET frontchannel_logout_uri?iss=...&sid=... (one iframe per client)
    B->>RP: continue to post_logout_redirect_uri?state=... or /signed-out
```

`maintenance::prune` (`src/oauth_native/maintenance.rs:123`), started by `maintenance::spawn` (`:61`), runs hourly and reloads the signing keys after each pass.

### OAuth Login

`GET /oauth/login?login_challenge=...` — handler `oauth_login`
(`src/oauth/login.rs:31`). This is the first step of every OAuth2 authorization
request — Hydra redirects the user here once it's received the `/oauth2/auth`
call from the relying party.

Behaviour:

1. `OAuthBackend::get_login_request` to resolve the challenge.
2. `prompt`, `max_age` and `id_token_hint` are read from the challenge's
   `oidc_context`. The built-in server fills them from the stored request;
   the Hydra adapter (`lift_request_params`, `src/ory/hydra.rs`) from the
   `request_url` query, with a `request` object's values in their place
   (Hydra verified it). A `request_uri` object isn't read on Hydra, so its
   values don't count there. `organization_id` and `idp_hint` are read from
   `request_url`. `prompt=none` combined with any other value is rejected
   with `invalid_request` (behind Hydra v26 this rarely triggers: with `login` in the value Hydra
   disregards the remembered session and answers `login_required` itself).
   With `prompt=none`, every step below that would show a page rejects the
   challenge instead: no session or an AAL/`max_age`/`prompt=login` re-auth →
   `login_required`; the username step → `interaction_required` (OIDC Core
   3.1.2.1, 3.1.2.6). An `organization_id` the user would have to join is
   ignored under `prompt=none`, as if the org were unknown, so the answer
   doesn't tell the client whether the user could join it.
3. Stale remembered login: Hydra says `skip=true` for a subject this browser
   is no longer signed in as (the Kratos session ended by another route).
   Accepting would make Hydra restart with `prompt=login`, a second sign-in,
   so the handler revokes that `sid` and redirects to the original authorize
   URL. It revokes only a `sid` whose recorded Kratos session is gone, or one
   without a recorded session (`stale_sid_is_abandoned`). A live recorded
   session belongs to someone else: the handler revokes nothing and
   redirects to the authorize URL with `prompt=login` added
   (`restart_or_reject`, `with_prompt_login`; OIDC Core 3.1.2.3), where the
   OP no longer skips the login, so the browser's own user signs in again.
   It rejects with `login_required` instead when `prompt` holds `none`, when
   the request carries an `id_token_hint` (on the built-in server only one
   whose `sub`, read through `NativeOAuth::hint_subject`, is the remembered
   subject or can't be read; any other hint restarts, and `matches_hint`
   rejects a sign-in by anyone but the hinted user; Hydra answers a hint for
   another user before this step), or when `request_url` carries
   `request` or `request_uri`, whose `prompt` would override the query's
   (only on Hydra: the built-in server stores the object's values in
   `request_url` without either parameter), or when `request_url` has no
   `client_id` (a form-POST request on Hydra). A missing session is
   re-checked with `whoami` first, and a failed lookup rejects with
   `temporarily_unavailable` instead of ending the user's app sessions.
4. No session → 302 to `/login?return_to=/oauth/login?login_challenge=...`
   so the user lands here again post-auth. An email-shaped `login_hint` rides
   along as `&login_hint=` and prefills the identifier (and the sign-up email
   when the visitor switches to Create account). A syntactically valid
   `idp_hint` (`[A-Za-z0-9._-]{1,64}`, `parse_idp_hint_param`) rides along as
   `&idp_hint=` (see [Upstream provider hand-off](#upstream-provider-hand-off-idp_hint)).
   One missing from the cached provider list logs a warning and is still
   forwarded; the flow's own provider nodes decide. With a session, a
   `prompt=login` or `max_age` ask the session doesn't meet → 303 to
   `/login?refresh=true&return_to=<this login>` with a signed
   `forseti_oauth_reauth` mark (`reauth::mark_set_cookie`,
   `src/oauth/reauth.rs`, 15 minutes) holding the hex SHA-256 of the
   challenge, the session's `auth_time` and the bounce time; a challenge
   with an `id_token_hint` runs to a few KB, so the mark stores only its
   hash. On the way back `reauth::read_mark` takes the mark only for the
   same challenge's hash, and the ask is met once `auth_time` has moved
   past the recorded one and lands at or after the bounce.
5. ACR step-up: if the challenge's `oidc_context.acr_values` contains
   `aal2` and the session's AAL is below that, 302 to
   `/login?aal=aal2&return_to=...`. Kratos demands a second factor and
   bounces the user back. Note this is the *explicit* step-up; under the
   reference config (`session.whoami.required_aal: highest_available`) an
   enrolled user is also forced to AAL2 via the whoami-403 path before this
   handler ever accepts the login, even when the RP didn't request `aal2`.
6. Username step: when the RP asked for `profile`, the identity is new
   (created within the hour, `Session::is_new_account`) and has no handle,
   302 to `/onboarding/username?return_to=<this login>` (`src/profiles/onboarding.rs`),
   unless the client has `metadata.forseti.skip_username_prompt`
   (`OAuthClient::skips_username_prompt`).
   The page saves through the same `settings::profile::save_username` the
   profile page uses (validation, uniqueness, `profile.username_changed`
   audit); "Skip for now" returns with `skip_username=1`, which this handler
   honours for the rest of the flow, and a `forseti_username_skipped` cookie
   keeps it skipped for that account on this browser. Apps that provision
   local accounts from `preferred_username` (Forgejo, Gitea) then get a handle
   instead of asking.
7. Otherwise: record the Hydra `sid` (`op_sessions::record`; a failed write
   rejects with `temporarily_unavailable`, since logout couldn't find an
   unrecorded `sid`), then
   `OAuthBackend::accept_login_request` with `subject = identity.id`,
   `remember = true`, `amr` mapped onto RFC 8176 values from
   `session.authentication_methods` and each entry's AAL (`code` at AAL2 adds
   `mfa`; left out for an upstream-provider-only login, whose methods
   Forseti doesn't know), `acr = session_aal` and
   `auth_time` from `reauth::session_auth_time` (now when the session has
   none), all in one `LoginAccept`. Hydra ignores `auth_time`; the built-in
   server puts it in the ID token. Returns a redirect to either the consent
   endpoint or directly back to the RP (Hydra decides).

Failures while the challenge is valid (Hydra accept errors, a session
without an identity) reject it back to the RP with `server_error` or
`temporarily_unavailable` (`login::reject`); only a challenge Hydra can't
resolve lands on `/error`. An expired one (Hydra's 401, or on the built-in
OAuth build a stored request past its 30 minutes, `ChallengeExpired`) is
logged at info and gets a 303 to `/error?error=request_expired`, where
`error_page` (`src/auth/error.rs`) shows one fixed translated text that sends
the user back to the app. A challenge already handled (Hydra's 410 with a
`redirect_to`, or on the built-in OAuth build a request past the login step,
its stored authorize URL as `redirect_to`), surfaced as `ChallengeGone`, gets
a 303 to that `redirect_to`, the original authorize URL.

`GET /oauth/register?login_challenge=...` — `oauth_register`
(`src/oauth/login.rs:588`), Hydra's `urls.registration`. The authorize shim
rewrites `prompt=create` (Initiating User Registration 1.0) to Hydra's
`prompt=registration`, and Hydra sends the challenge here. A signed-out
visitor goes to `/registration` with the challenge as `return_to` (and the
`login_hint` prefilled, and the `idp_hint` forwarded as in step 4);
registration, verification and Continue return to `/oauth/login`, which
finishes the flow. A signed-in visitor goes straight to `/oauth/login`. A
challenge already handled gets the same 303 to its `redirect_to` as on
`/oauth/login`, and an expired one the same 303 to `/error?error=request_expired`. While registration is closed on the native identity build, a
challenge that reaches it goes to `/registration` as above and ends on
`/error?id=self_service_flow_disabled`.

#### Upstream provider hand-off (`idp_hint`)

`src/auth/idp_hint.rs`. A relying party names an upstream provider id on
the authorization request and an anonymous user goes straight to it. An account
switch on the consent screen drops the hint (`without_idp_hint`,
`src/oauth/consent.rs`), so the user gets the normal sign-in page.

On the native build the `Init` arm of `/login` and `/registration` passes the
hint on to `/self-service/{login,registration}/browser` (`idp_hint::with_hint`),
and that route creates the flow and 303s to the provider
(`NativeBackend::hinted_hop`, `src/identity_native/flows/upstream.rs`), so no
Forseti page renders. A provider that isn't configured, `aal=aal2` or `refresh`
leaves the browser on the flow's page, and so does a provider that can't be
reached, with message `9000002`. The browser reaches the provider without a
document in between, so no form of Forseti's may lead here while its submission
is still being redirected.

On the Ory build Kratos takes the provider choice only as a form POST from the
browser, so a page hands off:

1. `/oauth/login` (no session, after the `prompt=none` rejection) and
   `/oauth/register` forward `&idp_hint=` to `/login` or `/registration`.
2. `Init` arm of `/login` and `/registration`: Kratos's init hop drops the
   query, so `idp_hint::init_cookie` sets the one-shot `forseti_idp_hint`
   cookie (HttpOnly, 600s, path `/login` or `/registration`), unless `aal`
   or `refresh` is on the query.
3. `Ready` arm: the hint comes from the query, else the cookie
   (`idp_hint::Requested`). `idp_hint::matching_provider` takes it only when
   the flow's own `oidc` `provider` submit nodes offer it and the flow is
   neither `requested_aal == "aal2"` nor `refresh == true`. A match renders
   `templates/idp_handoff.html` (`render_handoff`, `Cache-Control: no-store`):
   a form posting the flow's hidden inputs (`csrf_token`) plus hidden
   `method=oidc` and `provider=<id>` straight at Kratos, submitted by an inline
   script, with a visible button for no-JS browsers. A miss logs
   `idp_hint not offered by this flow; showing sign-in` and renders the normal
   page. Either way the cookie is cleared, so a failed provider round trip
   lands on the normal page instead of looping.
4. Kratos 303s to the provider; `form-action` admits it through
   `flow_auth_origins` (built-in providers) or `[security].extra_form_action`.

```mermaid
sequenceDiagram
    participant RP as Relying party
    participant B as Browser
    participant F as Forseti
    participant H as Hydra
    participant K as Kratos
    participant U as Upstream IdP
    RP->>B: /oauth2/authorize?...&idp_hint=github
    B->>H: /oauth2/auth (via the shim)
    H->>B: 302 /oauth/login?login_challenge=...
    B->>F: GET /oauth/login (no session)
    F->>B: 302 /login?return_to=...&idp_hint=github
    B->>F: GET /login
    F->>B: 303 Kratos /self-service/login/browser + Set-Cookie forseti_idp_hint
    B->>K: init flow
    K->>B: 303 /login?flow=<id>
    B->>F: GET /login?flow=<id> (cookie)
    F->>K: get flow
    F->>B: 200 hand-off page, clears forseti_idp_hint
    B->>K: POST flow form (csrf_token, method=oidc, provider=github)
    K->>B: 303 upstream authorize
    B->>U: sign in
    U->>B: 302 Kratos callback
    B->>K: callback, session issued
    K->>B: 303 /oauth/login?login_challenge=...
    B->>F: GET /oauth/login (session) -> accept login, consent
```

The provider list in discovery: `AppState::idp_provider_ids` (`src/state.rs`)
probes Kratos's `/self-service/login/api` without cookies
(`probe_oidc_provider_ids`, `Flow::oidc_provider_ids`) and
caches the ids for an hour, serving the last good list while Kratos is down
and an empty one (retried after 30s) on a cold failure.
`hydra_front::augment_discovery_doc` adds them as
`idp_hints_supported: [{id, name}]`, names from `oidc_providers::display_name`
(a custom id gets its first letter capitalised), and leaves the key out when
the list is empty. On the native build `probe_oidc_provider_ids` returns the
`[[identity.oidc_providers]]` ids without a network call; see
[Upstream sign-in (native build)](#upstream-sign-in-native-build) for the
provider round trip.

### Consent

`GET /oauth/consent?consent_challenge=...` — handler `oauth_consent`
(`src/oauth/consent.rs:118`), template `templates/consent.html`.

`POST /oauth/consent` — `oauth_consent_submit` (`src/oauth/consent.rs:566`).

Two paths through this handler:

**Auto-grant** (`consent_policy`, `src/oauth/consent.rs`): an
**operator**-vouched client (`oauth_client_metadata.source = 'admin'` and
verification on; `Row::is_admin_vouched`, fail-closed on DB error) skips the
page when Hydra says `skip == true` (a remembered consent for this user ×
client × scope tuple) or the client carries `skip_consent == true`; an
**org**-vouched client skips only on a consent the user chose to remember.
The auto-grant is itself remembered at Hydra, so a later `prompt=none`
authorize gets a code without UI. On the built-in OAuth build a grant made
on this path for `skip_consent` (not from a remembered consent) is stored
with `auto_granted` and never backs a later consent skip, so turning
`skip_consent` off brings the screen back. Never for the PAM device client or a CIMD
client, whatever its verification. `skip_consent` is ignored for every CIMD/DCR row, every org-created client
(`source = 'org'` — an org owner can create a client in their own org, so
their word is not an operator review), and any client Forseti has **no
metadata row for at all**: Hydra's `/oauth2/register` is publicly routed
in some deployments, so "no row" includes "registered itself a minute ago".

The same `is_admin_vouched` read drives the handoff "Return to <app>"
banner. The "Reviewed by your administrator" badge, here and on
`/settings/authorized-apps`, reads `is_admin_vouched() || is_reviewed_cimd()`,
display only: the template's `verified` never reaches `consent_policy`. A verified `source = 'org'` client renders
a distinct, weaker label instead, but only when it belongs to the Default org or the
subject is a member of its org; anyone else gets the caution banner, and so does everyone when
the membership lookup fails. That check is display only too: `consent_policy` reads `is_org_vouched`.
Clients without a row are stamped `source = 'admin'` and verified by the one-shot
`forseti reconcile-client-metadata` verb, all but the URL-shaped ids; it follows the client list's
next-page cursor to the end and is a **deploy step**, not a
boot task — Forseti's database and Hydra's are separate servers, so no
migration can enumerate Hydra's clients. Before
auto-granting or rendering the page, the handler verifies the Kratos session
subject matches Hydra's claimed subject — without this check a crafted
consent link bound to identity A could be auto-granted while identity B is
signed in, or show A's email and requested scopes to whoever holds the
challenge. Mismatch (`reject_unless_session_subject`, `src/oauth/consent.rs:939`) → 302 to `/error` with a warning log; the challenge is left untouched, so its owner can still decide it, and on the Hydra build the client gets no `access_denied` (the request expires at Hydra if nobody decides). Same on both builds.

**Audience check before an auto-grant** (`audience_already_approved`, `src/oauth/consent.rs`). Hydra's `skip` compares scopes and never the audience, and the built-in server's is computed before the consent handler reads the registry, so a resource can be enabled in between. On both builds an auto-grant that rests on a remembered consent also needs every audience the page would show to be approved. The client's own id is never shown, so it needs no approval. An audience is approved when one of the following holds:

- it is on the `audience` of a `source = 'admin'` client and matches no registry row, enabled or not. A registry row found there proves nothing, because on the Hydra build consent writes a granted resource onto the client for whichever user approved it;
- one of the subject's own consent sessions for this client has `remember = true` and holds it (`list_consent_sessions_by_subject`, matched by `held_audience` in `src/oauth/mod.rs`: verbatim, then canonical). The built-in server lists an `auto_granted` grant with `remember = false`, so one given under `skip_consent` approves nothing there. A failed listing, or on the Hydra build one cut off at its 50-page cap before the audience turned up, approves nothing.

`skip_consent` on an operator-vouched client covers every audience, and a request that resolves to no audience makes no listing call.

With an audience missing, the handler sends a 303 to the request's own authorize URL with `prompt=consent` (`with_prompt_consent`: `none`, `login` and `max_age=0` are dropped, everything else stays, `login_hint` and a positive `max_age` included). It doesn't render the page on the spot because both servers store a consent given on a skipped request as skipped and never list it, so the same question would come back every time. After the restart the server reports `skip = false`, the page shows, and with "remember my decision" ticked the consent is found next time. Without the tick the next request restarts again. Where a restart can't work (`request` or `request_uri` on the URL, or no `client_id` because the parameters came in a form POST), or when `prompt=consent` is already there, which also stops a loop, the page renders directly. A client with a request object therefore sees the page on every sign-in, even with the box ticked, until it sends `prompt=consent` once.

With `prompt=none`, a consent that isn't auto-granted is rejected with
`consent_required` instead of rendering the page or restarting.

**Interactive**: render the consent page. The "remember my decision"
checkbox only renders where a remembered consent takes effect (operator- or
org-vouched, non-CIMD, non-PAM clients). Scopes come from
`req.requested_scope`; descriptions are pulled from
`AppConfig.oauth.scope_descriptions` (operator-supplied) with the scope
name as fallback. `openid` is rendered with a disabled checkbox AND a
hidden duplicate input — Hydra rejects acceptance if `openid` is missing
from `grant_scope` on an OIDC flow, so we always submit it. The email
shown in the "Signed in as ..." line comes from the session, which the
subject check above has matched to Hydra's `subject`. The account chooser
looks up the other remembered accounts only.

**`claims` rows** (built-in OAuth build; the Hydra build's context never
carries a `claims` request): `claims_request_of` reads the stored
`ClaimsRequest` (`src/oauth/claims_request.rs`), and `extra_names` picks the
requested names whose covering scope (`covering_scope`, over `SCOPE_CLAIMS`)
was not requested. `claim_rows` groups them into one extra
`ConsentScopeView` per covering scope, `claims_only: true`, with the
scope's existing description and the names under it; the template renders
it as a ticked `grant_claim_scope=<scope>` checkbox (`claim-scope-<scope>`),
never as `grant_scope`. On submit, `ticked_claim_names` keeps the stored
request's extra names whose covering scope was ticked
(`extra_names(requested).within(ticked)`), so the form only filters and
cannot add a name. The auto-grant path grants every extra name.

**CIMD client identity**: when the metadata row has `source = 'cimd'`,
the client_id URL's host renders as the primary identity line
(`cimd::cimd_host`, `src/oauth/cimd.rs:208`) with the document's
self-asserted `client_name` demoted to a secondary line. An unverified
row gets the caution banner; a verified one (`is_reviewed_cimd`) gets the
"Reviewed by your administrator" checkmark instead, and stays manual:
`consent_policy` gets `is_cimd` and `is_admin_vouched`, so no auto-grant
and no remember. Names inside a CIMD document are self-asserted; the host
is what its operator provably controls.

Submission decisions: the handler fetches the consent request once and
checks the session subject owns it before acting on any decision, deny
included, so a deny posted from another account's browser hits the subject
gate (`/error`, request untouched) and is never recorded as the owner's
decision. `switch_account` (`src/oauth/consent.rs:984`, both entry points)
runs the same gate before the session teardown, the audit event and the
restart redirect, since the restart URL carries the owner's authorize
parameters. On a device flow or for the PAM client (`may_switch_account`)
the restart would land on an already used user code, so the page offers no
switch and a switch POST answers `/error` with the request untouched. A
failed fetch answers `/error` and rejects nothing.

- `decision = deny` → `OAuthBackend::reject_consent_request` with
  `access_denied`. RP gets an OAuth2 error redirect.
- `decision = accept` → `finalize_consent` (`src/oauth/consent.rs:1692`).
  Resolves the audience policy (below), fetches the identity, folds
  traits into id_token claims by granted scope
  (`build_id_token_claims`, `src/oauth/consent.rs:2034`), copies the
  `metadata_admin` keys named by the registry rows of the granted audiences
  into `session.access_token` (`access_token_claim_keys`,
  `build_access_token_claims`), records the app in `app_authorizations`
  (a failed write rejects with `temporarily_unavailable`), then
  `OAuthBackend::accept_consent_request` with the granted audiences and
  `GrantPath::Interactive { remember: form.remember == "true" }`; the
  auto-grant passes `GrantPath::Auto` (`src/backend/oauth.rs:210`). Hydra
  sends `path.remember()` as `remember`, which is true for `Auto`; the
  built-in build stores the path on the grant. With granted claim names,
  the identity is read for `effective_scope(grant_scope, names)` and
  `released_for_grant` narrows the result through `ClaimsRequest::release`:
  the id_token snapshot is the granted scopes' claims plus the granted
  `id_token` names that are present and admitted by `value`/`values`, and
  `GrantedClaims` carries the names and the granted `userinfo` values not
  already in the snapshot. Hydra ignores `GrantedClaims`; the built-in build
  checks each name against the flow's request (`ClaimNotRequested`) and
  writes them to `oauth_consent_grants.granted_claims` and
  `userinfo_claims`, which `/userinfo` adds whatever the token's scope.
  After the accept, a client whose claim org changed since the claims were
  built has the grant revoked again and the browser goes to `/error`, so no
  code is issued. Otherwise the consent
  request is recorded against its login session (`op_sessions::record_consent`,
  `hydra_consent_grants`) so a security event ending that `sid` can revoke
  the grant (see [Logout](#logout)). The auto-grant path records it the same
  way.

Audience resolution (both grant paths go through `finalize_consent`, so
neither can miss it):

- `resolve_granted_audience` (`src/oauth/consent.rs:1098`) unions both
  carriers — Hydra's `requested_access_token_audience` (its non-standard
  `audience=` parameter) and RFC 8707 `resource=` values parsed off the
  challenge's `request_url` — and default-denies anything that is not on
  one of two arms, comparing verbatim first and canonically second.
- The `allowed` arm is the enabled **resource registry** rows
  (`resource_registry::list_enabled`, fetched lazily at
  `src/oauth/consent.rs:1163` only when an audience was actually
  requested; an unreadable registry fails closed and denies everything).
- The `registered` arm is the client's own registered `audience`, but
  only when `oauth_client_metadata.source = 'admin'`
  (`read_client_audience`, `src/oauth/consent.rs:1299`) — CIMD/DCR
  rows and row-less clients never count.
- Granted audiences are then healed onto the client record on both paths
  (`OAuthBackend::add_client_audiences`, `src/ory/hydra.rs:909` on Hydra,
  deduplicated, capped at 20; a no-op on the built-in build, which stores
  the audience with the grant) because fosite re-validates the granted
  audience against the client record on the **refresh** grant, not the code
  exchange. A healed value stays on the client after its registry row is
  disabled, until it is removed from the client; on an `admin` client it is
  then also on the `registered` arm.
- Scopes are then downscoped to the granted audience
  (`downscope_for_audience` / `downscope_registry`,
  `src/oauth/consent.rs:1436`, RFC 8707 section 2.2): a scope listed only
  by registry rows (not base, supported, `scope_descriptions` or
  `client_scope_extra`) stays only when a counted row in the granted
  audience lists it. Scopes in no registry list pass through. An
  unreadable registry keeps the global scopes only. The consent GET
  resolves the audience before rendering, so the page shows the
  downscoped list, and the POST audit records the scopes Hydra was given.

Both decisions emit an audit row (`oauth.consent.granted` or
`oauth.consent.denied`) with the user as actor. `actor_email` is the
session's email. The `oauth.consent.granted` metadata holds
`scope`, `remember`, `groups_count` and `groups_truncated`, plus `claims`
(the granted claim names per target, from `FinalizeOutcome::Granted`) when
the user granted any through the `claims` request parameter.

id_token claim mapping (`build_id_token_claims`):

- `openid` → no extra claims (Hydra sets `sub` itself)
- `email` → `email`, `email_verified` (verified if any verifiable address
  matching the traits email is verified)
- `profile` → `name` (flattening `{first, last}` if structured), plus
  `given_name` / `family_name` when separable
- `org`, `orgs`, `groups` → from `org_claims` (`src/oauth/consent.rs:1530`), scoped by the
  client's claim org (see [OIDC org claims](#oidc-org--orgs--groups-claims)). A failed lookup rejects the consent
  with `temporarily_unavailable` instead of issuing `groups: []`, which some
  RPs (Forgejo) read as "remove from every group"

```mermaid
sequenceDiagram
    actor U as User
    participant RP as Relying Party
    participant H as Hydra
    participant P as Forseti
    participant K as Kratos
    U->>RP: click "Sign in"
    RP->>H: /oauth2/auth?…
    H-->>U: 302 → /oauth/login?login_challenge=<c1>
    U->>P: GET /oauth/login?login_challenge=<c1>
    P->>H: get_login_request(c1)
    P->>K: whoami
    alt no session
        P-->>U: 302 → /login?return_to=…
        U->>P: …completes Kratos login flow…
    end
    alt session AAL < requested acr
        P-->>U: 302 → /login?aal=aal2&return_to=…
    end
    P->>H: accept_login_request(c1, subject, amr, acr)
    H-->>U: 302 → /oauth/consent?consent_challenge=<c2>
    U->>P: GET /oauth/consent?consent_challenge=<c2>
    P->>H: get_consent_request(c2)
    alt client.skip_consent, or skip==true and the audience is approved
        P->>K: whoami → check subject matches
        alt subject mismatch
            P-->>U: 302 → /error (challenge left pending)
        else match
            P->>K: admin_get_identity(subject)
            P->>H: accept_consent_request(c2, scopes, Auto, claims)
            H-->>U: 302 → RP
        end
    else skip==true, audience not approved
        P-->>U: 303 → /oauth2/auth?…&prompt=consent
    else interactive
        P->>K: whoami → check subject matches
        P-->>U: render consent.html
        U->>P: POST /oauth/consent (decision=accept|deny, grant_scope[], grant_claim_scope[], remember)
        P->>H: get_consent_request(c2), check session subject
        alt decision=deny
            P->>H: reject_consent_request(access_denied)
        else decision=accept
            P->>K: admin_get_identity(subject)
            P->>P: org claims by the client's claim org, record the app in app_authorizations
            P->>H: accept_consent_request(c2, grant_scope, audience, Interactive{remember}, id_token_claims)
            opt claim org changed meanwhile
                P->>H: revoke the consent
                P-->>U: 303 → /error
            end
            P->>P: record consent_request_id against the sid
        end
        H-->>U: 302 → RP (with code or error)
    end
```

Edge cases:

- Hydra `get_login_request` / `get_consent_request` failure on the first
  GET, or `get_consent_request` failure on the POST → 302 to `/error`
  (nothing is rejected). On the first GET, a challenge already handled
  (Hydra's 410 with a `redirect_to`, or on the built-in OAuth build a request
  past the consent step, `ChallengeGone`) → 303 to that `redirect_to`, the
  original authorize URL. An expired challenge (`ChallengeExpired`) on either,
  and one already handled on the POST, → 303 to `/error?error=request_expired`
  (`oauth::unreadable_challenge`), logged at info. Later failures while the challenge is valid
  reject it back to the RP (`consent::reject_to_client`) with
  `server_error` or `temporarily_unavailable`.
- CSRF failure on POST → 403 plain text.
- The form repeats `grant_scope` once per checked scope; axum's form
  extractor handles the `Vec<String>` deserialisation. Missing scopes
  (everything unchecked) → empty `grant_scope`, which Hydra accepts but
  the RP probably won't.

### MCP authorization (resource server)

MCP servers (Claude Desktop, Claude Code, claude.ai) are reached by OAuth2 public clients that delegate to Hydra; the MCP server itself is the resource server. Forseti sits in three places: the augmented AS discovery + CIMD shim (see [CIMD authorization shim](#cimd-authorization-shim-get-oauth2authorize) below), login + consent like any other client, and the consent-time `resource=` → `aud` bridge backed by the resource registry. The MCP-specific pieces on the RS side are the RFC 9728 discovery chain and local JWT validation.

```mermaid
sequenceDiagram
    actor U as User
    participant CD as Claude (MCP client)
    participant MCP as MCP server (resource)
    participant H as Hydra
    participant P as Forseti
    participant K as Kratos

    Note over CD,MCP: User asks Claude to use a tool on the MCP server.
    CD->>MCP: GET /tool (no token)
    MCP-->>CD: 401 + WWW-Authenticate: Bearer resource_metadata="…"
    CD->>MCP: GET /.well-known/oauth-protected-resource/mcp
    MCP-->>CD: { resource, authorization_servers: ["{issuer}"], scopes_supported: […] }
    CD->>P: GET /.well-known/oauth-authorization-server/hydra (RFC 8414 path insertion)
    P-->>CD: Hydra's doc + client_id_metadata_document_supported: true, authorization_endpoint → shim, no registration_endpoint

    Note over CD: PKCE: code_verifier + code_challenge=S256(verifier); client_id = the hosted CIMD doc URL
    CD-->>U: open auth URL in browser
    U->>P: GET /oauth2/authorize?client_id=https://claude.ai/…&resource=https://mcp…&scope=…&code_challenge=…
    Note over P: CIMD shim: fetch doc, validate, upsert Hydra client (see flow below)
    P-->>U: 302 → /hydra/oauth2/auth?… (query byte-identical)
    U->>H: GET /hydra/oauth2/auth?…
    H-->>U: 302 → Forseti /oauth/login?login_challenge=<c1>

    Note over U,P: Standard OAuth Login + Consent flow (see above).
    U->>P: /oauth/login?login_challenge=<c1>
    P->>K: whoami / step-up if needed
    P->>H: accept_login_request(subject, amr, acr)
    H-->>U: 302 → /oauth/consent?consent_challenge=<c2>
    U->>P: /oauth/consent?consent_challenge=<c2>
    P-->>U: render consent.html (client host primary, scopes from req.requested_scope)
    U->>P: POST /oauth/consent (decision=accept, grant_scope[])
    Note over P: resource= from request_url ∩ enabled resource_registry rows → grant audience + heal client record
    P->>H: accept_consent_request(c2, grant_scope, audience=[mcp_url], id_token_claims)
    H-->>U: 302 → CD callback with ?code=…&state=…

    CD->>H: POST /hydra/oauth2/token (code, code_verifier, client_id)
    H-->>CD: { access_token (JWT, 5m), refresh_token, id_token, token_type: Bearer }

    Note over MCP: One-time: fetch + cache Hydra JWKS (~24h TTL).
    CD->>MCP: GET /tool (Authorization: Bearer <jwt>)
    Note over MCP: Verify RS256 sig vs JWKS && iss && aud contains canonical URL && exp && scp.
    MCP-->>CD: 200 + tool result
```

Code references:

- Forseti's login+consent handlers are unchanged for MCP — `src/oauth/login.rs:32` and `src/oauth/consent.rs:118`. The audience decision is the consent-time resolution documented in the [Consent](#consent) section (`resolve_granted_audience`, `src/oauth/consent.rs:1098`, fed by `resource_registry::list_enabled`).
- The Hydra config that makes this work (PKCE enforcement, DCR off) is in `infra/hydra/hydra.yml`. See [`operator-guide-mcp.md#mcp-support`](../operator-guide-mcp.md#mcp-support).
- The admin UI's MCP preset (pre-registered non-CIMD clients) lives in `src/admin/clients/` — `Preset::Mcp`.

Edge cases worth knowing:

- **No `aud` binding.** If the requested resource has no enabled `resource_registry` row (and isn't on an admin-created client's registered audience), consent drops it — the issued token has no `aud`. The MCP server must reject tokens with missing/mismatched `aud`, otherwise any Hydra-issued token works at it.
- **The refresh leg.** fosite re-validates the granted audience against the *client record* on the refresh grant only, which is why `finalize_consent` heals granted audiences onto the record (`add_client_audiences`, `src/ory/hydra.rs:909`). Without it a client gets one working access token and then `invalid_request` on every refresh — the failure mode a naive E2E test misses.
- **JWT vs opaque.** Default is JWT with a 5m TTL (`strategies.access_token: jwt`, `ttl.access_token: 5m` in `hydra.yml`) — RSes validate locally against JWKS, revocation lag is bounded to 5 minutes. Operators can flip to `opaque` for true immediate revocation, but introspection then requires admin-API reach (`/admin/oauth2/introspect` on `:4445`, **private network only**). Forseti doesn't choose; the operator does.
- **Scope spelling.** Hydra emits granted scopes as a `scp` JSON array, not RFC 9068's `scope` string; resource servers must accept either.

### CIMD authorization shim (`GET /oauth2/authorize`)

On the Hydra build, `GET /oauth2/authorize` — handler `authorize`
(`src/oauth/cimd_shim.rs:81`, mounted by `oauth::cimd_shim::router`,
`:26`). Both it and the POST handler take the client IP with
`client_ip::client_ip` over `[proxy]` and go through `authorize_core`
(`:122`), which calls `oauth::cimd::resolve` (`src/oauth/cimd.rs:211`) and
then redirects to Hydra. The client resolution itself is backend-neutral
and lives in `resolve`; the built-in OAuth build calls it from its own
authorize handler (see [Built-in OAuth build](#built-in-oauth-build)).
Both limits are checked in `resolve` and charged for a `client_id` with
no metadata row, or with one that has no `cimd_doc_hash` (its registration
never finished): the per-IP windows (`AppLimits::cimd_ip`,
`CimdIpLimit` in `src/limits.rs:65`) right after the metadata lookup, the
global windows (`AppLimits::cimd_global`) after the host policy and before
the document fetch. A known client (a row with a hash, or of another source) is charged
against the per-IP windows only when its request ends in `reject`, at that
point; a spent bucket answers the 429 instead of the 400 and its audit
row. Its successful authorize requests are never charged, and on this
build nothing else in Forseti limits them, so haproxy is the bound. The
502/503 answers for a failed metadata lookup or Hydra admin call are not
charged. The limits apply only to URL-shaped (CIMD) `client_id`s; any
other authorize request is redirected to Hydra unlimited. `POST /oauth2/authorize` (OIDC Core 3.1.2.1) becomes a
303 to Hydra's `/oauth2/auth` with the form as the query
(`redirect_post_to_hydra`, `src/oauth/cimd_shim.rs:188`, RFC 9110 §15.4.4). Hydra resumes every flow with
a GET to the request URL it stored, so a POST re-sent with a 307 would lose
its parameters after login or consent; what the client posted therefore ends
up in a URL, as with a GET. Hydra v26 has no pushed authorization requests
(RFC 9126), the way to keep them out. A CIMD-shaped POST goes through the
same client resolution, limits included, as a GET (`authorize_core`) before
its 303. `prompt=create` is rewritten to Hydra's `prompt=registration` on
the way through. Document fetching and
caching live in `src/oauth/cimd_fetch.rs`; the discovery augmentation and
the `/hydra/{*rest}` front proxy in `src/hydra_front.rs`.

Why Forseti is here at all: the MCP spec's client model is CIMD
(draft-ietf-oauth-client-id-metadata-document) — `client_id` is an HTTPS
URL the AS fetches to learn the client's metadata — and Hydra doesn't
implement it (ory/hydra#4061). Hydra does accept URL-shaped client_ids
via its admin API, so the shim resolves the document and materialises
the Hydra client *before* Hydra sees the authorize request; the token
endpoint needs no interception. RFC 7591 DCR is retired — this replaced
it.

```mermaid
sequenceDiagram
    actor U as User (browser)
    participant CD as CIMD client (Claude)
    participant P as Forseti
    participant Doc as client_id URL (claude.ai)
    participant H as Hydra
    participant DB as Forseti DB

    CD->>P: GET /.well-known/oauth-authorization-server/hydra
    Note over P: hydra_front::well_known_router (src/hydra_front.rs:45) via the shared DiscoveryCache;<br/>augment_discovery_doc (src/hydra_front.rs:183): +cimd flag, authorization_endpoint → shim, −registration_endpoint
    P-->>CD: augmented doc (CORS *)
    CD-->>U: open {origin}/oauth2/authorize?client_id=https://…&redirect_uri=…&resource=…&code_challenge=…
    U->>P: GET /oauth2/authorize (src/oauth/cimd_shim.rs:81)
    alt client_id is not an https:// URL
        P-->>U: 302 → /hydra/oauth2/auth?… (query byte-identical — pre-registered clients pass through)
    else CIMD path: cimd::resolve (src/oauth/cimd.rs:211)
        P->>DB: oauth_client_metadata::get(client_id)
        Note over P: source != 'cimd' → 400 (never mutate an admin client)
        Note over P: no row, or a row without cimd_doc_hash → per-IP limit (AppLimits::cimd_ip), then after the host policy the global limit (AppLimits::cimd_global); 429 when spent<br/>known row → per-IP limit charged only by a rejection; 429 instead of the 400 when spent
        P->>P: host policy (allowed_client_hosts, src/oauth/cimd.rs:560)
        P->>Doc: GET client_id URL (cimd_fetch::fetch_document, src/oauth/cimd_fetch.rs:109)
        Note over P,Doc: SSRF guard + cache keyed by the request's client_id: single-flight, TTL from Cache-Control clamped [60s,24h],<br/>64 KiB cap, 5s timeout, no redirects, stale copy up to 1h on transport and status errors only
        P->>P: validate_doc (src/oauth/cimd.rs:575), before caching: client_id byte-equal to the request's, auth method none,<br/>response_types include code, at most 20 https/loopback redirect URIs of at most 512 bytes, no fragment;<br/>client_name cut to 128 characters at parse (parse_document)
        P->>P: match_redirect_uri (src/oauth/cimd.rs:687): exact, or loopback any-port;<br/>on Ory a localhost match that storable_literal refuses is a mismatch
        P->>P: discover_scopes (src/oauth/cimd.rs:802): global allowlist, then registry rows named by resource=,<br/>then one throttled RFC 9728 re-fetch of a named row
        P->>H: GET /admin/clients/{id} (get_client_opt, src/ory/hydra.rs:732)
        alt warm path: doc hash unchanged && redirect_uri on row (IP loopback any-port) && allowed scopes on row
            Note over P: skip every write (src/oauth/cimd.rs:377); refresh the literal's age
        else cold path
            P->>P: per-client_id lock (lock_client)
            P->>DB: get(client_id) again; a hash gone since → charged as a first sighting
            P->>H: GET /admin/clients/{id} again; client without a row → 400
            P->>DB: no row: count against the ceilings, insert_or_get_cimd (NEW_ROW_LOCK)
            P->>P: row_redirect_uris: document URIs + localhost literals (5 / 8 per IP / 32);<br/>evicting another IP's live one is charged per IP, 429 when spent
            P->>H: create/update client (upsert_client, src/oauth/cimd.rs:1137)<br/>scope union capped 256, audience preserved
            P->>DB: set_cimd_doc_hash (src/oauth_client_metadata.rs)
        end
        P->>DB: audit oauth.client.cimd_seen
        P-->>U: 302 → /hydra/oauth2/auth?… (query byte-identical)
    end
    U->>H: GET /hydra/oauth2/auth → login → consent (registry-backed audience) → token
```

Details that matter:

- **The redirect into Hydra is a relative path** (`/hydra/oauth2/auth?…`
  when `[hydra].issuer` carries a path, `redirect_to_hydra`,
  `src/oauth/cimd_shim.rs:173`): the browser must stay on the issuer origin
  it arrived on or Hydra's host-scoped CSRF cookies are lost. A
  path-less issuer (front-proxy-less deployment) falls back to the
  absolute `public_url`.
- **Rejections render a plain 400** naming the reason
  (`reject`, `src/oauth/cimd.rs:537`) — never a redirect, because the
  redirect_uri is not yet trusted. Each emits an
  `oauth.client.cimd_rejected` audit row (WARNING), except a known
  client's rejection past its per-IP limit, which is the 429 alone.
- **The `localhost` gap.** Hydra port-matches loopback redirect URIs
  only for IP literals (`127.0.0.1`, `[::1]`), so those requests store
  nothing and the warm path port-matches them against the row
  (`redirect_registered`, `src/oauth/cimd.rs:746`). An IP literal matches
  on any port even when the document names one (RFC 8252 section 7.3): VS
  Code lists `http://127.0.0.1:33418/` and takes a random port when that
  one is busy. A `localhost` entry matches any port only when it names
  none.
  `http://localhost:{port}/callback` (what Claude Code builds) does not
  match a registered port-less `http://localhost/callback`. When such a
  request matched only via the any-port rule, the literal is upserted
  onto the Hydra row. `merged_redirect_uris` (`src/oauth/cimd.rs:1025`)
  writes the document's URIs, then carries over only the `localhost`
  literals not in the document, in row order; any other entry the
  document no longer lists is dropped. Only a `storable_literal` is kept:
  no fragment or userinfo, at most 512 bytes, and a port variant
  (`loopback_variant`) of a document entry with the same raw query, none
  when the entry has none; a request whose `localhost` URI isn't one is
  rejected as a redirect mismatch. A literal is live when
  `AppLimits::cimd_loopback` (`LoopbackAges`) holds an entry for it
  younger than `LOGIN_LIFETIME` (30 minutes, Hydra's default
  `ttl.login_consent_request`, which Forseti doesn't read): a pending
  login on it would otherwise fail when it resumes, since Hydra checks
  the redirect URI again. Each entry holds when the literal was last
  requested and its owner, the `client_ip::limiter_key` of the first
  requester while it's live (`"unknown"` without an IP), so a repeat
  request can't move a literal into another requester's quota. The
  request's own literal is never evicted; the rest goes in this order:
  past 5 (`MAX_LOOPBACK_LITERALS`), the first one on the row that isn't
  live; past 8 live ones of the requester
  (`MAX_LIVE_LITERALS_PER_REQUESTER`), its own least recently requested
  one; past 32 (`MAX_LIVE_LOOPBACK_LITERALS`), the least recently
  requested one of the other requester owning the most, the oldest
  winning a tie (`heaviest_owners_oldest`). Only the last is charged:
  `row_redirect_uris` admits the request to `CimdIpLimit` before the
  Hydra update, so a spent bucket is a 429 with the row, the metadata
  and the ages unchanged; a 502 from the update keeps the charge. After
  a successful update `LoopbackAges::commit` forgets every literal the
  row dropped and records the request's; the warm path records it too.
  The store holds at most 32 entries per client, sized for
  `[oauth.cimd].max_clients` (500 when the ceiling is lifted), with a
  30-minute TTL; an unknown literal (restart, another replica) counts
  as old. The built-in
  OAuth build ignores loopback ports at match time, so it stores no
  literal and keeps exactly the document's redirect URIs; its warm path
  port-matches every loopback host.
- **Order of the writes.** On both builds the cold path takes a
  per-`client_id` `tokio` mutex (`lock_client` over `UPSERT_LOCKS`, moka,
  1024 entries), reads the metadata row and the client again, inserts the
  row, creates or updates the client and stores the document hash. So two
  first requests at once both succeed, and neither loses the other's scope
  or literal; replicas still can. The row comes first because a client
  without one is refused for good: a request cut after the insert, or a
  create that got no answer, leaves a row without a hash, which the next
  request completes and which holds its ceiling slot meanwhile. When the
  OAuth server refuses the create (Hydra: 400 or 500) and the client is
  confirmed absent, the row goes again (`drop_refused_row`), or refused
  documents would fill the ceiling. The count and the
  insert of a new row run under one process-wide mutex (`NEW_ROW_LOCK`), so
  first requests of different clients don't pass the ceiling together. The
  admin delete of a client holds the same per-client lock over both of its
  deletes. The warm path takes no lock.
- **Native store rules.** On the built-in OAuth build a document
  `client_uri` or `logo_uri` the client store refuses is dropped
  (`store_accepts_web_uri`, `src/oauth/cimd.rs:1013`); a redirect URI it
  refuses fails `validate_doc`, a 400 before any write.
- **Scope union never shrinks** the existing row's scope
  (`scope_union`, `src/oauth/cimd.rs:970`): existing entries first, then
  base `openid offline offline_access`, `client_scope_extra`, the
  document's scope, the request's allowlisted scopes; capped at 256 with a
  warn-log on truncation, so request scopes never evict operator or
  document entries.
- **Request scopes are allowlisted** in three stages (`discover_scopes`,
  `src/oauth/cimd.rs:802`). Stage 1 is the global set (`ScopeAllowlist`,
  `src/oauth/cimd.rs:714`): base scopes, `consent::SUPPORTED_SCOPES`, keys
  of `[oauth].scope_descriptions`, whitespace-split `client_scope_extra`
  and the document's scope. Stage 2 runs only when stage 1 dropped
  something and the request carries `resource=`: it adds the stored
  `scopes_supported` of the counted registry rows the first 5 `resource=`
  values name (`resource_registry::load_registry_scopes`,
  `match_counted`). No `resource=`, no registry scopes. Stage 3 runs when
  scopes are still dropped: the first named row with a fetchable URI whose
  throttle admits it (one re-fetch per stored resource per 60 s,
  `AppLimits::cimd_refetch`) is re-fetched through
  `protected_resource::check`, the result is stored with
  `set_check_result` (audited as `resource.scopes_changed` when the list
  changed), and the filter runs again against the reloaded counted rows.
  The fetched URL always comes from the stored row. Tokens containing `*`
  never pass. Anything else stays off the Hydra row; the request goes to
  Hydra unchanged, so Hydra answers `invalid_scope`, and one warn per
  request names up to 5 scopes dropped by the final stage. The warm path
  also requires every allowed request scope to be on the row already, so
  a newly allowed scope reaches the row on the next request naming it.
- **Updates start from the existing Hydra record** so the `audience`
  array written by the consent-time heal survives Hydra's PUT-override
  (`upsert_client`, `src/oauth/cimd.rs:1137`).
- **`http://` client_ids** count as CIMD only under the
  `[oauth.cimd].allow_private_targets` test/dev hatch (loopback fixture
  servers); in production they pass through to Hydra like any other
  non-CIMD client_id.
- **On the built-in OAuth build** the native authorize handler resolves a
  URL-shaped `client_id` before request validation, inside the
  authorization endpoint's own per-IP limit, through the same `resolve`
  and its `CimdIpLimit` (`src/limits.rs:65`, the
  `[oauth.cimd].ip_rate_per_*` values, a `KeyedQuota` pair capped at
  `rate_limit::MAX_KEYS`, 100,000 keys; no client IP is a 429 while the
  limit is on); failures are the same plain-text responses.

The front proxy (`hydra_front::passthrough`, `src/hydra_front.rs:60`,
gated on `[hydra].front_proxy`) forwards
Content-Type/Accept/Authorization/Cookie/X-Forwarded-\* request headers
and Content-Type/Location/WWW-Authenticate/Cache-Control/Vary + all
Set-Cookie response headers, buffers bodies under a 2 MiB cap (502 when
Hydra's response exceeds it), and never follows redirects; Hydra's 302s
belong to the browser. The decoded path is appended segment by segment,
so `?`, `#` and `%` stay in the path; a `.` or `..` segment gets a 400.
`GET /hydra/.well-known/openid-configuration` (the path-appending form)
through the passthrough is served augmented, never proxied verbatim
(`src/hydra_front.rs:70-77`).

Trust state: the shim inserts `oauth_client_metadata` rows with
`source = 'cimd'`, `verification = 'unverified'`
(`insert_or_get_cimd`, `src/oauth_client_metadata.rs:162`; `org_id`
stamped to the Default org). Because the auto-grant guard requires
`verified`, an unverified CIMD row always renders consent — with the
client host as the primary identity (see [Consent](#consent)) and the
caution banner. An operator's Verify gives the row the admin checkmark
on consent and "Verified" in the admin list, display only; an
org-scoped admin's Verify or Unverify of a `cimd` row is refused, as is a
Verify of any row with a source other than `org` from a named org's scope
(`set_verification`, `src/admin/clients/handlers/verify.rs`). The review is keyed on the
client_id, so a document change keeps it.
A `cimd` row never counts as operator policy in `read_client_audience`; the client
record is not policy. The always-render guarantee is hard: the auto-grant
guard (`consent_policy`, `src/oauth/consent.rs:823`) excludes `source = 'cimd'` outright, so
even a row an operator verified through `/admin/clients/{id}/verify` never
skips the screen. The admin list's "Self-registered" pill covers both
`'dcr'` (historical) and `'cimd'` rows.

### OAuth Client Logout (RP-initiated)

`GET /oauth/logout?logout_challenge=...` — handler `oauth_logout`
(`src/oauth/logout.rs:42`), template `templates/oauth_logout_confirm.html`.

`POST /oauth/logout` — `oauth_logout_submit` (`src/oauth/logout.rs:113`).

The GET handler used to tear down the session immediately, which meant a
malicious link could sign someone out without their interaction. It now
just validates the challenge (`HydraBackend::get_logout_request`) and renders a
confirmation page; the actual tear-down only happens on the POST.

The page's "Stay signed in" link goes to the request's
`post_logout_redirect_uri` while the client registers it (`cancel_target`,
`src/oauth/logout.rs:83`), without `state`, and to `/` otherwise. The
challenge is left to expire.

POST path:

1. CSRF check.
2. Re-fetch the logout request. A session that still owes its second
   factor names no identity (`OptionalSession::InsufficientAal`), so
   Forseti ends it first, as in step 3: only the session of the request's
   own cookie, never the one recorded for the request's `sid`. Then check
   that this browser may end the request
   (`caller_may_end`, `src/oauth/logout.rs:236`). Hydra skips its own
   browser check for RP-initiated logout, so Forseti binds it here:
   - A request without a subject is refused.
   - A browser with a Kratos session may end its own subject's session.
     For another subject's RP-initiated request whose `sid` is abandoned
     (below) the outcome is a stale hint; anything else of another subject
     is refused.
   - A browser without one, or whose session just ended for the missing
     second factor, may end an OP-initiated request (Hydra checks
     its own cookie when the logout completes), and an RP-initiated one
     only when the Kratos session recorded against the request's `sid` is
     already gone - the same rule `/oauth/login` applies to a stale
     remembered sid (`stale_sid_is_abandoned`, `src/oauth/login.rs:760`).
     No `sid` → refused.

   A refusal, a failed lookup, or an error in the check → 303 to `/error`.
   The only session that can end on that path is a browser's own that
   still owed its second factor; the session the request names stays. If
   ending it failed, a request for that session is refused, because the
   session recorded for its `sid` is still active.

   A stale hint (`continue_stale_hint`, `src/oauth/logout.rs:193`)
   rejects the challenge (`reject_logout_request`: Hydra's
   `PUT /admin/oauth2/auth/requests/logout/reject`; on the built-in OAuth
   build the row is consumed and no session ends) and skips steps 3 to 5:
   the browser never reaches Hydra's `logout_verifier`, so its Kratos
   session, Hydra cookie and OP sessions stay, and no back-channel or
   front-channel logout runs. It continues to the request's
   `post_logout_redirect_uri` with `state` while the client registers it
   (`stale_target`, `src/oauth/logout.rs:89`), otherwise 303 to `/`, since
   the browser is still signed in. On the Hydra build the URI and `state`
   come from the query string of Hydra's `request_url`
   (`lift_logout_params`, `src/ory/hydra.rs:256`), so a logout started
   with a POST form lands on `/`.
3. Best-effort Kratos session teardown — if the cookie's present, fetch
   the Kratos logout URL via `kratos::fetch_logout_url`
   (`src/ory/kratos.rs:1180`) and hit it server-side. We don't follow Kratos's
   post-logout redirect because Hydra's redirect is authoritative for
   this flow.
4. `HydraBackend::accept_logout_request` → returns the RP-specified
   post-logout URL. 302 there. Hydra sends back-channel logout to every
   client of that login session. On the built-in OAuth build this is
   `logout::accept_logout_request`, which ends the session by `sid`,
   sends the back-channel tokens itself, and returns the clients'
   front-channel logout URLs, which the continue page loads in hidden
   iframes (see [Built-in OAuth build](#built-in-oauth-build)).
5. After a successful accept, end the other `sid`s recorded against this browser's identity session (`op_sessions::end_other_op_sessions_for_browser`), leaving out the request's own `sid`, which step 4 ends. Their clients get back-channel logout, never front-channel, and the grants stay, as on [`POST /logout`](#logout). Best-effort: a failed revoke is logged and the row stays for the sweep. When the browser's session still owed its second factor, it names no identity, so `op_sessions::sweep_dead_browser_sessions` runs for the request's subject instead: it ends every `sid` whose recorded Kratos session is no longer active, again without the request's own, since Hydra picks the clients for front-channel logout from that login session when the browser returns to it. A browser without a session skips this step: a `sid` whose Kratos session is gone may belong to another browser. A failed accept ends nothing here.

The confirmation page says an app asked to sign the user out only when the
logout request names a client; a bare `/oauth2/sessions/logout` with no
`id_token_hint` or `client_id` gets neutral copy, and so does one with a
`client_id` but no `post_logout_redirect_uri` on the built-in OAuth build. A logout with no
registered `post_logout_redirect_uri` ends on Forseti's `/signed-out` page
(Hydra's `urls.post_logout_redirect`), not Hydra's unbranded fallback.
`signed_out` (`src/auth/logout.rs:29`) sends a browser that still has a
session, at any AAL, to `/`, since a request that found no login session to end
lands there too. Hydra refuses a `post_logout_redirect_uri` without
`id_token_hint` before Forseti sees the request.

Edge cases:

- Stale / unknown `logout_challenge` → 303 to `/error` on the initial GET
  (better to surface the failure before the user clicks Sign out than
  after).
- No Kratos cookie present → skip the Kratos teardown, and accept the
  Hydra challenge when step 2 allows it.
- Kratos logout failure → log and continue; Hydra's accept is still
  attempted, except where step 2 refuses because the session is still
  active.
- Second submit of the same form on the built-in OAuth build → the row is
  already consumed, so `get_logout_request` (or, in a race,
  `accept_logout_request`) answers `ChallengeError::Used`, which
  `oauth_native::challenge_used` recognises, and the POST 303s to
  `/signed-out`, never to a client URI. On the Hydra build it goes to
  `/error`.

## Enterprise SAML SSO (commercial)

Per-org SAML login via a [SAML Jackson / Ory Polis](https://www.ory.com/docs/polis)
bridge. Forseti never parses SAML itself — Jackson owns the SAML leg
(assertion validation, XML-DSIG, IdP quirks) and exposes it to Forseti as a
plain OAuth2 authorization-code exchange with a dynamic client id
(`tenant=<org_id>&product=forseti`, `dyn_client_id` at
`src/saml/jackson.rs:17`) paired with Jackson's instance-wide
`CLIENT_SECRET_VERIFIER` as the client secret.

The `/sso/*` routes mount only when `[saml]` is configured
(`src/app.rs:396`), on both identity backends. The feature is gated on `Feature::Saml`: `Locked`
renders the neutral "SSO unavailable" page for users and the upsell page on
the admin surface; `GraceReadOnly` keeps logins working but disables admin
mutations.

### SSO login

`GET /sso/{org-slug}` — `start` (`src/saml/flow.rs:137`).
`GET /sso/callback` — `callback` (`src/saml/flow.rs:190`).

Customers wire `/sso/{org-slug}` into their IdP portal / bookmarks; it's
the only entry point (SP-initiated only — no IdP-initiated flow in v1).

`start` behaviour:

1. Checks, in order: `[saml]` present, license not `Locked`, org slug
   resolves, connection exists and is enabled. **Every** can't-start cause
   renders one uniform neutral page (`neutral_unavailable`,
   `src/saml/flow.rs:59`) so the URL can't be used to probe which orgs
   have SSO configured. A locked license is logged, not audited.
2. Mints a nonce and sets the signed `forseti_saml_state` cookie
   (`__Host-forseti_saml_state` on https; `Path=/`, 10-minute TTL,
   `state_cookie` at `src/saml/mod.rs:34`) carrying `{nonce, org_id}` —
   the callback never trusts a query param for tenant selection.
3. 302 to Jackson's authorize endpoint (`authorize_url`,
   `src/saml/jackson.rs:26`, browser-facing `jackson_url`). Jackson
   redirects to the IdP, validates the SAML response at its ACS, and
   redirects back with `?code=…&state=…`.

`callback` behaviour:

1. State validation: signed cookie decodes, its nonce matches `?state`,
   and `?code` is non-empty. Failure → 400 and an info log line (`reason =
   state_mismatch`), no audit row: anyone can send such a request. Then
   the org's connection has to exist and be enabled, as in `start`;
   otherwise the neutral page and an info log line, and the code is never
   exchanged.
2. Code → token → userinfo against Jackson's server-side URL
   (`exchange_code` / `userinfo`, `src/saml/jackson.rs:91` / `:128`;
   `jackson_internal_url` when set). Userinfo carries the `requested`
   object Jackson bound the code to; `JacksonProfile::belongs_to` requires
   its `tenant` to equal the state cookie's org, its `product` to be
   `forseti`, `isIdPFlow` not to be true and `idp_hint` not to be set. A
   missing `requested` or any mismatch → error page + audit
   `saml.login.failed` (`reason = tenant_mismatch`). Polis skips its own
   tenant check at the token endpoint for IdP-initiated codes, so with
   `IDP_ENABLED=true` this is the only check that keeps one org's IdP off
   another org's callback. An `idp_hint` added to the authorize URL can
   make Polis use another tenant's connection while `tenant` still names
   the requested one; Forseti never sends the parameter.
3. Email normalised (trim, lowercase) and bounded (≤ 254 octets, RFC
   5321); missing/oversized → error page + audit.
4. Identity resolution (`resolve_identity`, `src/saml/flow.rs`):
   - **Operator refusal first**, before any lookup: an asserted address in
     `[admin].allowed_emails` is refused outright. A tenant's IdP is never
     a route to an operator account, and checking this ahead of the link
     lookups means it holds for every login, not just the first.
   - `saml_links` row for (org, subject) or (org, email) → re-validated
     against the identity backend (stale rows pruned). The (org, email) row
     counts only when its stored subject is NULL (backfilled from this
     assertion through `backfill_subject`), equals the asserted one, or the
     assertion carries no subject; a row bound to a different subject falls
     through to the fresh-match path below. Then the linked identity's live
     facts go through the same `saml_link_decision` a fresh match does
     (`resolve_established_link`): refused if it is no longer a member of
     the org, or if any of its verified addresses is admin-allowlisted.
     A link is not a standing grant. The table is keyed by org, so one
     tenant's IdP can never ride another tenant's link, and removing a
     member (`remove_member` / `remove_member_everywhere`) deletes their
     links, so the next SSO can't silently re-join them.
   - Otherwise the facts go to `saml_link_decision`, a pure function
     (`Refuse` / `ConfirmCredential` / `JitCreate` / `LinkExisting`):
     - A match on an existing identity → **`ConfirmCredential`**. The IdP
       saying "this is alice@corp" is a claim, not proof that the person
       in front of it controls Forseti's alice@corp (RFC 9700 §4.16), so
       nothing is written and no session is minted. Forseti stashes the
       pending link in a signed cookie and bounces the user through a
       login with `refresh=true` (on the native build the password or a
       linked `oidc` provider), returning to `/sso/confirm`.
     - An **unverified** match, or a verified one that is not a member of
       this org, fails closed to the blocked page
       (`templates/saml_blocked.html`).
     - No match, and the asserted address's domain is a **verified domain
       of the org** → JIT create via `admin_create_identity_verified`,
       then `orgs::db::join_org_with_saml_link` stores the link and the
       `member` row (and drops the Default row) in one transaction under
       the org locks, then audit `saml.identity.jit_created`. When that
       transaction fails or the org is gone, the identity just created is
       deleted with `admin_delete_identity` and the sign-in fails
       (`reason = identity_resolution`), so the next attempt starts clean.
       A failed delete is logged at `error` with the identity id. A 409
       conflict also fails closed.
     - No match and an unproven domain → refused, so a tenant IdP cannot
       provision an arbitrary address it does not own.

   `GET /sso/confirm` is the return leg (`confirm`,
   `src/saml/flow.rs:456`). It links **only** when the live
   session's identity id equals the one in the pending cookie, and that
   session signed in no earlier than the cookie was minted
   (`authenticated_since`, `src/saml/flow.rs:1013`, with 5 s of slack for
   clock skew). The first check is what makes the assertion unable to
   impersonate. The second means a session the browser already held can't
   complete the link on its own, so a cross-site GET to `/sso/confirm`
   writes nothing. Either failure renders the blocked page and audits
   `saml.login.failed` (`confirm_identity_mismatch` / `confirm_not_fresh`).
   On the native build a session SAML alone vouches for
   (`IdentityBackend::vouched_by_saml_only`) confirms nothing: `confirm`
   sends it to the same `/login?refresh=true` once, with the pending cookie
   minted anew and marked (`PendingLink::r`), and a second one gets the
   blocked page with `kratos-9000005` and `confirm_saml_session` in the
   audit row.
   It mints no session of its own: the login the user just completed is
   the session.
   Only the JIT create adds a membership. Every other sign-in needs one
   that already exists.
5. Session establishment: `IdentityBackend::establish_browser_session`
   (`src/backend/mod.rs:191`) with `return_to = /` and a `SessionOrigin`
   of method `saml`, the client IP and the user agent. It answers a
   `BrowserSession { location, set_cookies }`:
   - Kratos build (`src/ory/kratos_backend.rs:257`):
     `admin_create_recovery_link` (`src/ory/kratos.rs:915`, 1-minute
     TTL) mints a Kratos recovery (magic) link — OSS Kratos has no admin
     session-creation API, so the browser redeems the link and receives
     the Kratos session cookie (`ory_kratos_session`, or
     `__Host-ory_kratos_session` where the Kratos config sets it). `location` is the link, and
     `set_cookies` carries the `forseti_sso_arrival` breadcrumb (60 s,
     `Path=/settings`). **Requires `selfservice.methods.link.enabled:
     true` in the Kratos config.**
   - Native build (`src/identity_native/backend.rs`): refuses a
     missing or inactive identity, or one with `first_verified_at`
     unset, otherwise `issue_session` with method
     `saml`, no provider, AAL1; `location` is `/` and `set_cookies` the
     `forseti_session` cookie. No `amr` is emitted for a `saml` session.
     Once the new session exists, the callback ends the one the browser
     presented, whoever it belonged to (`tear_down_session`). That
     session's OP `sid`s are not ended with it: the next
     `/oauth/login` from the browser ends one that names another account,
     and a logout sweeps the subject's rest.
   A refusal or error renders the retry page and audits
   `saml.login.failed` (reason `recovery_link` on both builds).
6. Audit `saml.login.succeeded`, then 302 to `location` with the
   cleared state cookie and `set_cookies`.
7. Kratos build only: the recovery redemption lands the browser on
   `/settings/password` (the `recovery.after` settings flow).
   `settings_password` (`src/settings/password.rs:44`) sees the
   breadcrumb, clears it, and bounces to `/` — the dashboard — instead of
   rendering the password form. On the native build the browser is
   already on `/`.

```mermaid
sequenceDiagram
    actor U as User
    participant P as Forseti
    participant J as Jackson
    participant I as Corporate IdP
    participant K as Identity backend
    U->>P: GET /sso/{org-slug}
    P->>P: config + license + org + connection checks
    alt any check fails
        P-->>U: neutral "SSO unavailable" page
    end
    P-->>U: 302 → Jackson authorize (+ signed forseti_saml_state cookie)
    U->>J: GET /api/oauth/authorize?client_id=tenant=…&product=forseti
    J-->>U: 302 → IdP (SAML AuthnRequest)
    U->>I: authenticate (incl. corporate MFA)
    I-->>U: SAML response → POST to Jackson ACS
    U->>J: POST /api/oauth/saml
    J-->>U: 302 → /sso/callback?code=…&state=…
    U->>P: GET /sso/callback
    P->>P: verify state cookie vs ?state, connection still enabled
    P->>J: POST /api/oauth/token (code, client_secret_verifier)
    P->>J: GET /api/oauth/userinfo
    P->>K: resolve identity (link → verified match → JIT create)
    alt unverified match or create conflict
        P-->>U: blocked page (saml.login.blocked_unverified)
    end
    P->>K: establish_browser_session(identity, "/", saml)
    alt Kratos build
        K-->>P: recovery link (1m) + forseti_sso_arrival cookie
        P-->>U: 302 → recovery link
        U->>K: redeem recovery link → ory_kratos_session cookie
        K-->>U: 302 → /settings/password (recovery.after hook)
        U->>P: GET /settings/password
        P-->>U: breadcrumb seen → clear it, 302 → / (dashboard)
    else native build
        K-->>P: session (saml, aal1) + forseti_session cookie
        P->>K: end the session the browser presented
        P-->>U: 302 → / (dashboard)
    end
```

Sessions established this way are **AAL1** — MFA happens at the corporate
IdP, and Forseti doesn't step the session up. AAL2-gated surfaces (the
admin UI) still demand a second factor enrolled in Forseti (Kratos on the
Ory build).

### Connection management (`/admin/saml`)

Operator-only (Forseti-tier — SAML connections cross org boundaries, so
org-scoped owners don't see this surface; the org overview page shows them
a read-only status line instead). Handlers in `src/admin/saml.rs`: `list`
(`:139`), `new` / `create` (`:212` / `:235`), `toggle` (`:366`),
`delete_confirm` / `delete` (`:423` / `:476`). One connection per org
(`saml_connections.org_id` is the PK).

- **List** shows the SP values the operator hands to the customer's IdP
  admin: ACS URL `{jackson_url}/api/oauth/saml` and the SP entity id
  (Jackson's `samlAudience`, default `https://saml.boxyhq.com`), plus the
  per-org `/sso/{slug}` URL.
- **Create** takes exactly one of an IdP metadata URL or a raw metadata
  XML paste. Forseti fetches a metadata URL itself (`fetch_metadata` in
  `src/saml/jackson.rs`: `outbound::client`, no redirects, 1 MiB cap,
  `https` unless `[oauth.cimd].allow_private_targets`) and always sends
  Jackson the raw XML. Order: Jackson create first, then the local anchor row
  (IdP metadata and certificates live in Jackson; Forseti keeps only
  org ↔ connection, the enabled flag, and a display name).
- **Toggle** flips `enabled` on the anchor row — an instant kill switch,
  since `start` checks it before redirecting anywhere.
- **Delete** removes the Jackson connection first, then the anchor row +
  `saml_links` rows — a Forseti-only delete would orphan the Jackson
  connection and keep the IdP round-trip alive.

Audit rows: `admin.saml.connection_created`, `admin.saml.connection_toggled`,
`admin.saml.connection_deleted` (critical).

## Admin Flows

Mounted at `/admin/*` from `src/app.rs` (in `build_router`) via `admin::router()`
(`src/admin/mod.rs:46`). Every handler runs through the `RequireAdmin` or
`RequireAdminScoped` extractor (`src/extractors.rs:114`, `:145`) which
delegates to `require_admin` / `require_admin_with_scope`
(`src/admin/mod.rs`) and enforces:

1. Active Kratos session — no session → 302
   `/login?return_to=<path>`.
2. Either:
   - Forseti-tier (`RequireAdmin`, or `RequireAdminScoped` with no
     `?org=`) — email is on `AppConfig.admin.allowed_emails`. Non-admin
     → 403 page (`templates/admin/forbidden.html`).
   - org-tier (`RequireAdminScoped` with `?org=<slug>`) — caller is an
     Owner of that org. Non-Default orgs additionally require the Orgs
     license feature; Locked → upsell page.
3. Session AAL is `aal2` — single-factor → 302
   `/login?aal=aal2&return_to=<path>`.

The allowlist is config-driven (not a role on the identity) — admin
membership is declared in `config.toml` and reviewable on disk. Trade-off
is a reload to change the set.

**Org-scoped admin surface.** The clients, resources, audit and webhooks handlers honour `?org=<slug>`
to scope their view + writes to a single org, with a 404-shape probe-
defence policy to prevent cross-org enumeration. See
[Org-scoped admin](#org-scoped-admin) under the Organizations section
for the coverage matrix, scope predicates, the per-member session
fanout pagination scheme, and the redirect-threading conventions every
new admin handler is expected to follow.

`AdminCtx` carries the admin's email (used as `actor` in audit log lines —
every handler emits a `tracing::info!(action = "admin.<area>.<verb>",
actor = …, target = …)` line) and a brand snapshot.

`GET /admin` redirects to `/admin/status` (`redirect_to_status`,
`src/admin/mod.rs:92`).

Destructive actions go through a confirm screen
(`templates/admin/confirm.html` rendered by per-area `ConfirmTemplate`
structs). The confirm page POSTs a `_csrf` token + `confirm=yes` value;
the action handler verifies both before proceeding via `ConfirmForm`
(`src/admin/mod.rs:210`).

### Clients

`/admin/clients/*` — `src/admin/clients/`. Hydra OAuth2 client CRUD via
the Hydra admin API.

| Route | Method | Handler | File:line |
| --- | --- | --- | --- |
| `/admin/clients` | GET | `list` | `src/admin/clients/handlers/list.rs:74` |
| `/admin/clients` | POST | `create` | `src/admin/clients/handlers/create.rs:353` |
| `/admin/clients/new` | GET | `new` | `src/admin/clients/handlers/create.rs:300` |
| `/admin/clients/{id}` | GET | `show` | `src/admin/clients/handlers/show.rs:177` |
| `/admin/clients/{id}` | POST | `update` | `src/admin/clients/handlers/show.rs:425` |
| `/admin/clients/{id}/rotate-secret` | GET | `rotate_confirm` | `src/admin/clients/handlers/secret.rs:22` |
| `/admin/clients/{id}/rotate-secret` | POST | `rotate` | `src/admin/clients/handlers/secret.rs:42` |
| `/admin/clients/{id}/delete` | GET | `delete_confirm` | `src/admin/clients/handlers/delete.rs:19` |
| `/admin/clients/{id}/delete` | POST | `delete` | `src/admin/clients/handlers/delete.rs:39` |

Templates: `clients_list.html`, `client_form.html`, `client_show.html`,
`confirm.html`.

Ory calls (all `HydraBackend` methods):

- `list_clients_page(limit=50, page_token, filter_name)` — `src/ory/hydra.rs:808`
- `get_client(id)` — `src/ory/hydra.rs:841`
- `create_client(payload)` — `src/ory/hydra.rs:856`
- `update_client(id, payload)` — `src/ory/hydra.rs:879`
- `rotate_client_secret(id)` — `src/ory/hydra.rs:927`
- `delete_client(id)` — `src/ory/hydra.rs:891`

Edit semantics: on update, an empty form field means "leave alone"
(`parse_list` / `parse_string` in `ClientForm::to_oauth2_client`,
`src/admin/clients/form.rs:231`). Without this, saving the show page after
editing only the name would wipe `grant_types`, `scope`, etc.
`skip_consent` and `skip_username_prompt` are checkboxes — absence always means "off".
The app templates (`AppTemplate::username_prompt`, `src/admin/clients/app_templates.rs`)
tick the second for apps that don't use `preferred_username` or do as well without it.

**Claim org** (`claim_org` on the form, `src/admin/clients/scope.rs`). The select (`claim_org_options`, `:193`) lists every org, Default first, plus "All organizations", and only for an operator on a `source = 'admin'` client (`may_set_claim_org`, `:181`). A new client starts with Default selected; an unconfirmed one gets an extra empty option, so an unrelated save keeps it unconfirmed. `claim_org_change` (`:235`) refuses a value posted by anyone else and an unknown org, and returns nothing for an unchanged value. On `update` the client is saved first, then `save_claim_org` (`:275`) stores and audits the value and `end_outdated_grants` (`:300`) ends the grants: by client on the built-in server, and on Hydra, which has no revoke by client, per subject for every identity plus the subjects in `app_authorizations` and `hydra_consent_grants`, 16 at a time, with one retry per failed subject. A failure renders "Client partly saved" and leaves `grants_outdated` set, which shows the warning on the client's page until another save ends all grants. No back-channel logout is sent. The list marks an unconfirmed client with `groups` or `org` in its scope (`claim_org_unconfirmed`, `src/admin/clients/projection.rs`).

The `token_lifespans` textarea holds one `field=value` per line, each field
one of `LIFESPAN_FIELDS` (`src/backend/oauth.rs`). It is rendered with the
stored values in that order, so saving replaces all 11 fields with the
posted lines and an empty textarea clears them. An unknown field, a line
without `=`, an empty value or a repeated field is refused with
`flash-client-token-lifespans-rejected` (create re-renders the form, update
shows the admin error page) and nothing is saved. In a named org's scope,
`constrain_org_scoped_client` refuses any change to them. The Ory build
passes the values to Hydra as they are; native checks them in
`Lifetimes::check_client`.

Secret reveal pattern: when a client is created or its secret is rotated,
the new secret is stashed server-side via
`flash::store_secret_reveal(&db, SecretReveal)` and the redirect URL
carries only an opaque UUID-shaped token (`?reveal=<uuid>`). `show`
consumes the token with `flash::take_secret_reveal` (one-shot, atomic
DELETE) and renders the secret exactly once. Previously the secret
travelled in the redirect URL, which leaked it into browser history,
referer headers, and proxy logs.

Storage is the Forseti-owned `secret_reveals` table (`migrations/{sqlite,
postgres}/20260517000000_initial_schema`), not an in-process map — that
way a multi-instance deployment can mint on one node and reveal on
another without sticky routing. Each read passes the TTL it accepts:
`[flash].reveal_ttl_seconds` for these secrets, 15 minutes
(`flash::CLAIM_CODE_TTL_SECONDS`) for a claim-email code. The table doesn't
tell the two apart, so rows are deleted at the larger of the two ages, on
the next store and by `flash::prune_secret_reveals` on the 60 s tick of
`webhook::spawn_reconcile`, which runs on every build.

The list view's next-page cursor is the one `list_clients_page` returns: Hydra's
`Link: rel="next"` token, or on the built-in OAuth server the last `client_id`
when more rows follow. Type, verification and org filters apply after the page
is fetched, so a filtered page can be short while a next page exists.

Self-audience templates add the new client's id to its `audience` with an
update that carries no `client_secret`, so the stored secret stays as created.

```mermaid
sequenceDiagram
    actor A as Admin
    participant P as Forseti
    participant H as Hydra
    A->>P: GET /admin/clients/new
    P-->>A: render client_form.html
    A->>P: POST /admin/clients (form)
    P->>H: create_client(payload)
    H-->>P: {client_id, client_secret, registration_access_token}
    P->>P: insert oauth_client_metadata, save claim_org (operator only)
    P->>P: flash::store_secret_reveal → token
    P-->>A: 302 → /admin/clients/{id}?reveal=<token>
    A->>P: GET /admin/clients/{id}?reveal=<token>
    P->>H: get_client(id)
    P->>P: flash::take_secret_reveal(token)
    P-->>A: render client_show.html with secret visible (one-shot)
```

App templates: `GET /admin/clients/new?template=<slug>` pre-fills the form
for a known app via `seed_form_from_template`
(`src/admin/clients/handlers/create.rs:250`) — it layers app-specific
overrides (concrete `YOUR_DOMAIN/…` redirect URIs, scope, audience, auth method,
PKCE, logout/webhook URLs) on top of the base preset, then renders the same
`client_form.html`. `client_type` still stamps the base preset slug into
the Hydra client metadata; the chosen template slug is recorded separately
Forseti-side in `oauth_client_metadata.template_slug` (resolved to a
`&'static` slug via `AppTemplate::from_slug` before persisting, so only
known slugs land) — purely cosmetic, to render the app logo on the list and
picker via the `_app_logo.html` macro. It is never read for a trust or
authorization decision. An unknown slug redirects back to
`/admin/clients/new` (the picker) rather than rendering a half-filled form.
The picker's "Popular apps" group is built from `app_template_cards()`
(`src/admin/clients/app_templates.rs`).

Connection-details card: `client_show.html` shows the issuer + OIDC
endpoints the integrator needs for the other end, sourced from
`AppState::openid_configuration()` (`src/state.rs:138`), which fetches Hydra's
`/.well-known/openid-configuration` via `fetch_discovery`
(`src/ory/hydra.rs:1119`) and caches it with a TTL. On a cold fetch failure
the resolver returns an empty doc + `discovery_ok = false`; the card's
per-row `is_empty()` guards then hide every endpoint, so a wrong issuer is
never shown — the operator sees a "couldn't reach Hydra" note plus the
non-endpoint client values.

### Identities

`/admin/identities/*` — `src/admin/identities.rs`. Kratos identity browser.

| Route | Method | Handler | File:line |
| --- | --- | --- | --- |
| `/admin/identities` | GET | `list` | `src/admin/identities.rs:204` |
| `/admin/identity-picker` | GET | `pick` | `src/admin/identities.rs:285` |
| `/admin/identities/{id}` | GET | `show` | `src/admin/identities.rs:379` |
| `/admin/identities/{id}/recovery` | POST | `recovery` | `src/admin/identities.rs:495` |
| `/admin/identities/{id}/disable` | GET | `disable_confirm` | `src/admin/identities.rs:553` |
| `/admin/identities/{id}/disable` | POST | `disable` | `src/admin/identities.rs:569` |
| `/admin/identities/{id}/enable` | POST | `enable` | `src/admin/identities.rs:658` |
| `/admin/identities/{id}/reset-2fa` | GET | `reset_second_factors_confirm` | `src/admin/identities.rs:705` |
| `/admin/identities/{id}/reset-2fa` | POST | `reset_second_factors` | `src/admin/identities.rs:725` |
| `/admin/identities/{id}/remove-password` | GET | `remove_password_confirm` | `src/admin/identities.rs:791` |
| `/admin/identities/{id}/remove-password` | POST | `remove_password` | `src/admin/identities.rs:814` |
| `/admin/identities/{id}/delete` | GET | `delete_confirm` | `src/admin/identities.rs:885` |
| `/admin/identities/{id}/delete` | POST | `delete` | `src/admin/identities.rs:901` |

Templates: `identities_list.html`, `identity_show.html`, `confirm.html`.

`disable` sets the state, then calls `IdentityBackend::admin_revoke_identity_sessions` and ends the OP sessions. On Kratos that is `DELETE /admin/identities/{id}/sessions`, where a 404 (no session left) counts as done. On the native build `store::set_state` (`src/identity_native/store.rs:1097`) already revokes the live sessions in the transaction that changes the state, so the call finds none; the liveness and listing queries (`session::is_live_for`, `live_for_identity`, `list_all`) only count sessions of an active identity. A failed revoke, like a failed OP-session end, appends `flash-oauth-sessions-partial` to the flash; the audit row then carries `sessions_revoked: false`. It then disables the identity's POSIX account with `posix::db::set_account_enabled`, which returns whether there is one: the audit row carries `posix_account_disabled` (`true`, or `false` when the write failed) and the flash is `flash-identity-disabled-linux` or `flash-identity-disabled-linux-failed`; without an account neither mentions one. Enabling restores none of this. When the POSIX account is disabled, the flash is `flash-identity-enabled-linux`, because enabling that account takes a seat and is done on `/admin/posix`.

`reset_second_factors` shows as "Reset 2FA" while `has_second_factor` is true and calls `IdentityBackend::admin_reset_second_factors`. On the native build that is `keys::reset_second_factors` (`src/identity_native/store/keys.rs:404`), which deletes TOTP, backup codes and security keys in one transaction and, when TOTP or a security key went, revokes the identity's sessions below AAL2 in it; passkeys and AAL2 sessions stay. `has_second_factor` counts TOTP and security keys. On Kratos, `has_second_factor` comes from the full identity fetch: `totp`, `lookup_secret`, or a `webauthn` credential holding a key that is not passwordless (Kratos seeds an empty `webauthn` credential on password identities). The reset reads the identity with the `webauthn` config. With a second factor present it revokes every session of the identity (`DELETE /admin/identities/{id}/sessions`, a 404 counts as done), deletes each present type through `DELETE /admin/identities/{id}/credentials/{type}` (a 404 counts as already gone), and when one went, revokes the sessions again. A failed first revoke returns an error with nothing deleted, so a retry finds the credentials and starts over; without a second factor nothing is called after the read. Kratos keeps passkeys and passwordless `webauthn` keys on that delete. Each removed type counts 1. A failure part way returns an error naming the types already removed. It audits `admin.identity.second_factors_reset` (critical) with the kinds removed, or a failed row with the error; with nothing to remove it only sets a flash.

`remove_password` shows as "Remove password" while `Identity::has_password` is true and calls `IdentityBackend::admin_remove_password`. On the native build that is `store::remove_password` (`src/identity_native/store.rs:915`), which under the identity lock deletes the `password` credential and, when one went, clears its failure count and revokes every live session of the identity in the same transaction; the backend then queues the `password_changed` notice. A password sign-in that verified the old hash finds no credential at its version in `issue_after_password` and gets no session. The last sign-in method may go. On Kratos (`admin_remove_password`, `src/ory/kratos.rs`) it reads the identity with `include_credential=password`, returns `None` without another call when it has no password, revokes every session, sends `DELETE /admin/identities/{id}/credentials/password`, and revokes the sessions again. A 404 on the delete is `None`. After any other failed delete it reads the identity again the same way: without a password the removal carries on, else the error is returned. Kratos keeps a `password` credential with an empty config on an identity that signs in by provider and after a delete, so there a password is a non-empty `config.hashed_password`, or `config.use_password_migration_hook` on an imported account (`credential_enrolled`, `src/settings/linked_providers.rs`); on the native build it is the credential row. A 400 is Kratos refusing the last first factor; `ory::send` drops the body, so the error carries Kratos's reason as a literal. A failed first revoke deletes nothing; a failed second revoke is logged and returned as `PasswordRemoved { sessions_revoked: false }`. Once the password is gone, on both builds, the handler ends the identity's OP sessions and revokes their grants (`op_sessions::end_op_sessions_for_subject` with `GrantRevocation::Revoke`), as a password change does for the other browsers. It audits `admin.identity.password_removed` (critical) with `removed: ["password"]`, plus `sessions_revoked: false` or `op_sessions_revoked: false` for what was not all ended, which also appends `flash-oauth-sessions-partial` to the flash. A removal that failed writes a failed row with the error; with no password it only sets a flash.

`delete` (POST) calls `identity::delete::delete_identity` with
`DeleteReason::Admin` and the admin as actor (see [Identity
deletion](#identity-deletion)): consented apps are notified through the
outbox, Forseti-owned rows are removed, references are nulled, and the
`admin.identity.deleted` audit row carries `reason = admin`. The sole-owner
guard applies; a refusal renders the admin error page naming the
organizations.

Ory calls (all `kratos::*`):

- `list_identities(limit=50, page_token, filter_email)` — `src/ory/kratos.rs:484`
- `admin_get_identity_full(id)` — `src/ory/kratos.rs:535`
- `list_identity_sessions(id)` — `src/ory/kratos.rs:372` (per-identity, surfaced
  in the show view)
- `admin_create_recovery_code(id)` — `src/ory/kratos.rs:733`
- `admin_update_identity_state(id, Active|Inactive)` — `src/ory/kratos.rs:612`
- `admin_delete_identity(id)` — `src/ory/kratos.rs:793`, called from
  inside `delete_identity`

The show view aggregates: traits (pretty-printed JSON), enrolled
credentials (`password`, `oidc`, `totp`, `webauthn`, `lookup_secret` —
one row per method with its `identifiers`), verifiable addresses
(email + verified flag), and the identity's active sessions.

Recovery code generation produces a one-shot reveal: same
`SecretReveal` token pattern as client secrets. `?reveal=<token>` is
consumed by the show view to display the plaintext code + recovery link
exactly once.

Identity state is a tri-state in Kratos (`active` / `inactive` / `null`);
the row projection treats `null` as `active` (`project_row` in
`src/admin/identities.rs`) so identities created via APIs that omit
the field don't render with an empty badge.

Flash cookies carry per-action banners ("Identity disabled." / "Identity
enabled.") scoped to the identity's show path. A disable or password
removal whose session end failed appends "Some sessions could not be ended."

#### Identity picker (`/admin/identity-picker`)

A reusable identity chooser — `pick` (`src/admin/identities.rs`), gated by
`RequireAdmin`: it lists Kratos identities deployment-wide, so it's
Forseti-tier like the rest of `/admin/identities/*`. It backs the
POSIX provisioning "Select user" step (see [POSIX accounts](#posix-accounts)),
and any future caller that needs to hand the operator a search-and-pick
list of identities rather than ask for a raw UUID.

The caller passes `?return_to=<path>`. `pick` validates it through
`crate::web::safe_return_to` (`src/web.rs`) and treats an empty value, a
fragment, or any URL that `safe_return_to` rewrites as **invalid** — the
template renders an error rather than silently redirecting selections to
`/`, so a foreign or malformed `return_to` can't be used to bounce the
operator off-site. Rows come from the shared `search_identities`
(`src/admin/identities.rs:156`) — the same paginated, org-scoped Kratos
lookup the list page uses, with an optional `?q=` email filter and
`?page_token=` cursor. Each row's *Select* link is
`append_query(return_to, "identity_id", <uuid>)`
(`src/admin/identities.rs:373`), so clicking it 303s the operator back to
`return_to` with `?identity_id=<uuid>` appended — no JS, no client state.

### Sessions

`/admin/sessions` — `src/admin/sessions.rs`. Global session list across all
identities, plus per-session revoke.

| Route | Method | Handler | File:line |
| --- | --- | --- | --- |
| `/admin/sessions` | GET | `list` | `src/admin/sessions.rs:71` |
| `/admin/sessions/{id}/revoke` | GET | `revoke_confirm` | `src/admin/sessions.rs:163` |
| `/admin/sessions/{id}/revoke` | POST | `revoke` | `src/admin/sessions.rs:179` |

Templates: `sessions_list.html`, `confirm.html`.

Ory calls:

- `kratos::admin_list_all_sessions(limit=100, page_token, active_only)` —
  `src/ory/kratos.rs:970`
- `kratos::admin_get_session(id)` (identity expanded), then
  `kratos::admin_revoke_session(id)` — `src/ory/kratos.rs`

`?active_only=1|true|on` toggles the filter passed to Kratos. The *Next*
link carries the token `admin_list_all_sessions` returns, URL-encoded:
Kratos's `Link: rel="next"` token (`ory::next_link`), dropped on an empty
page; with `identity-native`, the id of the page's last row when more rows
follow (`identity_native::session::list_all`). Each row
projects identity email, device user-agent / IP, authenticated_at,
expires_at. Revoke flow is the standard confirm screen → POST → flash
banner ("Session revoked.", with "Some sessions could not be ended."
appended when the OAuth sessions or grants were not all ended). The session's identity is looked up before the
revoke (the session may 404 afterwards); once Kratos revokes it, the Hydra
`sid`s that session signed in to are ended and their grants revoked, as for
the user's own single-session revoke (see [Logout](#logout)). A failed lookup
logs and still revokes the Kratos session.

Note the confirm copy: "If this is your own session you'll be signed out."
The admin's own session lives in the same list and can be revoked.

### Trusted issuers

`/admin/trusted-issuers`: `src/admin/trusted_issuers.rs`, native OAuth builds only (`trusted_issuers_router` in `src/admin/mod.rs` is empty on `oauth-ory`, and the nav link reads `admin::TRUSTED_ISSUERS`). Forseti-tier (`RequireAdmin`); `?org=` is not honoured. Rows in `oauth_trusted_issuers` that the JWT bearer grant accepts (`src/oauth_native/trusted_issuers.rs`).

| Route | Method | Handler | File |
| --- | --- | --- | --- |
| `/admin/trusted-issuers` | GET | `list` | `src/admin/trusted_issuers.rs` |
| `/admin/trusted-issuers` | POST | `add` | `src/admin/trusted_issuers.rs` |
| `/admin/trusted-issuers/{id}/delete` | GET | `delete_confirm` | `src/admin/trusted_issuers.rs` |
| `/admin/trusted-issuers/{id}/delete` | POST | `delete` | `src/admin/trusted_issuers.rs` |

Template: `trusted_issuers.html` (list, warning and add form on one page), `confirm.html`.

`add` takes issuer, subject or the any-subject checkbox, one public JWK, the allowed scope and a number of days (1 to 365), and calls `trusted_issuers::add`, which checks them (the key with `assertion::check_single_key`, the `kid` taken from the JWK) and stores the row with `created_by` = the admin's identity id. A refusal, the `(issuer, subject, kid)` uniqueness included, re-renders the page with the form and a localised message. Add and delete each write one critical audit row, `admin.trusted_issuer.added` / `admin.trusted_issuer.deleted`, target `trusted_issuer`, metadata row id, issuer, subject, `any_subject`, `kid`, scope and expiry, never the key. Deleting a row makes the access tokens minted on it (claim `tiid`) introspect inactive. No Ory call.

```mermaid
sequenceDiagram
    participant A as Admin browser
    participant F as Forseti
    participant DB as Forseti DB
    A->>F: POST /admin/trusted-issuers (_csrf, issuer, subject|any_subject, jwk, scope, days)
    F->>F: RequireAdmin (session, AAL2, allowlist), CsrfForm
    F->>DB: INSERT oauth_trusted_issuers
    F->>DB: audit admin.trusted_issuer.added
    F-->>A: 303 /admin/trusted-issuers
    A->>F: POST /admin/trusted-issuers/{id}/delete (_csrf, confirm=yes)
    F->>DB: DELETE oauth_trusted_issuers
    F->>DB: audit admin.trusted_issuer.deleted
    F-->>A: 303 /admin/trusted-issuers
```

### POSIX accounts

`/admin/posix/*` — `src/admin/posix.rs`. Materialise a Kratos identity into
a POSIX account (uid/gid/shell/home + primary group) that enrolled Linux
hosts then resolve over the [POSIX resolver API](#posix-resolver-api-linux-integration).
The resolver, device-auth, and offline-auth machinery are separate sections
below; this is the operator-facing provisioning surface only.

| Route | Method | Handler | File:line |
| --- | --- | --- | --- |
| `/admin/posix` | GET | `list` | `src/admin/posix.rs` |
| `/admin/posix/new` | GET | `new` | `src/admin/posix.rs:174` |
| `/admin/posix/new` | POST | `provision` | `src/admin/posix.rs:244` |
| `/admin/posix/{id}` | GET | `account` | `src/admin/posix.rs` |
| `/admin/posix/{id}/keys` | POST | `add_key` | `src/admin/posix.rs` |
| `/admin/posix/{id}/keys/{key_id}/delete` | POST | `delete_key` | `src/admin/posix.rs` |
| `/admin/posix/{id}/disable` | POST | `disable` | `src/admin/posix.rs` |
| `/admin/posix/{id}/enable` | POST | `enable` | `src/admin/posix.rs` |
| `/admin/posix/{id}/delete` | POST | `delete` | `src/admin/posix.rs` |

`list` shows every account, disabled ones included (`list_accounts`); its seat
counter is `count_accounts`, which counts enabled accounts only.

Route mount: `src/admin/mod.rs:138-149`.

#### Two-step provisioning (`/admin/posix/new`)

The form is a **two-step, no-JS** flow. `new`
(`src/admin/posix.rs:174`) takes an optional `?identity_id=<uuid>` query
param (`NewQuery`):

- **Step 1 — choose the identity.** With no `identity_id` the form renders
  empty: the operator either clicks **Select user**, which links to the
  [identity picker](#identity-picker-adminidentity-picker) with
  `return_to=/admin/posix/new`, or types a UUID / email into the field.
  The picker's *Select* link bounces back to `/admin/posix/new?identity_id=<uuid>`.
- **Step 2 — fill in the account.** When `identity_id` is present, `new`
  resolves it via `kratos::admin_get_identity_optional` and renders the
  identity's email read-only, carrying the resolved UUID as a hidden field.
  A POSIX-safe username suggestion derived from the email local-part
  (`suggest_username`, `src/admin/posix.rs:218`) is pre-filled as the
  editable username value. shell defaults from `[posix].default_shell`. An
  unresolvable id collapses back to the empty step-1 form rather than
  erroring.

`provision` (`src/admin/posix.rs:244`) verifies CSRF, then resolves the
submitted identity field to a canonical UUID — accepting **either** a UUID
**or** an email:

- `crate::format::looks_like_uuid` (`src/format.rs:107`) true → treat as a
  UUID, confirm it exists via `admin_get_identity_optional`.
- otherwise → resolve the typed email via
  `kratos::admin_find_identity_by_email` (`src/ory/kratos.rs:815`), a unique
  `credentials_identifier` lookup. **Caveat:** an identity that exists only
  through OIDC/SAML has no password credentials identifier, so a typed email
  may not resolve — the picker (authoritative hidden UUID) is the reliable
  path for those.

Either way the target identity must exist before provisioning — a phantom
id would create an orphan the hourly reconcile sweep deletes. On success it
checks the seat cap (`seat_available` / `effective_cap`, free tier from
`[posix].free_seats`, raised by a `LinuxAuth` license), calls
`posix::db::provision_account` (which creates the account plus its
user-private primary group only — org/team membership is read at request time
by the resolver, not mirrored), emits `POSIX_ACCOUNT_PROVISIONED`, and 303s to
`/admin/posix/{identity_id}`.
Validation / collision / cap failures re-render the form with an inline
`error_message`.

```mermaid
sequenceDiagram
    actor A as Admin
    participant P as Forseti
    participant K as Kratos
    A->>P: GET /admin/posix/new
    P-->>A: render form (step 1: empty)
    alt pick from list
        A->>P: GET /admin/identity-picker?return_to=/admin/posix/new
        P->>K: search_identities (org-scoped, optional ?q=)
        K-->>P: identities page
        P-->>A: picker rows, each Select → return_to?identity_id=<uuid>
        A->>P: click Select → GET /admin/posix/new?identity_id=<uuid>
    else type UUID / email
        A->>P: GET /admin/posix/new?identity_id=<uuid>
    end
    P->>K: admin_get_identity_optional(uuid)
    K-->>P: identity (email)
    P-->>A: render form (step 2: email read-only, username suggested)
    A->>P: POST /admin/posix/new (_csrf, identity_id, username, shell)
    P->>P: verify CSRF
    alt identity_id looks like UUID
        P->>K: admin_get_identity_optional(uuid)
    else typed email
        P->>K: admin_find_identity_by_email(email)
    end
    K-->>P: canonical identity / none
    P->>P: seat-cap check, provision_account, org-group sync, audit
    P-->>A: 303 /admin/posix/{identity_id}
```

On the account page (`/admin/posix/{id}`): add/remove SSH keys (served to
sshd's `AuthorizedKeysCommand` by the resolver), disable/enable (disabling
frees a seat; identifiers are retained), and delete. See the operator guide's
[Provisioning an account](../operator-guide-linux.md#provisioning-an-account) for
the operator-facing walkthrough.

### Audit Log

`/admin/audit` — `src/admin/audit.rs`. Queries the append-only
`audit_events` table populated by `src/audit/mod.rs`. Replaces the prior
session-scrape stand-in entirely.

| Route | Method | Handler | File:line |
| --- | --- | --- | --- |
| `/admin/audit` | GET | `show` | `src/admin/audit.rs:32` |

**Schema** (`migrations/{sqlite,postgres}/20260517000000_initial_schema/up.sql`):
one table with explicit actor (`actor_kind` / `actor_id` / `actor_email`),
target (`target_kind` / `target_id`), `org_id` for the org-scoped view,
context (`ip_hash` / `user_agent` / `request_id`), severity, success
flag, and a JSON `metadata` blob. Indexes on `(created_at)`, and on each
of `actor_id`, `action`, `target_id`, `org_id` and `severity` with
`created_at`.

**Append-only enforcement.** A BEFORE UPDATE OR DELETE trigger refuses
modifications unless the pruner has set the backend-specific override
inside the same transaction:

- Postgres: `current_setting('app.audit_purge', true) = 'true'`
- Sqlite: sentinel row in `_forseti_meta(key='audit_purge_lock')`

The Rust wrapper `audit::prune_older_than` (`src/audit/mod.rs`) is the
only legitimate writer of UPDATE/DELETE. On sqlite it deletes in chunks of
1,000 rows, each in its own transaction that sets and resets the override; a
crash rolls back that chunk with its override, so no boot-time reset is
needed.

**Three event sources** (see `src/audit/mod.rs` module doc):

1. **Forseti handlers** call `audit::log(&state.db, AuditEvent::new(...))`
   directly. ~15 sites across `src/admin/`, `src/auth/logout.rs`,
   `src/settings/{account,sessions}.rs`, `src/oauth/consent.rs`.
2. **Kratos flow hooks** POST to `/internal/audit/kratos` on the
   **internal listener** (`[internal].bind`, defaults to
   `127.0.0.1:8081`) — handler at `src/audit/kratos_webhook.rs`. The
   internal listener is a second `axum::serve` spawned from
   `src/app.rs::run`, sharing `AppState` with the public listener.
   Per-hook action is selected via the `?action=...` query parameter
   on the webhook URL so one shared `infra/kratos/audit_event.jsonnet`
   template covers every flow. Bearer-token auth against
   `[audit].webhook_token` (mandatory — Forseti refuses to boot
   when this is empty). The hooks are **fire-and-forget**
   (`response.ignore: true` on the Kratos side), so Kratos never reads
   our status and the receiver can't break a self-service flow; as
   defence in depth the receiver only ever returns **401** (bad/missing
   bearer) or **204** (everything else), never a flow-breaking 4xx/5xx.
   Stale or future-dated payloads (`issued_at` outside the 1h freshness
   window) are flagged via `metadata.freshness` and still recorded, not
   dropped — see the freshness counters on `/admin/status`.
3. **Hydra consent** is emitted from `src/oauth/consent.rs` directly
   (Hydra has thin hook surface; emitting from Forseti's own handler
   gives full context without scraping).

Filters (query string):

- `email` — substring match against `actor_email`, applied in SQL.
  Ignored under `?org=`, where the form leaves the field out.
- `action` — prefix match (`admin.` → `LIKE 'admin.%'`). The
  `AuditFilter` struct also exposes `action_exact` for the typed API.
- `severity` — exact match: `info` / `warning` / `error` / `critical`.
- `since` — RFC3339 timestamp; accepts `<input type="datetime-local">`
  shapes too. Lexicographic order matches chronological order for RFC3339
  strings, so the SQL `>=` comparison sorts correctly. Unparseable
  values surface an inline error banner.

Rows are sorted newest-first by `created_at`. Limit clamped to `[1, 200]`.

**Org tag.** `build_row` sets `org_id` from `AuditEvent::org`, else from an `org` target, else from `metadata.org_id`. The admin client handlers pass `client_org`, the org on the client's `oauth_client_metadata` row, so an operator's edit without `?org=` is tagged too. `oauth.client.claim_org_changed` is the exception and never tagged, because its values name orgs the client's owner may not see; the `oauth.client.grants_ended` row after it is. The dead-letter page tags a requeue or discard with the org of the request's scope. `saml.*` and `admin.saml.*` rows are never tagged, because SAML rows can name people from outside the org.

**Org-scoped view.** `redact_for_scope` (`src/admin/audit.rs`) runs on the rows of both pages before they are rendered. It blanks `ip_hash`, `user_agent` and `request_id` on every row, and `actor_id` and `actor_email` unless the actor is a member of the org at that moment (`orgs::db::members_among`; a failed lookup counts as no members). With the actor go the metadata values equal to their id or email, such as the `email` of `org.invite.accepted`. `resolve_target_label` looks up an identity target for members only; any other keeps its raw id. Neither page links to `/admin/identities/*`, which an org owner can't open.

**Retention.** `audit::prune_older_than(days)` runs from the CLI
subcommand `forseti audit-prune` (hand-rolled dispatch in `src/main.rs`).
Reads `[audit].audit_retention_days` (default 90). Not auto-run inside
the HTTP server; operators schedule via cron / systemd timer.

**Metadata discipline.** `AuditEvent::metadata` accepts only
`SafeMetadata`, constructed via the `audit_metadata!` macro or
`SafeMetadata::from_pairs`. Both apply a deny-list against
`(?i)(password|secret|token|cookie|authorization|otp|recovery)` keys —
debug builds panic, release builds drop the key and `warn!`-log.

### Status

`/admin/status` — `src/admin/status.rs`. System health dashboard.

| Route | Method | Handler | File:line |
| --- | --- | --- | --- |
| `/admin/status` | GET | `show` | `src/admin/status.rs:44` |

Probes (every one is best-effort — a failure renders that row as "down"
with the error text in the detail column, without aborting the page):

- `kratos::health_alive` (`src/ory/kratos.rs:896`)
- `kratos::health_ready` (`src/ory/kratos.rs:901`)
- `HydraBackend::health_alive` (`src/ory/hydra.rs:950`)
- `HydraBackend::health_ready` (`src/ory/hydra.rs:954`)

Plus:

- `kratos::list_courier_messages(limit=100, Queued)` → pending count
- `kratos::list_courier_messages(limit=100, Abandoned)` → failed count
- `kratos::version` / `HydraBackend::version`
- Forseti version from `env!("CARGO_PKG_VERSION")` (constant
  `FORSETI_VERSION`, `src/web.rs`)

Read-only — no CSRF token needed; `csrf_token` is rendered as an empty
string.

## Dashboard

`GET /` — handler `root` (`src/dashboard.rs:55`), template
`templates/dashboard.html`. Post-login landing page.

Flow:

1. `kratos::whoami` — no session → 302 `/login`.
2. `root` calls `kratos::list_identity_sessions(identity_id)` once,
   concurrently with the admin identity fetch and the domain prompt.
   `build_activity_feed` (`src/dashboard.rs:98`) folds the 5 most
   recent sessions into the Recent Activity sidebar. Each session becomes a
   "Successful sign-in" row with `ip · user-agent` detail and the
   `authenticated_at` timestamp. `build_account_health`
   (`src/dashboard.rs:142`) counts the sessions that are `active` and not
   expired. Failures here are non-fatal — the sidebar renders an
   empty-state fallback and the count is 0 if the API call fails.
3. `session.needs_verification()` (`src/backend/identity.rs:350`) drives a
   verification banner at the top of the page when any verifiable
   address on the identity is still unverified. Banner links to
   `/verification`.

The dashboard also renders:

- **Your Apps** — the `apps` list from `AppConfig.apps` (operator-curated
  app launchers). Section is hidden when the list is empty.
- **Quick Actions** — fixed links to `/settings/profile` and
  `/settings/password`.
- **Recent Activity** — sidebar described above.

CSRF cookie is issued here (needed for the logout form in the base
layout's nav).

Edge case: `whoami` errors (Kratos unreachable) are logged and treated as
no-session, sending the user to `/login` rather than rendering a half-
broken dashboard.

---

## Organizations

Forseti carries a real `organizations` table (seeded with one "Default" row by migration `20260517000000_initial_schema`). Every code path queries through the same shape regardless of whether the operator runs OSS or commercial — the multi-org dropdown is just longer on commercial.

Two scopes coexist on the routes:

- `/settings/organization{,/branding,/members}` — singular, Default-org-only. OSS surface; no license gate.
- `/settings/organizations{,/{slug},/{slug}/branding,/{slug}/members,/{slug}/delete}` — plural, multi-org. License-gated for non-Default orgs.

Module entry points:

- `crate::orgs::settings_page::router` (`src/orgs/settings_page.rs`) — page handlers
- `crate::orgs::invite::router` (`src/orgs/invite.rs`) — invite + accept
- `crate::orgs::cookie` (`src/orgs/cookie.rs`) — signed `active_org` cookie
- `crate::orgs::db` (`src/orgs/db.rs`) — diesel queries

### Default floor on first authenticated request

The Default org is an **auto-managed floor**: an identity is a member of it iff it holds zero non-default org memberships (allowlisted operators are always in it, as owner, and exempt from the drop). This is established **lazily**, on the user's first authenticated request after registration — not via a Kratos webhook. The Tower middleware `auto_join_default_org` (`src/orgs/middleware.rs`) runs on every request carrying a Kratos session cookie and caches the `whoami` result as `CachedWhoami` so downstream extractors skip a second round-trip.

Flow inside `auto_join_default_org`:

1. Resolve the session through `state.identity.whoami` (skipped for the `/join/confirm` carve-out, which is mid another join).
2. Skip the floor when the identity id is in `state.floor_seen` (60 s TTL, per process); otherwise call `crate::orgs::ensure_default_floor(&db, &cfg.admin, identity_id, email)` (`src/orgs/mod.rs`). `email` is used only for the `admin.is_admin` check; the floor is otherwise verification-independent.
3. `ensure_default_floor` reads both facts in one capped query `floor_membership_facts` (is-in-Default, non-default-count), then, inside one serialized transaction, inserts the Default row only if the add-condition holds: allowlisted → `owner` (always ensured); non-allowlisted with zero non-default orgs → `member` (insert guarded by the count inside the txn).
4. Transient DB errors are logged at `warn!` and **swallowed** — the next request retries. Only a floor that succeeded puts the id into `floor_seen`. Auth never breaks because the orgs table is temporarily slow.

There is no "first user of an empty Default becomes owner" bootstrap any more (it would re-fire under floor churn); Default ownership is entirely allowlist-derived. Membership in a non-default org comes through one of the three explicit join doors (invite, domain-auto-join prompt, public self-serve) or SAML SSO, each of which drops the Default floor for non-allowlisted identities via `join_org_race_safe` (SAML: `join_org_with_saml_link`); leaving one's last non-default org re-adds it. See [organizations internals](organizations-internals.md#membership-the-default-floor-and-the-three-join-doors).

```mermaid
sequenceDiagram
    participant Browser
    participant Kratos
    participant Forseti
    participant DB
    Browser->>Kratos: POST .../self-service/registration (email + password)
    Kratos->>Kratos: create identity
    Kratos-->>Browser: 303 / (session cookie)
    Note over Kratos,Forseti: separately: Kratos fires the audit web_hook against<br/>:8081/internal/audit/kratos — see "Audit logging" in the operator guide
    Browser->>Forseti: GET / (with session cookie)
    Forseti->>Kratos: whoami
    Forseti->>DB: SELECT org_id FROM organization_members WHERE identity_id=? (capped)
    alt allowlisted operator and not already in Default
        Forseti->>DB: serialized txn: INSERT organization_members (org=default, role=owner)
    else non-allowlisted and zero non-default memberships and not in Default
        Forseti->>DB: serialized txn: INSERT organization_members (org=default, role=member) if count==0
    end
    Forseti-->>Browser: 200 /
```

### Active-org switching

The signed `forseti_active_org` cookie (`src/orgs/cookie.rs`) carries the user's currently selected org id. Format: `<unix_seconds>.<hex_id>.<hex_mac>`. HMAC key derives from `sha256(b"forseti::active_org::v1" || self.url)` — distinct from the flash key, so neither cookie can be replayed against the other.

`crate::orgs::active_org(memberships, cookie_secret, cookie_ttl_secs, headers)` (`src/orgs/mod.rs`) takes the caller's already-loaded `Membership` slice (so it adds no DB roundtrip), reads + verifies the cookie via `cookie::read_active_org_cookie`, and returns the matching membership; it falls back to the first membership when the cookie is missing or names an org the user isn't in, and `None` when the slice is empty.

`POST /orgs/switch` (`src/orgs/settings_page/switch.rs::switch_active_org`, routed in `src/orgs/settings_page/mod.rs`) accepts an `org_id` + CSRF, verifies membership, and writes the cookie before 303-ing back to `return_to`.

### Members page

`GET /settings/organization/members` — handler `default_members` (`src/orgs/settings_page.rs`).

```mermaid
sequenceDiagram
    participant Browser
    participant Forseti
    participant Kratos
    participant DB
    Browser->>Forseti: GET /settings/organization/members
    Forseti->>Kratos: whoami (cookie)
    Forseti->>DB: SELECT COUNT(*) FROM organization_members WHERE org_id='default'
    Forseti->>DB: SELECT one page (100 rows, ORDER BY added_at, identity_id)
    Forseti->>Kratos: admin_list_identities_by_ids(page ids)
    Forseti->>DB: SELECT pending invites
    Forseti-->>Browser: 200 members.html
```

`?page=<n>` selects the page, clamped to the existing pages; the prev/next links carry only `page`. A failed count or page query renders an error banner instead of an empty list.

Owners can update roles (`POST .../members/{id}/role`) and remove members (`POST .../members/{id}/remove`). Both answer `409` when the change would leave the org without an owner, `404` when the target isn't a member or the org is gone, and `500` on a database error; only a change that was written is audited. A removal also deletes the person's team rows and SAML link in that org, the pending invites they sent and those to any of their verified addresses; when the addresses can't be read it answers `500` and changes nothing. A demotion deletes their pending owner invites. Details in [organizations-internals.md § Removing members / changing roles](organizations-internals.md#removing-members--changing-roles).

The listing is **visibility-filtered**: a signed-in non-member (and non-admin) gets a `404`, and each row of the loaded page is passed through the `visible(...)` predicate so a non-owner only sees the members the org's `member_visibility` policy permits (a filtered page can hold fewer than 100 rows) (the Default org is `admins_only`, so a non-owner sees only themselves). Owners additionally set the policy (`POST .../members/visibility`) and members toggle their own directory opt-out (`POST .../members/{id}/hidden`). The same predicate also gates the public profile view `GET /users/{id}`. Full model in [organizations-internals.md § Member visibility](organizations-internals.md#member-visibility).

#### Profile teams and reachable hosts

Once the `/users/{id}` page passes the visibility gate, `show_profile` (`src/profiles/view.rs`) can render two extra sections, each behind its own commercial feature gate and a distinct audience rule:

- **Teams** (gated by `Feature::Orgs`). The audience is widest for the subject themselves: **self** sees all their teams across every org, an **AAL2 global admin** (`admin.allowed_emails` + `Session::satisfies_aal2`) sees all of them too, and an **org owner** viewing another member sees only the teams that live in orgs the viewer *owns* (intersected with the shared+visible org set already computed for the page). A plain member sees no teams section. Each chip is `team name · org name`.
- **Reachable Linux hosts** (gated by `Feature::LinuxAuth`). This section is **self or AAL2 global admin only** — owners never see it, even for members of orgs they own. Showing owners the host set would turn the profile into an enumeration oracle for another org's infrastructure, so the audience is deliberately narrower than the teams section. The list comes from the read-only `hosts_reachable_by` projection (`src/posix/db.rs`), a set-based intersection of the subject's orgs/teams against host scopes (whole-org hosts always reach; team-scoped hosts need a team hit), and is empty unless the subject has an *enabled* POSIX account.

The AAL2 admin POSIX detail page (`/admin/posix/{id}`, `src/admin/posix.rs`) mirrors both surfaces — same teams list and the same `hosts_reachable_by` projection — so an operator managing an account sees exactly what that account can reach. The whole page is `Cache-Control: private, no-store` since the output varies by viewer.

### Invite + accept

`POST /settings/organization/members/invite` (singular) or `POST /settings/organizations/{slug}/members/invite` (plural) — handler in `src/orgs/invite.rs::post_invite_for`.

Token shape: a 24-byte hex random, mailed raw and stored as its SHA-256 in `organization_invites` with `{ org_id, email, role, expires_at, accepted_at }`. Default TTL 7 days.

Order in `post_invite_for`: owner and license gates, the owner's own address verified (else a redirect to `/verification?return_to=<members page>`), email validation, refusal when `[email]` is off (`Transport::is_enabled`), the per-sender, the per-org and then the per-recipient quota, the insert, the send. The org and the sender are two keys of one limiter (`limits.invite_org`, `[orgs].invites_per_org_per_hour`), so the sender's count runs across orgs; adding a domain with the email method (`domains_add`) charges the sender's key too, before the pending row is written, and answers `429` over the limit. `insert_invite` writes under the org lock and returns `false` when the org is gone or the sender is no longer an owner of it, which answers `403`. A send error deletes the row (`orgs::db::delete_invite`); after a successful send `orgs::db::delete_older_invites` deletes the org's older pending invites to the address. `org.invite.created` is audited only after the send succeeds. Every other refusal after the verification check is a flash on the members page (`state.flash_redirect`), shown once.

`POST .../members/invite/revoke` (both route families) takes the stored hash the members page lists as `id`, deletes the pending row matching that hash and the org (`orgs::db::revoke_invite`), and audits `org.invite.revoked`. Owner and license gates match the invite POST. The hash is not an accept credential: `/invite/accept` hashes the token it is given.

```mermaid
sequenceDiagram
    participant Owner
    participant Forseti
    participant DB
    participant Mail as Mail provider
    participant Kratos
    participant Recipient
    Owner->>Forseti: POST /settings/organization/members/invite (email + role)
    alt owner's address unverified
        Forseti-->>Owner: 303 /verification?return_to=members page
    end
    alt [email] off
        Forseti-->>Owner: 303 members page, flash "Invite email could not be sent"
    end
    Forseti->>DB: lock org, check the sender is an owner, INSERT organization_invites
    alt org gone or sender no longer an owner
        Forseti-->>Owner: 403
    end
    Forseti->>Mail: invite mail with /invite/accept?token=...
    alt send fails
        Forseti->>DB: DELETE organization_invites
        Forseti-->>Owner: 303 members page, flash "Invite email could not be sent"
    end
    Forseti->>DB: DELETE older pending invites to the address in this org
    Mail->>Recipient: email
    Recipient->>Forseti: GET /invite/accept?token=...
    alt no Kratos session
        Forseti-->>Recipient: redirect to Kratos registration?return_to=/invite/finalize?token=...
        Recipient->>Kratos: complete registration
        Kratos-->>Recipient: 303 /invite/finalize?token=...
        Recipient->>Forseti: GET /invite/finalize?token=...
        Forseti-->>Recipient: redirect to GET /invite/accept?token=...
    else session matches invite email, verified
        Forseti-->>Recipient: 200 accept.html with the confirm form
        Recipient->>Forseti: POST /invite/accept (token)
        Forseti->>DB: UPDATE organization_invites SET accepted_at=... WHERE accepted_at IS NULL
        Forseti->>DB: DELETE the org's other pending invites to that address
        Forseti->>DB: INSERT organization_members, or raise an existing member to owner on an owner invite
    else session doesn't match
        Forseti-->>Recipient: 200 accept.html with the "Sign out and continue as Y" form
        Recipient->>Forseti: POST /accounts/switch (empty identity_id, return_to=/invite/accept?token=...)
        Forseti-->>Recipient: session ended, 303 /login?return_to=/invite/accept?token=...
    else session unverified
        Forseti-->>Recipient: 200 invalid.html "Please verify your email first"
    end
```

`/invite/accept` refuses to write a membership row for an identity whose verifiable address (matching the invite email) is unverified — mitigation #3 in the unverified-email squatting story.

### Claim-email flow

When registration would conflict with an existing unverified identity, the user can navigate to `/claim-email` (`src/identity/claim_email.rs`) and reclaim the address:

```mermaid
sequenceDiagram
    participant User
    participant Forseti
    participant Kratos
    User->>Forseti: GET /claim-email
    Forseti-->>User: claim_email.html (form)
    User->>Forseti: POST /claim-email (email)
    Forseti->>Kratos: list_identities credentials_identifier=email
    Forseti->>Forseti: filter unverified
    alt no unverified identity
        Forseti-->>User: claim_email.html (error: "No unverified account...")
    else
        Forseti->>Forseti: mint 8-character code, INSERT secret_reveals
        Forseti->>Kratos: POST /admin/courier/messages (code email)
        Forseti-->>User: 303 /claim-email/confirm?token=...
        User->>Forseti: GET /claim-email/confirm?token=...
        Forseti-->>User: confirm form
        User->>Forseti: POST /claim-email/confirm (code, token)
        Forseti->>Forseti: validate code (constant-time)
        Forseti->>Forseti: delete_identity(target, DeleteReason::Reclaim)
        Forseti-->>User: 303 /registration
    end
```

Each confirm POST counts one attempt on the reveal row before the code is compared (`flash::claim_attempt`, one conditional `UPDATE`), 5 per minted code, correct or not; past that the page shows "too many attempts" until the code expires, 15 minutes after it was mailed. A correct code consumes the row (`flash::take_secret_reveal`), and only the request that removed it deletes the identity; a stale token returns the "code expired" error. The delete is the shared `identity::delete::delete_identity` (see [Identity deletion](#identity-deletion)) with `DeleteReason::Reclaim`: no sole-owner guard, and invites addressed to the email plus the email-matched references are kept for the person registering next.

### Org-scoped admin

The `?org=<slug>` query-string convention lets org owners reach the admin surface without the Forseti-wide allowlist. The admin surface is **hybrid**:

- Missing `?org=` → Forseti-tier (gated by `admin.allowed_emails` in `config.toml`).
- Present `?org=<slug>` → org-scoped (caller must be an Owner of that org). Non-Default orgs additionally require the Orgs feature on the active license; a `Locked` status renders the upsell page.

The gate runs via the `RequireAdminScoped` extractor (`src/extractors.rs:145`), which parses `?org=` directly from the request URI and delegates to `require_admin_with_scope` (`src/admin/mod.rs:141`). Forseti-tier-only handlers use `RequireAdmin` (no `?org=` parsing).

#### Coverage matrix

| Surface | `?org=` honoured | Scope predicate | Notes |
|---|---|---|---|
| `/admin/clients/*` | yes | `ensure_client_in_scope` (`src/admin/clients/scope.rs:34`) — joins Hydra client → `oauth_client_metadata.org_id` | Orphan rows (no metadata) default to Default and are invisible to org-scoped views. Create POST stamps the new client's `org_id` to the scoped org; Forseti-scope reads the admin's active-org cookie via `crate::orgs::active_org` and falls back to Default. |
| `/admin/identities/*`, `/admin/identity-picker` | no (Forseti-tier-only) | — | A Kratos identity is global; Forseti's membership table is a join on top of it. Scoping these routes meant an org owner could mint a recovery code for a co-member and take the whole account — see "Why identities and sessions aren't scoped" below. |
| `/admin/sessions/*` | no (Forseti-tier-only) | — | Sessions belong to those same global identities. |
| `/admin/webhooks/*` | yes | `webhook_row_in_scope` (`src/admin/webhooks.rs`) — joins outbox row → `oauth_client_metadata.org_id` of the row's `client_id` | Dead-letter list filtered server-side after the SELECT. `show_one` / `requeue` / `discard` all re-check. |
| `/admin/audit/{event_id}` | yes | direct compare against the row's `org_id` column | Untagged rows are invisible to org-scoped views; the tag and what is blanked are described under [Audit Log](#audit-log). |
| `/admin/audit` (list) | yes | filter pushed into SQL via `AuditFilter.org_id` | Each row's `org_id` matched at query time; `email=` is ignored. |
| `/admin/status` | no (Forseti-tier-only) | — | Cluster-wide health probe; no org dimension. |
| `/admin/trusted-issuers/*` | no (Forseti-tier-only) | | Native OAuth builds only. A trusted issuer's key can mint tokens through every client that holds the JWT bearer grant, across orgs. |
| `/admin/resources/*` | yes | `load_row_in_scope` (`src/admin/resources.rs:401`) — direct compare against the row's `org_id`; same "Not found" for missing and sibling-org rows | Org-scoped create is additionally gated on the resource host being a **verified domain** of the org (`orgs::domains::get_domain`, fail closed). List filters rows to the scope org; Forseti-tier picks the target org in the create form. |

#### 404-shape probe defence

Every scope predicate renders a 404-shape error ("not found in this organization") rather than a 403 ("forbidden") when the target ID exists but belongs to a sibling org. Reason: a 403 leaks the existence of a sibling-org resource to an org-scoped admin, who could URL-fish for client/identity/session/webhook IDs across the tenant boundary. The 404-shape policy makes cross-org enumeration indistinguishable from "doesn't exist."

New admin handlers MUST follow this policy. If you find yourself rendering a friendlier 403, you're leaking.

#### Why identities and sessions aren't scoped

Every other scoped surface owns rows that belong to an org: a client, a resource, a webhook, an audit event. An identity doesn't. Kratos holds one identity per person across the whole deployment, and org membership is a Forseti-side join — so a handler reached through `/admin/identities/*` acts on the person's entire account, not on their membership in the org named by `?org=`.

Scope them by `?org=` and "owner of my org" becomes control over any co-member's global account: `POST /admin/identities/{id}/recovery?org=<slug>` mints a Kratos recovery code and link for that member, redeemable into a live session and into Kratos' password-change window, across every org and every connected app. Disable, delete and the session-revoke routes reach just as far.

So both surfaces take `RequireAdmin` — allowlist plus AAL2, `?org=` ignored — and `/admin/sessions` pages with the next token `admin_list_all_sessions` returns. Org owners see their members at `/settings/organization/members`, which is a view of the membership rather than of the identity.

#### Scope threading

Org-scoped handlers MUST thread `?org=<slug>` through every redirect, link and form they emit, otherwise the user bounces to a Forseti-tier view and gets its 403. Helpers exist:

- `src/admin/mod.rs::with_org(url, scope)` for redirects and URLs built in a handler.
- `PageChrome::org_param(sep)` for templates: `sep` followed by `org=<slug>`, or an empty string without a scope. `AdminCtx::chrome` sets the slug. A GET form needs a hidden `org` input instead, since the browser drops the query of its action.
- `src/admin/mod.rs::render_scoped_error(state, scope, title, body)` for error pages, whose back link goes to the org's client list.

Links to Forseti-tier-only pages (most of the sidebar, identities in the audit log) carry no scope. `src/admin/org_scope_tests.rs` checks every link on the org-scoped pages; add a new page to its list.

#### Hydra clients per-org

Hydra's `oauth2_clients` table is unchanged — `org_id` lives Forseti-side in `oauth_client_metadata`. The list view fetches a page from Hydra, joins our metadata in memory, and post-filters. v1 shortcut: post-filtering after Hydra paginates can shrink a page below `CLIENTS_PAGE_SIZE`, so an org with sparse clients spread across Hydra's ordering may need multiple "Next page" clicks to reach all its rows. A Forseti-owned client mirror would lift this; not on the roadmap until list sizes warrant it.

CIMD-registered clients (the `/oauth2/authorize` shim) are always attributed to the Default org (`insert_or_get_cimd` stamps `orgs::DEFAULT_ORG_ID`); historical `source='dcr'` rows keep whatever org the retired DCR proxy stamped.

### Create org

`POST /settings/organizations/create` (`src/orgs/settings_page.rs::orgs_create`) is the first call site of the license gate end-to-end:

1. CSRF check.
2. `state.license.feature(Feature::Orgs)` — Locked → render upsell.
3. `state.license.status().license().limits.max_orgs.under(current)` — quota check; over-cap → render upsell.
4. Slug auto-derive via `slugify(name)` with `-2`, `-3`, ... suffixes when the slug is held, released by another org or reserved (`suggest_slug`, `src/orgs/db.rs:1623`). A submitted slug that is reserved, held or released answers `409`.
5. INSERT org + owner-role membership for the creator, then the check against `org_slug_tombstones`, in one transaction (`create_org_with_owner`).

### OIDC `org` / `orgs` / `groups` claims

`org_claims` (`src/oauth/consent.rs:1530`) reads what the three claims are built from, and `build_id_token_claims` (`src/oauth/consent.rs:2034`) folds it into the id_token for the granted scopes: `org` as one `{ id, slug, role, name }`, `orgs` as the membership list (capped at `crate::orgs::nav::ORGS_CLAIM_CAP` = 32), `groups` as team slugs (capped at 200).

`claim_org_scope` (`src/oauth/consent.rs:1499`) picks the orgs by client: the org in `oauth_client_metadata.claim_org` for an operator's client (`NULL` acts as Default), all of the user's orgs for `claim_org = '*'`, and the client's own org for every other `source`. The active-org cookie and `organization_id` count only for the last two (`active_claim_org`, `:1608`: pin, then cookie, then first membership). The table is in [organizations-internals.md § OIDC claim construction](organizations-internals.md#oidc-claim-construction).

```mermaid
flowchart TD
    A["finalize_consent: org, orgs or groups granted"] --> B{claim_org_scope}
    B -->|"lookup fails"| X["reject: temporarily_unavailable"]
    B -->|"admin client, one org or NULL"| C["Bound: org and groups from that org, needs a membership"]
    B -->|"admin client, claim_org = '*'"| D["AllOrgs: org from pin, cookie or first membership, groups as org-slug/team-slug"]
    B -->|"any other source"| E["OwnOrg: memberships cut to the client's org first"]
    C --> F["orgs: every membership"]
    D --> F
    E --> G["orgs: that one membership"]
```

### `organization_id=<id>` auth-request parameter

It also picks the branding of the sign-in, sign-up, recovery and verification pages: each resolves the login challenge in its flow's `return_to` (`auth::continuing_request`) and `auth::themed` applies the public branding of the org the request names, by id or slug. Without an authorization request `themed` uses the `forseti_brand_hint` cookie, which `/o/<slug>` sets for `/registration` and `/login?organization_id=` for `/login`.

Downstream apps that want to pin a specific org on a re-authentication include `organization_id=<id>` on `/oauth2/auth`. Hydra surfaces the full original URL verbatim on `oauth2_login_request.request_url`; `crate::oauth::login::parse_organization_id_param` (`src/oauth/login.rs`) extracts it.

When the user is a member of the named org, Forseti writes the active-org cookie before accepting the login challenge. When they're not a member, the param is silently ignored (per spec — no error UX), except that a joinable public org shows the join page first (see [organizations-internals.md § Join interstitial for the OAuth pin](organizations-internals.md#join-interstitial-for-the-oauth-pin)). It doesn't change the claims of a client bound to one org.

## POSIX resolver API (Linux integration)

The `/posix/v1/*` resolver serves passwd/group/authorized_keys data to
enrolled Linux hosts (NSS + sshd `AuthorizedKeysCommand`). It lives on the
**internal listener** (`[internal].bind`, default `127.0.0.1`) alongside the
Kratos audit webhook — never the public listener. No CSRF, no session
cookies; hosts authenticate with HTTP Basic.

```mermaid
sequenceDiagram
    participant Host as Enrolled host (NSS/sshd)
    participant Internal as Forseti internal :8081
    participant DB as posix::db (sqlite/pg)

    Host->>Internal: GET /posix/v1/passwd/name/{name}<br/>Authorization: Basic host_id:secret
    Internal->>Internal: RequirePosixHost: host_by_id + constant-time<br/>SHA-256 hash compare → 401 on mismatch
    Internal->>DB: account_by_username (enabled only)
    Internal->>DB: account_visible_on_host(host.org_id, account)
    alt host has scoped teams (host_allowed_groups)
        Internal->>DB: is_team_member_provisioned(org_id, team_id, identity_id)
    else whole-org host (no scoped teams)
        Internal->>DB: is_org_member_provisioned(org_id, identity_id)
    end
    DB-->>Internal: visible? (joins posix_accounts enabled=1)
    Internal-->>Host: 200 JSON / 404 / text-plain keys
```

Auth (`src/posix/host_auth.rs`, B1): `Authorization: Basic base64(host_id:secret)`.
The secret is compared against the stored SHA-256 hex hash
(`host_enrollments.secret_hash`) in constant time. Unknown host and bad
secret return the same 401 (no enumeration oracle). `last_seen_at` is touched
best-effort, throttled to once per 60s.

Routes (`src/posix/resolver.rs`):

```
GET /posix/v1/passwd                 enabled members of the host's org / teams
GET /posix/v1/passwd/name/{name}     one account by username
GET /posix/v1/passwd/uid/{uid}       one account by uid
GET /posix/v1/group                  the host org's teams (those with a gid)
GET /posix/v1/group/name/{name}      one team by name (or a user-private group)
GET /posix/v1/group/gid/{gid}        one team by gid (or a user-private group)
GET /posix/v1/authorized_keys/{name} text/plain, one key per line
```

A team's group name is its slug, or `team-<id>` when the slug is not a valid
POSIX name, is reserved (the `is_reserved_username` list, which includes
privileged host groups such as `wheel`, `sudo`, `docker`, `lxd`, `incus-admin`,
`libvirt`, `kvm`, `disk`, `shadow`, `staff`, `users`), or equals the username
of any POSIX account, disabled ones included (`allocate::group_name`, fed by
`db::usernames_among`). `group`, `group/gid` and `group/name`
(`team_by_posix_name_in_org`) all go through `group_name`, so a team with the
slug `wheel` is served as `team-<id>` and `group/name/wheel` does not resolve
to it, and `group/name/<username>` always resolves to that user's private
group, never to a team.

`group` returns every team with a gid and all of its members, without a row cap, because hosts take a user's supplementary groups from it (`db::teams_with_gid_in_org`, `db::usernames_by_team`). The daemon hands the list to the NSS module in one frame of at most 8 MiB (`MAX_FRAME` in `forseti-unix/proto/src/lib.rs`), which holds about 240,000 memberships at the longest usernames; past that the module gets no groups at all. `passwd` lists at most 500 accounts, or 500 per scoped team, and `group/gid` and `group/name` at most 500 members.

A host belongs to exactly one org (`host_enrollments.org_id`); its scope is the
set of that org's team uuids in `host_allowed_groups` (any-of-N). Membership is
resolved at request time by joining `posix_accounts(enabled = 1)` — there is no
mirror. Access-control policy:

- **Whole-org (no scoped teams)** — every account/group decision is "is this a
  provisioned, enabled member of the host's org?" (`is_org_member_provisioned`).
  `passwd` enumerates the org's provisioned members; there is **no enumerable
  org group** (`group` lists only the org's teams that have a gid), so a host
  can't dump an org roster via `getent group`.
- **Team-scoped** — restricted to provisioned members of the listed teams
  (`is_team_member_provisioned`), each team re-asserted to belong to the host's
  org (cross-org teams fail closed). `group`/`group/*` return those teams as
  Unix groups; a team of the org outside the host's set resolves as not found
  on `group/gid` and `group/name` (`team_in_scope`). `authorized_keys` serves
  keys only for visible members.
- **User-private groups** — `group/gid` and `group/name` also resolve an
  account's own primary (`kind='user'`) group as a single-member group, but only
  when that account is visible on the host (so `id`/`ls -l` show a name, not a
  bare number); these are never enumerated by `group`. On a team-scoped host a
  `group/name` that matches an out-of-scope team still serves the user-private
  group of that name.

`authorized_keys` resolves name → enabled account → `authorized_keys_for`,
**drops any key whose `expires_at` is non-null and `<= now`** (serve-time
expiry), and returns `text/plain` with one key per line. An empty body + 200
is the "no keys" answer sshd expects; passwd/group misses return 404 (the
daemon maps that to NSS `NOTFOUND`).

Rate limit: a single coarse per-IP bucket (`ClientIpKeyExtractor` over
`[internal]`, `[posix].resolver_rate_per_minute`, default 600/min, `0` mounts
none) via `rate_limit::single_window`, with a tiny empty-429 error handler.
It runs before host auth. Coarse because
hosts behind one NAT share the bucket — a host-keyed extractor is future
hardening (`rate_limit.rs` has no host-id extractor). On the host,
`forseti-unixd` limits cache misses per local peer uid before they reach this
bucket, and answers a `429` from the cache (see
[Host-side PAM module](#host-side-pam-module)).

## POSIX device-auth login (RFC 8628)

Interactive login (`ssh` with a password, a TTY/console login, `sudo`
re-auth) for a Forseti-backed account runs over the OAuth 2.0 Device
Authorization Grant. The host's PAM module starts a device flow for a *named*
account, a human approves it in the browser, and Forseti **binds** the
approving identity to that named account before ever telling the host
`approved`. This is the security heart of the feature: the resolver only
hands out the *shape* of an account; this path decides whether a login
actually happens.

Two surfaces are involved. The daemon-facing `/posix/v1/device/*` endpoints
live on the **internal listener** alongside the resolver (gated by
`RequirePosixHost` Basic auth, no session/CSRF). The browser-facing
verification screen lives on the **public listener** as `/oauth/device`.

```mermaid
sequenceDiagram
    participant PAM as pam_forseti.so (host)
    participant Daemon as forseti-unixd (host)
    participant Internal as Forseti internal :8081
    participant Hydra
    participant Browser as Human's browser
    participant Public as Forseti public

    PAM->>Daemon: AuthInitiate{username} (local socket)
    Daemon->>Internal: POST /posix/v1/device/init {username}<br/>Basic host_id:secret
    Internal->>Internal: account enabled + visible-on-host?<br/>(deny/unknown both → 404)
    Internal->>Hydra: device_authorization (forseti-linux-pam, openid)
    Hydra-->>Internal: device_code, user_code, verification_uri, interval, expires_in
    Internal->>Internal: persist device_sessions row (unique codes)
    Internal-->>Daemon: user_code + verification_uri<br/>(verification_uri_complete suppressed if force_mfa)
    Daemon-->>PAM: show "go to <uri>, enter <user_code>"

    Browser->>Public: GET /oauth/device?user_code=…&device_challenge=…
    Public->>Public: look up session by user_code → show<br/>"did YOU start login as <user> on <host>?"
    Browser->>Public: POST /oauth/device (confirm + _csrf)
    Public->>Hydra: accept_user_code_request → login + consent leg (Kratos)
    Hydra-->>Browser: redirect through consent

    loop poll (interval, capped by device_poll_cap_secs)
        Daemon->>Internal: POST /posix/v1/device/poll {device_code}<br/>Basic host_id:secret
        Internal->>Hydra: poll_device_token
        alt token issued
            Hydra-->>Internal: id_token + access_token
            Internal->>Internal: verify id_token (iss/aud/azp/exp/iat)
            Internal->>Internal: THE BINDING (evaluate_binding) — LIVE
            Internal-->>Daemon: approved / denied{reason}
        else still pending / slow_down
            Hydra-->>Internal: pending
            Internal-->>Daemon: pending{interval}
        end
    end
    Daemon-->>PAM: approved → PAM_SUCCESS / denied → fail
```

### Daemon-facing endpoints

Router in `src/posix/device.rs` (`/posix/v1/device/init`, `/posix/v1/device/poll`),
both gated by `RequirePosixHost` and mounted on the internal listener.
`device/init` and `device/poll` each carry their own per-IP rate bucket
(60/min); a daemon polls about 12/min, so more than about five hosts behind
one NAT exhaust the poll bucket. The real backoff is Forseti owning the
`interval` it returns.

- **`device_init`** (`src/posix/device.rs:133`) — resolves the named account,
  requires it `enabled` AND visible on the host (`scope::account_visible_on_host`);
  a denied or unknown account collapses to the same `404` so the host can't
  probe which. Drives Hydra's device-authorization endpoint as the confidential
  `forseti-linux-pam` client, persists a `device_sessions` row keyed by the
  unique `device_code`/`user_code`, and returns the codes. For `force_mfa`
  hosts it **omits `verification_uri_complete`** (`device.rs:219`) so the human
  must type the code — defeating one-click `verification_uri_complete`
  phishing.
- **`device_poll`** (`src/posix/device.rs:240`) — loads the session (must
  belong to *this* host, else `404`), returns a settled state without
  re-polling Hydra for already-terminal sessions (single-use), expires past
  `expires_at`, otherwise polls Hydra's token endpoint. On a `slow_down`
  Forseti hands the daemon a longer `interval` so it owns the backoff. On a
  token it runs the binding.
- **`handle_token`** (`src/posix/device.rs:328`) — validates the id_token
  (`OAuthBackend::verify_id_token`; issuer from `[posix].hydra_issuer` ?? the backend issuer on the Hydra build, the backend issuer (`[self].url`) on the built-in OAuth build,
  audience pinned to `pam_client_id`, `iat` within `id_token_iat_window_secs`; on the Hydra build `verify_id_token_with_jwks` in `src/ory/hydra.rs` accepts RS256/384/512, PS256/384/512 and ES384 with a JWK of matching type, and refuses ES256 and EdDSA),
  resolves the approver's account by the token `sub`, runs the pure
  `evaluate_binding`, then **atomically** approves (the `WHERE status='pending'`
  guard means a replay after approval never re-approves).

If `[posix].pam_client_secret` is unset/empty, both `device_init`
(`device.rs:166`) and `device_poll` (`device.rs:278`) hard-fail with `500` and
**make no Hydra call** — `require_client_secret` (`device.rs:92`) treats a
blank secret as a misconfiguration rather than sending Hydra a blank
`client_secret_basic` password.

### THE BINDING (`evaluate_binding`, `src/posix/device.rs:495`)

A pure, unit-tested function — no DB, no network. The DB/scope/token I/O is
done in `handle_token`; this is just the rule. The init-time checks are
necessary but never sufficient, so the binding is re-run **live** at the poll
that observes the token (host scope and account state can change between init
and approval). Every clause is required, in order:

1. **Named-target match** — `account.username == requested_username`. The
   approver must *be* the account the host named. (The approver is resolved
   from the token `sub`; if a different identity approved, this fails.)
2. **Account enabled** — `account.enabled`.
3. **Live host scope** — `account_visible_on_host` re-checked at poll time, not
   trusted from init.
4. **`force_mfa` only** — `acr == "aal2"`, `amr` contains a pinned second
   factor from the `SECOND_FACTOR_AMR` allowlist (`totp`, `webauthn`,
   `lookup_secret`, `webauthn_v2`, `totp_v2` — `pwd` is deliberately absent),
   and `auth_time` is within `mfa_auth_time_window_secs` (default 300s) of now.
   A stale or missing `auth_time` denies.

Any failure returns a coarse, non-sensitive `reason` tag (`binding`,
`mfa_required`, `token_invalid`, `no_account`) — never a code or token — and
the session is denied. Codes and tokens are never logged.

### Browser verification leg

`src/oauth/device_verify.rs`. The human reaches `/oauth/device` with
`?user_code=…`; on the Hydra build Hydra's `verification_uri` redirects there
and adds `device_challenge=…`. The page serves every device client, not only
the PAM one.

- **`device_verify`** GET (`device_verify.rs:94`) — correlates by `user_code`
  against Forseti's *own* `device_sessions` row (the device-authz request
  carries no Hydra context, and there's no get-device-request admin API). For
  a PAM code it renders `templates/oauth/device_verify.html` with the primary,
  unmissable question: "did **you** start this login as `<username>` on
  `<hostname>`?" — host-bound consent is the RFC 8628 §5.4 phishing
  mitigation. A signed-in non-target gets the cancel form instead. Any other
  non-empty `user_code` gets a confirm form that POSTs `_csrf`,
  `device_challenge` and the code; no code gets the code-entry form, which
  GETs back here. Both are titled "Connect a device" and name the device,
  not a terminal. The GET changes nothing, and a code over 32 bytes ends on
  the device error page.
- **`device_verify_submit`** POST (`device_verify.rs:150`) — CSRF-checked and
  session-gated. It refuses an empty or over-long code and, on the Hydra
  build, an empty `device_challenge` without calling Hydra. A code
  `load_target` finds must be approved by its named target
  (`approver_is_target`). A code it doesn't find goes to the backend only when
  no `device_sessions` row holds it in any status
  (`posix::db::user_code_has_device_session`, `src/posix/db.rs:1353`; byte for
  byte on the Hydra build, which matches user codes byte for byte, and
  normalised on the built-in build); a lookup error refuses. On the built-in
  build that keeps a settled PAM session and a case variant of a PAM code off
  the generic path. On the Hydra build `load_target` finds a PAM session in
  any status, and Hydra refuses a case variant.
  Then the backend accepts the code (`accept_user_code_request`; on the
  built-in build `accept_user_code_in_browser`, which also binds the flow to
  this browser) and the login + consent leg follows. Consent
  **never auto-skips** for a device flow (guard in `consent.rs`), offers no
  account switch, and for a client other than the PAM one says a device is
  being authorized. Wrong and
  expired codes, and codes already settled, all end on the same
  `DeviceDoneTemplate::error` page. GET, POST and `/oauth/device/cancel`
  share the per-IP limit on `/oauth/device` (`device_router`,
  `src/oauth/mod.rs`).
- **`device_done`** GET (`device_verify.rs:281`) — renders only:
  `?error=1` is the error form, `?cancelled=1` the cancelled form, neither
  the approved one. The built-in build sends a denial at the device consent
  screen to the cancelled form. On the Hydra build the denial goes back to
  Hydra's `/oauth2/device/verify`, which answers with its own error and
  leaves the device code pending (the device keeps getting
  `authorization_pending` until the code expires), so no Forseti page sees
  it.

On the built-in OAuth build the same handlers run against `NativeOAuth`:
`device_init` and `device_poll` call the device functions in process,
`accept_user_code_in_browser` starts the flow described under
[Built-in OAuth build](#built-in-oauth-build), and the lookup by user code
(`posix::db::device_session_by_user_code`, `src/posix/db.rs:1383`)
normalises the typed code and matches only a pending, unexpired session
whose device code owns that user code. A code stays confirmable until its
device row is approved or denied, so the named target can confirm a PAM code
again after abandoning a confirmation; `device_poll` still answers from the
POSIX row once that row is settled. A bare visit to `/oauth/device`
completes there; on the Hydra build Hydra refuses a code without the
`device_challenge` its `verification_uri` hands out.

### Hydra confidential-client bridge

`src/oauth/device.rs` owns the `forseti-linux-pam` confidential client model
(device-code grant, `openid` scope, `client_secret_basic`, `skip_consent =
false`). `ensure_pam_client` (`device.rs:104`) is create-if-absent and
idempotent — it **never overwrites** an existing client — and is driven only
by the `forseti posix-init-client` CLI verb (`src/main.rs:97`). It sends
`[posix].pam_client_secret` when set; otherwise it sends no secret, the backend
generates one, and the verb reveals it exactly once. On the built-in OAuth
build it creates the client in `oauth_clients` through the same trait call,
where the generated secret is stored as SHA-256 and a configured one as
Argon2id.

### Host-side PAM module

`forseti-unix/pam/src/core.rs` + `forseti-unix/pam/src/lib.rs:88`. The `auth`
phase (`sm_authenticate`) fast-fails to `PAM_IGNORE` when there's no usable
TTY (never starts a device flow for a non-interactive caller), then runs
`run_device_auth` over the conversation function and the local daemon socket —
showing the code and polling for approval with a cancel point. The separate
`account` phase (`acct_mgmt`) queries the daemon's `AccountAllowed`; on a
daemon outage it **fails closed** (`PAM_AUTHINFO_UNAVAIL`). See
`infra/guix/README-linux-auth.md` for the PAM control-map.

Both phases first look the user up by name in `/etc/passwd`, read as bytes from the file (`is_local_name` in `core.rs`), and return `PAM_IGNORE` for a local name without asking the daemon, so an outage can't lock out local admins. A file that can't be read counts as "not local". `sm_setcred` does the same lookup: an SSH key login skips `sm_authenticate`, and a success there would stop the stack before modules such as `pam_group` set their credentials. Every other name gets `PAM_SUCCESS`.

A call to the daemon waits 10 s in the `auth` phase, above the daemon's `device_timeout_secs` (default 8), and 5 s in the `account` phase, above its `request_timeout_secs` (default 3); raising either daemon timeout past the module's turns a slow server into a daemon outage. The 90 s poll clock (`MAX_POLL_WALL_CLOCK`) starts before `AuthBegin`, and polling stops when less than the poll interval plus 10 s is left, so the `auth` phase ends within 90 s and the `account` check within 95 s, under sshd's `LoginGraceTime` of 120 s. That leaves out a user who sits at the Enter prompt, which only sshd's own limit ends.

The daemon serves no central data for a name present in the host's
`/etc/passwd` (`LocalAccounts`, `forseti-unix/daemon/src/local_accounts.rs`;
`refuse_name` and `strip_local`, `server.rs:262` and `server.rs:218`): passwd
lookups by name or uid come back empty, enumeration and group member lists
drop the name, `SshKeys` returns no keys, `AuthBegin` and `AccountAllowed`
answer `Unknown`, `AuthPoll` answers `Denied`, and `OfflineAuthStep` answers
`no_cred`. `PasswdByName`, `SshKeys` and the PAM requests for a local name
never reach the server. A central passwd entry with a local uid is dropped from
single lookups and enumeration too. The file is read directly,
never through NSS, and re-parsed when its inode, size or mtime changes. While
it can't be read or holds no entries, keys and logins are refused for every
name and NSS answers go out unfiltered.

`/etc/group` is read the same way (`LocalGroups`, `strip_local_groups` in
`server.rs`). After `lookup`, so fresh, cached and stale rows alike, the daemon
drops a group whose name or gid is local, from single lookups and from
enumeration, and drops a passwd entry whose primary gid is local. While the
file can't be read or holds no entries, no central group is served.

The NSS module (`forseti-unix/nss/src/lib.rs`) answers `initgroups` itself: it fetches `GroupAll` and keeps the groups that list the user. glibc's fallback walks `getgrent`, whose cursor all threads of nscd share.

`lookup` waits for the server as long as `request_timeout_secs` allows, except when the cache holds an entry younger than `offline_max_lifetime_secs`: then it answers from that entry after 1.5 s (`STALE_ANSWER_AFTER`), below the NSS client's 2 s timeout, while the request runs on and still refreshes the cache. A cache row with a timestamp in the future counts as expired; only `account_allowed` reads rows regardless of age.

The daemon keys its socket limits on the peer uid from `SO_PEERCRED`
(`accept_loop`, `Limits`, `MissLimiter`, `dispatch_from` in `server.rs`).
Uid 0 and the daemon's own uid are privileged; every other uid, and a peer
whose credentials can't be read, is not. `PamRequest`s are answered for uid 0
only, `SshKeys` for both privileged uids (anyone else gets an empty list, so
`AuthorizedKeysCommandUser` must be root or the daemon's user). Connections
are accepted first and then admitted: 128 in total, 16 per unprivileged uid,
96 for unprivileged uids together; a refused connection is closed at once.
Each frame read and each response write times out after 10 s. NSS lookups
from an unprivileged uid that miss the cache count against 120 per uid per
fixed 60 s window; past it the daemon serves the entry if it is younger than
`offline_max_lifetime_secs`, else the empty answer, with no upstream call and
no negative-cache write. The same stale entry answers an upstream `429`;
a `401`, `403` or `404` within 1.5 s serves nothing stale. Both limits apply to the uid that
connects to the socket: lookups a root process makes on a user's behalf
(nscd on the shipped Guix service, setuid-root `sudo` or `su` resolving a
name) arrive as uid 0 and are exempt.

### Audit

`POSIX_DEVICE_AUTH_INITIATED` at init, `POSIX_DEVICE_AUTH_APPROVED` on a bound
approval, `POSIX_DEVICE_AUTH_DENIED` (severity WARNING, with the coarse
`reason`) on every denial. Metadata carries `host_id` + `username` only —
never codes or tokens.

## POSIX offline auth (passphrase, server-unreachable)

When an enrolled host's daemon is **up but cannot reach Forseti** (laptop on a
plane, datacenter partition, Forseti maintenance), the device-auth flow above
can't run — there's nobody to drive the Hydra device grant. Offline auth lets
the host authenticate a user at the terminal against a **dedicated offline
passphrase** the user set earlier while online, verified locally by the daemon.
It is a deliberately weaker, opt-in fallback: online device-auth is always
preferred and always wins.

The honest trade-off is stated up front: the host stores its HMAC pepper in a
`0600` file, so a stolen host disk **or** a stolen server DB permits an offline
brute-force *bounded by the Argon2id work factor × passphrase entropy* — hence
the ≥8-char floor. M3b (TPM sealing) will move the pepper into a TPM so the
verifier is uncheckable off the host; that's the planned hardening. The
host-side lockout below defends **live terminal guessing only**, not disk theft.

### Non-goals (read these first)

- **Daemon-down is NOT offline-eligible.** Offline auth triggers only on
  *server-unreachable* with the **daemon still up** (`InitOutcome::Unavailable`,
  `forseti-unix/daemon/src/server.rs:275`). The PAM daemon-unreachable case
  (`None`) is untouched — it stays M4 fail-closed for NSS-only users.
- **`force_mfa` hosts refuse offline entirely.** The `offline_verifiers`
  endpoint returns an **empty set** for a `force_mfa` host, so it provisions
  zero offline credentials and always requires the network — closing the
  AAL2-downgrade where going offline would skip the second factor.
- **Server-reached-denied never falls back.** The daemon distinguishes
  `Unavailable` (transport error, undecodable `200`, or any `device/init`
  status other than `200`/`401`/`403`/`404`/`429`) from `Unknown` (`404`),
  `Refused` (`401`/`403`) and `RateLimited` (`429`), which are real server
  answers; only `Unavailable` offers offline. A `429` answers
  `Denied{reason: "rate_limited"}`, so the offline prompt can't bypass the
  server's rate limit. A refusal (`401`/`403`: the server does not accept this
  host's credentials, for example a revoked host) answers
  `Denied{reason: "refused"}`, and `AccountAllowed` answers `Unknown` without
  reading the cache. The keystore is not cleared on a refusal, so a later real
  outage still offers offline. A reached-but-denied login stays denied.
- **The server is upgraded before the hosts.** Host auth answers a database
  error with `503` (`RequirePosixHost`, `src/posix/host_auth.rs`), so a
  database outage stays an outage; an older server answers it with `401`, which
  a daemon of this version reads as a refusal.

```mermaid
sequenceDiagram
    participant User as User's browser
    participant Public as Forseti public
    participant Internal as Forseti internal :8081
    participant Poller as forseti-unixd poller (host)
    participant Keystore as 0600 keystore (host)
    participant PAM as pam_forseti.so (host)
    participant Daemon as forseti-unixd (host)

    Note over User,Public: While online
    User->>Public: POST /settings/offline-access {passphrase}
    Public->>Public: mint_verifier → Argon2id PHC (≥8 chars)
    Public->>Internal: store offline_secrets row (verifier only)

    Note over Poller,Keystore: Periodically (offline_poll_secs)
    Poller->>Internal: GET /posix/v1/offline_verifiers<br/>Basic host_id:secret
    Internal->>Internal: enabled + scoped + NON-force_mfa users<br/>(force_mfa host → empty set)
    Internal-->>Poller: {username, verifier, ttl_secs, algo_version}[]
    Poller->>Keystore: wholesale-replace: re-pepper HMAC(pepper, Argon2id_raw)<br/>stamp ttl_expires_at; drop absent users

    Note over PAM,Daemon: Later, server unreachable
    PAM->>Daemon: AuthInitiate{username} (local socket)
    Daemon->>Internal: device/init → transport error
    Daemon->>Daemon: InitOutcome::Unavailable + usable cred?
    Daemon-->>PAM: OfflineAvailable
    PAM->>PAM: prompt "Offline passphrase:" (ECHO_OFF)
    PAM->>Daemon: OfflineAuthStep{username, secret}
    Daemon->>Daemon: evaluate_offline_gate (TTL / max-life / rollback / lockout / algo)
    Daemon->>Daemon: verify_offline = ct_eq(verify_tag, HMAC(pepper, Argon2id(secret)))
    Daemon-->>PAM: OfflineSuccess / OfflineDenied{reason}
    PAM-->>PAM: account phase answered from M1 cache last-known state<br/>(429: only within offline_max_lifetime_secs; 401/403: no cache)
    Daemon->>Daemon: enqueue audit event (flushed on reconnect)
```

### Setting the passphrase (server, online)

`/settings/offline-access` (`src/settings/offline_access.rs`) — a Forseti-owned
POST surface modeled on `settings_profile_extended_save`, **not** a Kratos flow.
`RequireSession` + `Csrf` + `verify_csrf_or_forbid`; GET renders, POST sets
(`settings_offline_access_save:110`), POST clears
(`settings_offline_access_clear:202`). All three run `privileged_gate`
(`offline_access.rs:30`), which uses a Kratos settings flow only as a
privileged-session probe, the same way account deletion does
(`fetch_settings_subpage`, `src/settings/mod.rs:431`): the user must have
signed in within the last 15 minutes, at AAL2 when Kratos asks for it, or
gets bounced to `/login` first. Gating the GET too means the bounce happens
before a passphrase is typed. The page carries the flow id into both form
actions (`?flow=<id>`), so the POST re-runs the same check against the same
flow. Only the save POST is rate-limited (`[posix].offline_saves_per_hour`
per client, `offline_access_router`, `src/settings/mod.rs:97`), since it is
the one that hashes. The passphrase is never echoed, never put
in a redirect, never logged, never written to audit metadata — only the
Argon2id verifier is stored. The page 404s when `[posix].offline_auth_enabled`
is off. `mint_verifier` (`src/posix/offline.rs:44`) rejects anything under
`OFFLINE_MIN_LEN` (8) and produces `$argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash>`
with a fresh random salt per call.

### Provisioning (host pull, wholesale-replace)

`GET /posix/v1/offline_verifiers` (`src/posix/resolver.rs:409`, `RequirePosixHost`)
returns the *complete current* set of `{username, verifier, ttl_secs,
algo_version}` for the users enabled and scoped on this host. `force_mfa` (or
`offline_auth_enabled = false`) short-circuits to an empty list before any DB
work (`resolver.rs:410`). Unlike `passwd_all`, an **unscoped** host does get the
offline set — it can already resolve and authenticate those users online.

The host poller (`forseti-unix/daemon/src/provision.rs`) runs on a
`offline_poll_secs` tokio interval: it pulls the set and **wholesale-replaces**
its keystore (`Keystore::replace_all`, `forseti-unix/daemon/src/offline.rs:417`)
— inserting/refreshing present users, deleting absent ones. Withdrawal
(disable, de-scope, `force_mfa`-flip, passphrase-clear) is therefore just
absence from the next pull; no tombstones. Each cred is re-peppered with a
host-local HMAC key generated once and kept in the same `forseti-unixd`-owned
`0600` keystore (`get_or_create_pepper:316`) — the bare server verifier is never
stored; only `verify_tag = HMAC(pepper, Argon2id_raw(verifier))`. A new row's
`last_online_auth` is the pull time (the server ships a verifier only after a
device login on this host); a refresh keeps the existing value, so only a
withdrawn-then-reshipped cred starts over. The poller
also drains the local audit queue to `POST /posix/v1/offline_audit`
(`resolver.rs:479`), up to 256 events per tick, and deletes the sent rows on
any `2xx`; a failed insert answers `503`, so the host keeps the batch for the
next tick. Each failed try writes its batch to the `audit_fallback` log again, so an import from that log can duplicate events that land later. Each event is `forseti_unix_proto::offline_audit::OfflineAuditEvent`
(`username`, `result` = `success` | `denied`, `reason`, `occurred_at` in Unix
seconds); both sides use that struct. The queue keeps at most 10,000 rows
(`AUDIT_QUEUE_MAX`); an enqueue past that deletes the oldest under the same
lock and logs one warning.

### Offline login (host, server-unreachable)

`auth_begin` (`forseti-unix/daemon/src/server.rs:260`): on
`InitOutcome::Unavailable`, if a cred exists within both its TTL and the
max-lifetime cap (`has_usable_cred`, `offline.rs:455`) it returns
`OfflineAvailable`; otherwise it stays `PAM_AUTHINFO_UNAVAIL`. `Unknown` (`404`),
`Refused` (`401`/`403`, answered as `Denied{reason: "refused"}`) and
`RateLimited` (`429`, answered as `Denied{reason: "rate_limited"}`) are real
server answers and never offer offline.

`pam_forseti.so` (`forseti-unix/pam/src/core.rs:236`, `run_offline_auth`): after
`run_device_auth` returns `PAM_AUTHINFO_UNAVAIL` *and* the daemon signalled
`OfflineAvailable`, it prompts `PAM_PROMPT_ECHO_OFF` "Offline passphrase:" and
sends `OfflineAuthStep{username, secret}`. The daemon
(`offline_auth_step:215`) runs the pure precondition gate
`evaluate_offline_gate` (`offline.rs:108` — refuse reasons `Expired`,
`ClockRollback`, `LockedOut`, `MaxLifetime`, `UnknownAlgo`), then the
KDF+HMAC `verify_offline` (`offline.rs:234`) constant-time-compared against the
stored tag. Wrong passphrase → `OfflineDenied{reason: "bad_passphrase"}` →
"Incorrect offline passphrase", incrementing a per-user lockout with exponential
backoff (`bump_lockout:551`, hard cap `offline_lockout_max`). A success resets
the lockout. The separate `account` phase is answered from the **M1 cache's**
last-known passwd entry (`account_allowed:384`): a user present in the cache was
last-seen enabled+visible, so the account phase clears offline; absent → Unknown
(fail-safe).

### Revocation & expiry

Three independent bounds, all stated honestly:

- **TTL** — each provisioned cred carries `ttl_expires_at = synced_at +
  offline_ttl_hours` (default 24). The gate refuses an expired cred. On a
  fully-partitioned host the worst-case disable-to-revocation latency is ≈
  `offline_ttl_hours`.
- **Max lifetime** — the host also refuses any cred once
  `offline_max_lifetime_secs` (default 168h) has passed since the user's **last
  approved device login on this host** (`last_online_auth`, stamped only in
  `auth_poll` on `approved`, `server.rs:350`), and stops offering the offline
  prompt. A pull does not restamp an existing row and an offline login never
  restamps, so neither TTL refreshes nor offline use extend it; a user who
  only logs in with SSH keys needs a device login within the window to keep the
  passphrase usable.
- **Server purge** — deleting an identity purges its `offline_secrets` row via
  the reconcile sweep (`src/posix/mod.rs`); clearing the passphrase in the
  dashboard withdraws it on the next poll.

A wallclock rollback (`now < synced_at`) is refused (`ClockRollback`); TTL also
bounds a forward jump.

### Audit

`posix.offline.secret_set` / `secret_cleared` at the dashboard
(`offline_access.rs`); `posix.offline.auth_succeeded` / `auth_failed` ingested
from the host's queued events via `/posix/v1/offline_audit` and written with
only `host_id` + `username` + a coarse `reason` + `occurred_at` (RFC 3339
via `db::rfc3339`, empty when the event has none). The `SafeMetadata`
deny-list blocks `passphrase`, `verifier`, `pepper`, and `verify_tag` regardless.
A batch over 256 events is a `413`. Each event is decoded on its own: the
`ok`/`deny` results and numeric `occurred_at` that older daemons queued are
accepted, a text `occurred_at` is stored empty, and a malformed event is
skipped (one warning per batch with the count) without failing the batch.
`accepted` counts the rows written.

## Identity deletion

One function, `identity::delete::delete_identity` (`src/identity/delete.rs`), deletes an identity for every entry point. It takes a `DeleteEnv` (db, ory, webhook signing key, self url, issuer; `DeleteEnv::from_state` in the server, built from config in the CLIs) and a `DeleteRequest` (identity id, `DeleteReason`, `DeleteActor`, `force`, optional `AuditCtx`, extra audit metadata) and returns a `DeletionReport` or a `DeleteError`.

| Entry point | Reason | Actor | Sole-owner guard | Email-matched rows |
| --- | --- | --- | --- | --- |
| `POST /settings/account/delete` | `SelfService` | `User` | yes | removed |
| `POST /admin/identities/{id}/delete` | `Admin` | `Admin` | yes | removed |
| `forseti delete-identity <id>` | `Cli` | `System { source: "delete-identity" }` | yes, `--force` bypasses | removed |
| `POST /claim-email/confirm` | `Reclaim` | `User` (the deleted identity, with the claimed email) | no | kept |
| `forseti unverified-prune` | `Prune` | `System { source: "unverified-prune" }` | yes, a refusal counts as failed | kept |

The `POST` entry points run under `web::detached_writes` (`src/web.rs`), the outermost layer of the CSRF routes in `app::public_router`, so a client disconnect or the 30 s request timeout doesn't cut the sequence. `web::detached` does the same for the `GET` routes that write: the native provider callback and link, the resource-claim callback, `/oauth/consent` (its auto-grant accepts the challenge and then records the grant) and the `/sso/*` routes. Both read the body first and answer one over 2 MiB with a `413` and a line of text.

The internal listener has no such layer, because it would read a body before the caller's credential is checked. Its handlers call `web::run_detached` themselves: `kratos_webhook::receive` for the audit insert and the revokes after a password change, once the token and the payload are checked, and `device_init` and `device_poll` (`src/posix/device.rs`) for everything after the host credential and the body. `/posix/v1/offline_audit` writes its batch in one insert and stops with its caller.

Order: the sole-owner guard (`orgs::db::orgs_where_sole_owner_with_other_members`); the reads (`notified_clients`: the clients with an `account_deletion_url` out of the live consents and `app_authorizations`; the identity with its verified addresses); for `Prune` a verified address refuses here (`DeleteError::Verified`, skipped by the prune and not counted as failed); the outbox rows as PENDING; end the subject's OP sessions (`end_op_sessions_before_deletion`, grants kept, so a retry still finds the apps to notify; a failure aborts the rows and stops here unless `force`); `admin_delete_identity` (the point of no return); confirm the outbox; revoke the subject's login sessions a second time and then its consents, which covers a sign-in or grant made since the first revoke; then best-effort removal of the rows the Kratos cascade never reaches (`orgs::db::remove_member_everywhere`, `posix::db::delete_account_rows`, `profiles::delete_for_identity`, `settings::oidc_links_db::delete_for_identity`, `oauth::op_sessions::forget_subject`, `oauth::app_authorizations::forget_subject`, `orgs::db::delete_invites_for_emails`) and `identity::pseudonymise::null_references`, which deletes the pending invites the identity sent and sets `created_by`/`added_by`/`invited_by`/`accepted_by`/`verified_by` columns pointing at the identity (by id, and by verified email where the column holds an email) to NULL; one audit row at critical severity. A step failing after the Kratos delete is reported in `DeletionReport.orphans` and the audit metadata, not returned as an error. Errors before the Kratos delete (`DeleteError::Verified`, `SoleOwner`, `Guard`, `Collect`, `Outbox`, `OpSessions`) leave the identity intact.

`profiles::delete_for_identity` deletes the profile row and, with `Handles::Keep`, moves the live handle and the earlier ones in `member_username_history` to an empty `identity_id`: `set_username` refuses them for everyone, and nothing links them to the deleted identity. `Handles::Free` deletes the history instead. It applies only to `Reclaim` and `Prune`, and only when `never_verified` holds: every address is unverified and none is more than 5 seconds younger than the identity, because Kratos replaces a changed address with a new unverified row, so a younger one may stand for an address that was verified. A missing timestamp or address counts as possibly verified.

When `admin_delete_identity` fails, `admin_get_identity_optional` is asked once. No identity counts as deleted and the sequence carries on, so deleting an id that doesn't exist removes what still names that id, on every entry point; its addresses are unknown then, so invites to them and references matched by email stay. Only Kratos's own 404 (a JSON body with `error.code` 404, `find_identity` in `src/ory/kratos.rs`) counts as no identity. An identity that is still there aborts the outbox rows and returns `DeleteError::Kratos`. When the lookup fails too, `DeleteError::Kratos` is returned and the rows stay PENDING for `reconcile_pending`; a failed critical audit row and a log line naming `forseti delete-identity <id> --yes` record it, and the grants and local rows stay until the deletion is run again.

`forseti delete-identity <id> [--yes] [--force]` (`src/identity/mod.rs::delete_identity_cli`, dispatched from `src/lib.rs::run_cli`): without `--yes` on a terminal it looks the identity up with `admin_get_identity_full_optional`, prints the verified email and requires the id or that email typed back; off a terminal without `--yes` it exits 2. `--force` passes the sole-owner guard and prints `left without an owner: <name>` per organization (`DeletionReport.orgs_left_without_owner`). With `--yes` an id without an identity counts as deleted: exit 0 and an audit row. It prints `removed: ...` (`Removed::summary`) and `left as orphans: ...`; exit 0 on success, 1 on refusal or failure.

## Unverified-account reaper

`forseti unverified-prune` (`src/identity/mod.rs::prune_unverified_cli`) walks Kratos's identity list and deletes anyone whose verifiable addresses are non-empty and all unverified, when the newer of the identity's and each address's `created_at` is before `now - identity.unverified_ttl_days` (default 7; an address with a missing or unparseable `created_at` counts as the identity's; `should_prune`). Each hit goes through `delete_identity` with `DeleteReason::Prune` (see [Identity deletion](#identity-deletion)); the run reports the identities whose best-effort steps left rows behind.

CLI dispatch lives in `src/lib.rs::run_cli` next to `audit-prune`:

```
forseti unverified-prune
```

Strongly recommended as a cron (see `docs/operator-guide.md`). The reaper is one half of the unverified-email-squatting mitigation; the claim-email + invite-verified-only paths are the other halves.
