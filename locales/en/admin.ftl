# Admin banner (admin_shell.html)
admin-banner-label = ADMIN
admin-banner-body = You're on a privileged surface. Actions here are audit-logged.

# Admin nav sidebar heading (admin_nav.html)
admin-nav-heading = Admin
admin-nav-subtitle = Operator tools

# Admin nav section headers
admin-nav-section-system = System
admin-nav-section-access = Access
admin-nav-section-linux = Linux

# Admin nav item labels
admin-nav-status = Status
admin-nav-configuration = Configuration
admin-nav-audit = Audit
admin-nav-webhooks = Webhooks
admin-nav-license = License
admin-nav-identities = Identities
admin-nav-sessions = Sessions
admin-nav-clients = OAuth2 clients
admin-nav-resources = Resources
admin-nav-trusted-issuers = Trusted issuers
admin-nav-saml = SAML SSO
admin-nav-hosts = Hosts
admin-nav-accounts = Accounts

# Identities list (identities_list.html)
admin-identities-page-title = Identities
admin-identities-subtitle = Kratos-managed identities and their state.
admin-identities-search-placeholder = Search by ID or email
admin-identities-search-button = Search
admin-identities-col-email = Email
admin-identities-col-state = State
admin-identities-col-created = Created
admin-identities-empty = No identities found.
admin-identities-prev = Back to start
admin-identities-next = Next page

# Identity detail (identity_show.html)
admin-identity-status-active = active
admin-identity-recovery-code-heading = Recovery code (shown once)
admin-identity-recovery-link-heading = Recovery link
admin-identity-recovery-note = Share this with the user over a trusted channel. It won't be shown again.
admin-identity-section-actions = Actions
admin-identity-action-generate-recovery = Generate recovery code
admin-identity-action-disable = Disable
admin-identity-action-enable = Enable
admin-identity-action-delete = Delete
admin-identity-action-reset-second-factors = Reset 2FA
dialog-reset-second-factors-failed-title = 2FA reset failed
dialog-reset-second-factors-body-native = This removes the identity's authenticator app, security keys and recovery codes. Passkeys stay, and so do browser sessions that passed a second factor; the others are signed out. The user signs in without a second factor until they set up 2FA again.
dialog-reset-second-factors-body-kratos = This removes the identity's authenticator app, security keys and recovery codes. Passkeys stay. All of the identity's browser sessions are signed out. The user signs in without a second factor until they set up 2FA again.
admin-identity-action-remove-password = Remove password
dialog-remove-password-failed-title = Password removal failed
dialog-remove-password-body-native = This removes the identity's password. Every browser session of the identity is signed out, its OAuth sign-in and app grants are revoked, and the user gets an email about the change. When the password was the only sign-in method, the user sets a new one through account recovery.
dialog-remove-password-body-kratos = This removes the identity's password. Every browser session of the identity is signed out, and its OAuth sign-in and app grants are revoked. Kratos refuses when the password is the only sign-in method; the browser sessions are signed out either way.
dialog-identity-disable-body = The identity will no longer be able to sign in. Its OAuth sign-in, app grants and Forseti browser sessions are revoked. If it has a Linux account, that account is disabled; an open SSH session stays open. Enabling the identity again restores none of this.
admin-identity-section-traits = Traits
admin-identity-section-addresses = Verifiable addresses
admin-identity-addresses-empty = No verifiable addresses on this identity.
admin-identity-status-verified = verified
admin-identity-status-pending = pending
admin-identity-section-credentials = Credentials
admin-identity-credentials-empty = No credentials configured.
admin-identity-section-sessions = Recent sessions
admin-identity-sessions-empty = No session history.
admin-identity-action-revoke-session = Revoke session

# Identity picker (identity_picker.html)
admin-identity-picker-page-title = Select user
admin-identity-picker-subtitle = Pick an identity to continue.
admin-identity-picker-invalid-return = Invalid return target.
admin-identity-picker-search-placeholder = Search by ID or email
admin-identity-picker-search-button = Search
admin-identity-picker-col-email = Email
admin-identity-picker-col-state = State
admin-identity-picker-col-created = Created
admin-identity-picker-empty = No identities found.
admin-identity-picker-action-select = Select
admin-identity-picker-prev = Back to start
admin-identity-picker-next = Next page

# Sessions list (sessions_list.html)
admin-sessions-page-title = Sessions
admin-sessions-subtitle = Every session known to Kratos, across all identities.
admin-sessions-filter-active-only = Active sessions only
admin-sessions-col-identity = Identity
admin-sessions-col-authenticated = Authenticated
admin-sessions-col-expires = Expires
admin-sessions-col-device = Device
admin-sessions-empty = No sessions to show.
admin-sessions-action-revoke = Revoke
admin-sessions-prev = Back to start
admin-sessions-next = Next page

# Generic confirm dialog (confirm.html)
admin-confirm-cancel = Cancel

# Forbidden page (forbidden.html)
admin-forbidden-back = Back to dashboard

# Admin error page (error.html)
admin-error-back = Back to admin status

# Clients list (clients_list.html)
admin-clients-page-title = OAuth2 clients
admin-clients-subtitle = Registered OAuth2 relying parties.
admin-clients-action-new = New client
admin-clients-search-placeholder = Search by client name or ID
admin-clients-filter-all-types = All types
admin-clients-filter-all-verifications = All verifications
admin-clients-filter-verified = Verified
admin-clients-filter-unverified = Unverified
admin-clients-search-button = Search
admin-clients-col-name = Name
admin-clients-col-type = Type
admin-clients-col-grants = Grants
admin-clients-col-created = Created
admin-clients-badge-unverified-title = Not vetted by an administrator
admin-clients-badge-self-registered = Self-registered
admin-clients-badge-self-registered-title = Registered via /oauth2/register (RFC 7591)
admin-clients-badge-claim-org = Organization not confirmed
admin-clients-badge-claim-org-title = Requests groups or org. Both come from the Default organization until an operator selects one.
admin-clients-empty = No clients registered.
admin-clients-prev = Back to start
admin-clients-next = Next page

# Client shared badges (clients_list.html, client_show.html)
admin-client-badge-verified = Verified
admin-client-badge-unverified = Unverified
admin-client-badge-unverified-title = An administrator has not vetted this client. The consent screen warns end-users.

# Client form page headings (client_form.html)
admin-client-form-title-new = New client
admin-client-form-title-edit = Edit client
admin-client-form-heading-new = New OAuth2 client
admin-client-form-heading-edit = Edit client
admin-client-form-preset-note = Defaults are pre-filled for this type.
admin-client-form-preset-change = Change type

# Client shared form fields (client_form.html, client_show.html edit form)
admin-client-field-name = Client name
admin-client-field-grant-types = Grant types
admin-client-grant-auth-code-hint = (user-driven login)
admin-client-grant-refresh-hint = (long-lived sessions)
admin-client-grant-client-creds-hint = (service-to-service)
admin-client-grant-device-hint = (input-limited devices)
admin-client-grant-jwt-bearer-hint = (assertion from a trusted issuer)
admin-client-field-response-types = Response types
admin-client-field-scope = Scope
admin-client-field-scope-hint = Space-separated OAuth2 scopes.
admin-client-field-claim-org = Organization for groups and org claims
admin-client-field-claim-org-hint = The groups and org claims come from this organization alone; a user who isn't a member gets no groups. With all organizations, groups holds organization-slug/team-slug and org follows the user's active organization.
admin-client-field-claim-org-sign-out = Saving a new selection, or confirming it for the first time, ends the app's access to all user accounts, so users have to sign in again. An app that keeps its own session can stay signed in until that session ends.
admin-client-grants-outdated = Not all users of this app have been signed out since the organization for groups and org claims was saved. They may keep claims from the previous organization. Save the client again to finish.
admin-client-claim-org-all = All organizations (groups as organization-slug/team-slug)
admin-client-claim-org-unconfirmed = Not confirmed (acts as Default)
admin-client-claim-org-unknown = Unknown organization
admin-client-field-redirect-uris = Redirect URIs
admin-client-field-redirect-uris-hint = One per line (or comma-separated).
admin-client-field-post-logout-uris = Post-logout redirect URIs
admin-client-section-logout-fanout = OIDC logout fan-out
admin-client-section-logout-fanout-desc = When the user ends their session via Forseti, the authorization server notifies clients on these URIs so each app can clear its local session. Leave blank to opt this client out of the fan-out.
admin-client-field-backchannel-uri = Back-channel logout URI
admin-client-field-backchannel-uri-hint = The authorization server POSTs a signed logout token here (server-to-server). Typically only meaningful for server-rendered web apps and BFFs.
admin-client-field-backchannel-sid-prefix = Require
admin-client-field-backchannel-sid-suffix = claim in back-channel logout token
admin-client-field-backchannel-sid-short = claim
admin-client-field-frontchannel-uri = Front-channel logout URI
admin-client-field-frontchannel-uri-hint = The authorization server iframes this URL during logout so each app can clear its session cookies in-browser.
admin-client-field-frontchannel-sid-prefix = Require
admin-client-field-frontchannel-sid-middle = +
admin-client-field-frontchannel-sid-suffix = query parameters on front-channel logout
admin-client-field-frontchannel-sid-short = query parameters
admin-client-field-token-auth = Token endpoint auth method
admin-client-token-auth-post-hint = (secret in POST body)
admin-client-token-auth-basic-hint = (secret in Authorization header)
admin-client-token-auth-none-hint = (public client, PKCE)
admin-client-token-auth-none-short = none (public + PKCE)
admin-client-field-id-token-alg = Token signing algorithm
admin-client-token-auth-private-key-jwt-hint = (signed JWT, no secret)
admin-client-field-jwks = Public keys (JWK Set)
admin-client-field-jwks-uri = JWK Set URL
admin-client-field-jwks-hint = For private_key_jwt: paste the client's public JWK Set or give the https URL that serves it, not both. RSA keys of 2048 bits or more, or EC P-256 keys.
admin-client-field-jwks-hint-hydra = For private_key_jwt: paste the client's public JWK Set. RSA keys of 2048 bits or more, or EC P-256 keys. Hydra checks assertions as RS256 unless the client's signing algorithm is set through Hydra's admin API. A client whose JWK Set URL was set there keeps it and can't also hold keys here.
admin-client-field-request-uris = Request object URIs
admin-client-field-request-uris-hint = One https URL per line. The client may send request_uri only with one of these, and signs its request objects with the keys above.
admin-client-field-token-lifespans = Token lifespans
admin-client-field-token-lifespans-hint = One field=value per line, such as client_credentials_grant_access_token_lifespan=10m. Values are durations like 1h or 30m; a field left out uses the server default.
admin-client-field-audience = Audience allow-list
admin-client-field-audience-hint-short = One per line. A client can request only the audience values registered here.
admin-client-field-require-pkce = Require PKCE (informational)
admin-client-field-skip-consent = Trusted client (skip consent screen)
admin-client-field-skip-username-prompt = Don't ask new users for a username
admin-client-field-webhook-url = Account deletion webhook URL
admin-client-action-cancel = Cancel

# Client show page (client_show.html)
admin-client-action-revoke-verification = Revoke verification
admin-client-action-mark-verified = Mark as verified
admin-client-action-rotate-secret = Rotate secret
admin-client-action-delete = Delete
admin-client-credentials-heading = Credentials: shown once
admin-client-credentials-note = Copy these now. They won't be shown again; reload to dismiss. The client ID and endpoints above are not secret and stay visible.
admin-client-credentials-secret-label = Client secret
admin-client-credentials-rat-label = Registration access token
admin-client-credentials-rat-note = Per RFC 7592: lets the client manage its own registration (read/update/delete) via Hydra's dynamic-client-registration API. It cannot be re-issued, so if in doubt, store it.
admin-client-undoc-scopes-heading = Undocumented scopes
admin-client-section-logo = Consent screen logo
admin-client-logo-intro = Shown to users on the consent screen for this app. Uploaded here rather than taken from the client's own logo_uri, so the image is served from this server and no user's IP reaches the app before they consent.
admin-client-logo-file = Logo file
admin-client-logo-hint = PNG, JPEG or WebP, up to 256 KB. Square images work best.
admin-client-logo-remove = Remove the current logo
admin-client-logo-save = Save logo
admin-client-section-connection = Connection details
admin-client-connection-intro = Paste these into the OIDC/OAuth client configuration on the app's side.
admin-client-conn-client-id = Client ID
admin-client-conn-issuer = Issuer
admin-client-conn-discovery-url = Discovery URL
admin-client-conn-auth-endpoint = Authorization endpoint
admin-client-conn-token-endpoint = Token endpoint
admin-client-conn-userinfo-endpoint = Userinfo endpoint
admin-client-conn-jwks-uri = JWKS URI
admin-client-conn-end-session-endpoint = End-session endpoint
admin-client-section-config = Configuration
admin-client-config-sid-required = (sid required)
admin-client-config-iss-sid-required = (iss+sid required)
admin-client-not-configured = not configured
admin-client-audience-none = none
admin-client-config-token-auth = Token endpoint auth
admin-client-config-require-pkce = Require PKCE
admin-client-bool-yes = yes
admin-client-bool-no = no
admin-client-config-trusted = Trusted (skip consent)
admin-client-config-created = Created
admin-client-config-provenance-audience = Audience
admin-client-config-provenance-audience-note = (DCR caller-declared)
admin-client-config-provenance-url = Used at
admin-client-config-provenance-url-note = (first observed on consent)
admin-client-config-webhook = Account deletion webhook
admin-client-section-edit = Edit
admin-client-action-save = Save changes
admin-client-action-back = Back to list

# Client type picker (client_type_picker.html)
admin-client-type-page-title = New client
admin-client-type-heading = New OAuth2 client
admin-client-type-subtitle = Pick the application type. The next page is the same form, with the right defaults already filled in, so you can't accidentally land on a broken combination.
admin-client-type-popular-heading = Popular apps
admin-client-type-action-cancel = Cancel

# Resource registry list (resources_list.html)
admin-resources-page-title = Resource registry
admin-resources-subtitle = Resource servers allowed as access-token audiences. Consent only grants an audience that matches an enabled row here.
admin-resources-action-new = Register resource
admin-resources-col-resource = Resource
admin-resources-col-name = Name
admin-resources-col-org = Organization
admin-resources-col-corroboration = Corroboration
admin-resources-col-enabled = Enabled
admin-resources-col-created = Created
admin-resources-empty-prefix = No resources registered.
admin-resources-empty-link = Register one
admin-resources-empty-suffix = to allow it as an access-token audience.
admin-resources-corroboration-corroborated = Corroborated
admin-resources-corroboration-mismatch = Mismatch
admin-resources-corroboration-unreachable = Unreachable
admin-resources-corroboration-unchecked = Unchecked
admin-resources-status-enabled = Enabled
admin-resources-status-disabled = Disabled
admin-resources-action-enable = Enable
admin-resources-action-disable = Disable
admin-resources-action-recheck = Re-check
admin-resources-action-delete = Delete
admin-resources-corroboration-note = Corroboration is advisory: Forseti fetches the resource's RFC 9728 metadata document and checks that it names this resource and issuer. It never blocks registration or consent.

# Resource registry new (resource_new.html)
admin-resources-new-page-title = Register resource
admin-resources-new-heading = Register a resource
admin-resources-new-subtitle = Registered resources become grantable access-token audiences. Clients still have to request them, and the user still has to consent.
admin-resources-new-field-resource = Resource
admin-resources-new-field-resource-hint = An absolute URI (canonicalized: trailing slash and fragment dropped), or a verbatim non-URI identifier for legacy audiences, matched exactly as entered.
admin-resources-new-field-name = Display name
admin-resources-new-field-name-hint = For this list only; defaults to the resource identifier.
admin-resources-field-claims = Access-token claims
admin-resources-field-claims-hint = Keys from the user's admin metadata that go into access tokens for this resource, separated by spaces. Most resources need none.
admin-resources-claims-none = None
admin-resources-action-edit-claims = Edit
admin-resources-claims-page-title = Access-token claims
admin-resources-claims-subtitle = Access tokens whose audience is this resource carry these keys from the user's admin metadata, when set. Hydra lifts a claim to the top level of the token only when it is listed in its oauth2.allowed_top_level_claims; otherwise it sits under ext.
admin-resources-claims-action-save = Save claims
admin-resources-self-service-badge = Self-service
admin-resources-self-service-heading = Self-service
admin-resources-self-service-subtitle = Users set the value of one claim on their settings page after signing in at an upstream OIDC issuer, which proves the value belongs to them. Leave all fields empty to turn self-service off.
admin-resources-self-service-field-claim = Claim
admin-resources-self-service-field-claim-hint = One of the access-token claims above. No other resource may list it.
admin-resources-self-service-field-issuer = Issuer URL
admin-resources-self-service-field-issuer-hint = Exactly as the issuer's discovery document states it, character for character, trailing slash or not. Forgejo's has none.
admin-resources-self-service-field-client-id = Client ID
admin-resources-self-service-field-client-id-hint = A public OAuth client at the issuer, with PKCE and the redirect URI /settings/resource-claims/callback on this Forseti.
admin-resources-self-service-field-template = Value template
admin-resources-self-service-field-template-hint = Letters, digits, '_', '.', ':' and '-', with exactly one {"{sub}"} (the upstream subject) and at most one {"{uuid}"} (entered by the user). Forgejo: u:{"{sub}"}:{"{uuid}"}
admin-resources-self-service-field-id-token-alg = ID token algorithm
admin-resources-self-service-field-id-token-alg-hint = Optional. The issuer's id_token_signed_response_alg: only this algorithm is accepted. Empty accepts RS256, RS384, RS512, PS256, PS384, PS512 and ES384; ES256 is accepted only when set here.
admin-resources-new-field-org = Organization
admin-resources-new-org-hint = The organization that owns this resource.
admin-resources-new-org-pinned-part1 = Registered into
admin-resources-new-org-pinned-part2 = ; the resource host must be one of its verified domains.
admin-resources-new-action-submit = Register
admin-resources-new-action-cancel = Cancel

# Status page (status.html)
admin-status-page-title = Status
admin-status-heading = System status
admin-status-subtitle = Live health of the IdP components, courier queue, and build versions.
admin-status-issuer-label = Issuer
admin-status-issuer-config-link = View configuration →
admin-status-warning-db-label = Database
admin-status-warning-db-body = sqlite + production-looking deployment. Multi-instance setups will corrupt the database. Switch to Postgres for HA.
admin-status-warning-webhook-label = Webhook fan-out
admin-status-dead-webhook-count =
    { $count ->
        [one] { $count } dead-lettered account-deletion webhook row
       *[other] { $count } dead-lettered account-deletion webhook rows
    }
admin-status-dead-webhook-middle = (receivers are not being notified).
admin-status-dead-webhook-open = Open /admin/webhooks
admin-status-dead-webhook-action = to requeue or discard.
admin-status-section-services = Services
admin-status-col-service = Service
admin-status-col-state = State
admin-status-col-detail = Detail
admin-status-state-up = up
admin-status-state-down = down
admin-status-section-courier = Courier queue
admin-status-courier-pending = Pending (queued)
admin-status-courier-failed = Failed (abandoned)
admin-status-courier-last-webhook = Last audit webhook
admin-status-courier-never = never
admin-status-section-audit = Audit
admin-status-audit-write-failures = Audit write failures (since boot)
admin-status-audit-write-failures-note-prefix = Rows are recoverable from the structured
admin-status-audit-write-failures-note-suffix = stderr lines emitted by Forseti at the time of failure.
admin-status-audit-webhook-rejected = Audit webhook rejected (since boot)
admin-status-audit-webhook-rejected-note-prefix = Malformed payloads or unknown actions, likely a Kratos hook/config mismatch. Check the
admin-status-audit-webhook-rejected-note-suffix = warn logs.
admin-status-audit-freshness = Audit webhook freshness anomalies (since boot)
admin-status-audit-freshness-note = Payloads stamped stale or future-dated, usually a slow flow or clock skew. Rows are still recorded and flagged.
admin-status-audit-webhook-accept-list = Audit webhook accept-list entries
admin-status-audit-webhook-last-matched = Audit webhook last-matched entry
admin-status-audit-webhook-last-matched-none = none since boot
admin-status-section-license = License
admin-status-license-oss-prefix = OSS-tier deployment.
admin-status-license-oss-link = Activate a license
admin-status-license-oss-suffix = to unlock premium features.
admin-status-section-build = Build versions
admin-status-build-forseti = Forseti
admin-status-build-kratos = Kratos
admin-status-build-hydra = Hydra
admin-status-build-database = Database

# Configuration page (configuration.html)
admin-config-page-title = Configuration
admin-config-subtitle = How this identity provider is configured: OIDC endpoints and capabilities, signing keys, and Kratos identity schemas.
admin-config-discovery-warning-label = OIDC discovery
admin-config-discovery-warning-body = Couldn't reach Hydra's discovery document. Endpoints and capabilities are hidden until it's reachable again.
admin-config-section-oidc = OIDC endpoints
admin-config-field-issuer = Issuer
admin-config-field-discovery-url = Discovery URL
admin-config-field-authorization = Authorization
admin-config-field-token = Token
admin-config-field-userinfo = Userinfo
admin-config-field-jwks = JWKS
admin-config-field-end-session = End session
admin-config-field-registration = Registration (DCR)
admin-config-field-revocation = Revocation
admin-config-section-capabilities = Capabilities
admin-config-cap-scopes = Scopes
admin-config-cap-grant-types = Grant types
admin-config-cap-response-types = Response types
admin-config-cap-token-auth-methods = Token endpoint auth methods
admin-config-cap-pkce-methods = PKCE methods
admin-config-cap-id-token-signing-algs = ID token signing algs
admin-config-cap-subject-types = Subject types
admin-config-cap-backchannel-logout = Back-channel logout
admin-config-cap-frontchannel-logout = Front-channel logout
admin-config-cap-yes = Yes
admin-config-cap-no = No
admin-config-section-signing-keys = Signing keys (JWKS)
admin-config-signing-keys-unavailable = Unavailable: couldn't fetch Hydra's public keys.
admin-config-signing-keys-empty = Hydra advertised no signing keys.
admin-config-col-key-id = Key ID
admin-config-col-alg = Alg
admin-config-col-type = Type
admin-config-col-use = Use
admin-config-section-schemas = Kratos identity schemas
admin-config-schemas-unavailable = Unavailable: couldn't fetch identity schemas from Kratos.
admin-config-schemas-empty = No identity schemas registered.

# Audit list (audit.html)
admin-audit-page-title = Audit
admin-audit-subtitle = Append-only event log. Records Forseti-side admin actions, OAuth grants, session changes, and Kratos-flow completions delivered via webhook. Retention is operator-configured (`[audit].audit_retention_days`); pruning is a CLI subcommand, not automated.
admin-audit-filter-email = Email contains
admin-audit-filter-action = Action prefix
admin-audit-filter-severity = Severity
admin-audit-filter-since = Since
admin-audit-severity-any = Any
admin-audit-severity-info = Info
admin-audit-severity-warning = Warning
admin-audit-severity-error = Error
admin-audit-severity-critical = Critical
admin-audit-filter-button = Filter
admin-audit-col-target = Target
admin-audit-col-severity = Severity
admin-audit-col-when = When
admin-audit-col-actor = Actor
admin-audit-col-action = Action
admin-audit-col-actions = Actions
admin-audit-empty = No events match the current filters.
admin-audit-badge-critical = critical
admin-audit-badge-error = error
admin-audit-badge-warning = warning
admin-audit-action-view = View
admin-audit-prev = ‹ Prev
admin-audit-next = Next ›

# Audit detail (audit_show.html)
admin-audit-back = ← Back to audit
admin-audit-show-section-event = Event
admin-audit-show-outcome = Outcome
admin-audit-show-success = success
admin-audit-show-failure = failure
admin-audit-show-section-actor = Actor
admin-audit-show-field-kind = Kind
admin-audit-show-field-email = Email
admin-audit-show-none = none
admin-audit-show-field-identity-id = Identity id
admin-audit-show-section-target = Target
admin-audit-show-field-label = Label
admin-audit-show-deleted = (deleted)
admin-audit-show-field-target-id = Target id
admin-audit-show-section-metadata = Metadata
admin-audit-show-section-request-context = Request context
admin-audit-show-field-ip-hash = IP hash
admin-audit-show-field-user-agent = User agent
admin-audit-show-field-request-id = Request id
admin-audit-show-field-org-id = Org id

# Webhooks list (webhooks.html)
admin-webhooks-page-title = Webhooks
admin-webhooks-heading = Dead-lettered webhooks
admin-webhooks-subtitle = Account-deletion notifications that exhausted retries (12 attempts or 72 hours, whichever comes first). Click a row for the full payload and last error, or requeue from the summary if you know the receiver is healthy again.
admin-webhooks-empty = No dead-lettered rows. Everything's getting through.
admin-webhooks-col-client = Client
admin-webhooks-col-event = Event
admin-webhooks-col-attempts = Attempts
admin-webhooks-col-age = Age
admin-webhooks-col-actions = Actions
admin-webhooks-deleted = (deleted)
admin-webhooks-action-view = View
admin-webhooks-action-requeue = Requeue

# Webhook detail (webhook_show.html)
admin-webhook-back = ← Back to webhooks
admin-webhook-heading = Dead-lettered webhook
admin-webhook-action-requeue = Requeue
admin-webhook-action-discard = Discard
admin-webhook-section-delivery = Delivery
admin-webhook-field-client = Client
admin-webhook-deleted = (deleted)
admin-webhook-field-state = State
admin-webhook-field-url = URL
admin-webhook-field-attempts = Attempts
admin-webhook-field-created = Created
admin-webhook-field-next-attempt = Next attempt
admin-webhook-section-last-error = Last error
admin-webhook-section-payload = Signed payload

# POSIX accounts list (posix_list.html)
admin-posix-page-title = POSIX accounts
admin-posix-subtitle = Kratos identities materialised into Linux accounts (uid/gid + SSH keys) for the NSS resolver.
admin-posix-seats-label = Seats in use:
admin-posix-license-note = A commercial Linux-authentication license raises the cap.
admin-posix-action-provision = Provision account
admin-posix-col-username = Username
admin-posix-col-uid = UID
admin-posix-col-gid = GID
admin-posix-col-status = Status
admin-posix-col-created = Created
admin-posix-empty-prefix = No enabled POSIX accounts.
admin-posix-empty-link = Provision one
admin-posix-empty-suffix = from a Kratos identity.
admin-posix-status-enabled = enabled
admin-posix-status-disabled = disabled
admin-posix-action-manage = Manage

# POSIX account detail (posix_account.html)
admin-posix-action-disable = Disable
admin-posix-action-enable = Enable
admin-posix-action-delete = Delete
admin-posix-ssh-keys-heading = SSH keys
admin-posix-ssh-empty = No SSH keys yet.
admin-posix-ssh-key-added-prefix = added
admin-posix-ssh-action-remove = Remove
admin-posix-ssh-field-public-key = Public key
admin-posix-ssh-field-comment = Comment (optional)
admin-posix-ssh-action-add = Add key
admin-posix-teams-heading = Teams
admin-posix-hosts-heading = Reachable hosts
admin-posix-back = ← All POSIX accounts

# POSIX account new (posix_new.html)
admin-posix-new-page-title = Provision POSIX account
admin-posix-new-heading = Provision a POSIX account
admin-posix-new-choose-identity = Choose the identity to provision.
admin-posix-new-action-select-user = Select user
admin-posix-new-or-enter-directly = Or enter directly
admin-posix-new-placeholder-id = UUID or email
admin-posix-new-action-continue = Continue
admin-posix-new-provision-intro = Materialise a Kratos identity into a Linux account. A uid/gid is allocated automatically and a primary group created.
admin-posix-new-selected-prefix = Selected:
admin-posix-new-action-change = Change
admin-posix-new-field-username = Username
admin-posix-new-username-hint = Suggested from the email; edit if you like. 1–32 chars, lowercase, starting with a letter or underscore. This becomes the POSIX login name.
admin-posix-new-field-shell = Login shell
admin-posix-new-action-cancel = Cancel

# Hosts list (hosts_list.html)
admin-hosts-page-title = Hosts
admin-hosts-subtitle = Linux machines enrolled against Forseti's POSIX/NSS resolver. Each host authenticates with a one-shot secret you reveal on enrollment.
admin-hosts-action-enroll = Enroll host
admin-hosts-credential-heading = Host credential (shown once)
admin-hosts-credential-note-prefix = Format is
admin-hosts-credential-note-suffix = . Configure the host agent with this credential now. We don't store the raw secret, only its SHA-256.
admin-hosts-col-hostname = Hostname
admin-hosts-col-teams = Teams
admin-hosts-col-force-mfa = Force MFA
admin-hosts-col-enrolled = Enrolled
admin-hosts-col-last-seen = Last seen
admin-hosts-empty-prefix = No hosts enrolled.
admin-hosts-empty-link = Enroll one
admin-hosts-empty-suffix = to let it resolve POSIX accounts.
admin-hosts-status-mfa-pending = MFA (pending)
admin-hosts-mfa-pending-title = Recorded but not yet enforced; enforcement lands with interactive login (PAM).
admin-hosts-action-edit = Edit
admin-hosts-action-rotate = Rotate
admin-hosts-action-revoke = Revoke

# Host edit (hosts_edit.html)
admin-hosts-edit-page-title = Edit host
admin-hosts-edit-intro = Update the host label, its MFA flag, and the teams it's scoped to. The secret is not shown here; rotate it from the hosts list if you need a fresh one.
admin-hosts-field-hostname = Hostname
admin-hosts-hostname-hint = A label for your records. Doesn't have to match the machine's actual hostname.
admin-hosts-field-org = Organization
admin-hosts-org-fixed-note = A host's org is fixed at enrollment and can't be changed here.
admin-hosts-field-allowed-teams = Allowed teams
admin-hosts-teams-empty = No teams exist yet. This host allows any org member. Scoping a host to specific teams needs the Organizations feature.
admin-hosts-teams-hint = Restrict this host to members of the selected teams. Select none to allow any org member.
admin-hosts-field-force-mfa = Force MFA on this host
admin-hosts-force-mfa-hint = Recorded now; enforced once interactive login (PAM) ships.
admin-hosts-action-cancel = Cancel

# Host new (hosts_new.html)
admin-hosts-new-heading = Enroll a Linux host
admin-hosts-new-intro-prefix = A one-shot secret is revealed once on the next page. Configure the host agent with the
admin-hosts-new-intro-suffix = credential it shows.
admin-hosts-org-belongs-hint = The host belongs to this org. Fixed after enrollment.
admin-hosts-new-teams-empty = No teams exist yet. This host will allow any org member. Scoping a host to specific teams needs the Organizations feature.
admin-hosts-new-teams-scope-hint = Restrict this host to members of the selected teams. Only teams in the chosen org apply; select none to allow any org member.

# trusted_issuers.html
admin-trusted-issuers-page-title = Trusted issuers
admin-trusted-issuers-subtitle = Issuers whose signed assertions the JWT bearer grant exchanges for access tokens.
admin-trusted-issuers-warning = A trusted issuer's key can mint access tokens for the row's subject, within the row's scope, through any client that holds the JWT bearer grant. An any-subject row lets the key mint tokens for any subject. The token's sub is the assertion's sub as sent; it is not checked against an account. These tokens belong to no session and no consent, so a password change, account deletion or session revocation does not end them. They end at their expiry, at most 24 hours, or when the row or the client is deleted.
admin-trusted-issuers-action-add = Add trusted issuer
admin-trusted-issuers-col-issuer = Issuer
admin-trusted-issuers-col-subject = Subject
admin-trusted-issuers-col-kid = Key ID
admin-trusted-issuers-col-scope = Scope
admin-trusted-issuers-col-expires = Expires
admin-trusted-issuers-col-added = Added
admin-trusted-issuers-any-subject = Any subject
admin-trusted-issuers-expired = Expired
admin-trusted-issuers-empty = No trusted issuers.
admin-trusted-issuers-action-delete = Delete
admin-trusted-issuers-new-heading = Add a trusted issuer
admin-trusted-issuers-field-issuer = Issuer
admin-trusted-issuers-issuer-hint = Compared exactly with the assertion's iss claim.
admin-trusted-issuers-field-subject = Subject
admin-trusted-issuers-subject-hint = The assertion's sub claim must equal this value. It becomes the access token's sub as it is and is not looked up as an account.
admin-trusted-issuers-field-any-subject = Any subject
admin-trusted-issuers-any-subject-hint = Leave the subject empty. The key can then mint tokens for any subject within the scope.
admin-trusted-issuers-field-jwk = Public key (JWK)
admin-trusted-issuers-jwk-hint = One public JWK with a kid: an RSA key of at least 2048 bits or an EC P-256 key, use sig or no use.
admin-trusted-issuers-field-scope = Allowed scope
admin-trusted-issuers-scope-hint = Space-separated. A token gets the requested part of this scope that the client also holds. openid, offline and offline_access are not allowed.
admin-trusted-issuers-field-days = Trusted for (days)
admin-trusted-issuers-days-hint = From 1 to 365. The row stops working at its expiry, and the tokens minted on it end then too.
admin-trusted-issuers-error-issuer = Enter the issuer without control characters or spaces at either end, at most 1024 characters.
admin-trusted-issuers-error-subject = Enter a subject or tick any subject, not both.
admin-trusted-issuers-error-key = The key must be one public JWK with a kid: an RSA key of at least 2048 bits or an EC P-256 key, with use sig or no use, and alg RS256 or ES256 if set.
admin-trusted-issuers-error-scope = Enter at least one scope, as space-separated scope tokens other than openid, offline and offline_access.
admin-trusted-issuers-error-days = Enter a number of days from 1 to 365.
admin-trusted-issuers-error-duplicate = This issuer already has a row for this subject and key ID.
admin-trusted-issuers-error-own-issuer = This is Forseti's own issuer. Its tokens can't be accepted as grant assertions.
admin-trusted-issuers-error-unavailable-title = Trusted issuers unavailable
admin-trusted-issuers-error-unavailable-body = The trusted issuers could not be loaded or changed. Try again in a moment.
admin-trusted-issuers-delete-title = Delete this trusted issuer?
admin-trusted-issuers-delete-body = Assertions signed with key { $kid } of { $issuer } stop working, and the access tokens minted on this row introspect inactive at once. Resource servers that only check the token signature accept them until they expire.
admin-trusted-issuers-delete-submit = Delete trusted issuer

# SAML SSO list (saml_list.html)
admin-saml-page-title = SAML SSO
admin-saml-subtitle = Enterprise SAML connections, one per organization. IdP metadata and certificates live in Jackson; Forseti keeps the anchor row and the enable switch.
admin-saml-action-new = New connection
admin-saml-grace-notice = License in grace period. SAML connections are read-only until the license is renewed. SSO logins keep working.
admin-saml-col-org = Org
admin-saml-col-connection = Connection
admin-saml-col-sso-url = SSO URL
admin-saml-col-enabled = Enabled
admin-saml-empty-prefix = No SAML connections yet.
admin-saml-empty-link = Create one
admin-saml-empty-suffix = to enable SSO for an organization.
admin-saml-status-enabled = Enabled
admin-saml-status-disabled = Disabled
admin-saml-action-disable = Disable
admin-saml-action-enable = Enable
admin-saml-action-delete = Delete
admin-saml-idp-values-heading = Values for the customer's IdP admin
admin-saml-idp-values-intro = Hand these to whoever configures the SAML app on the identity-provider side. They're the same for every connection.
admin-saml-idp-acs-url = ACS URL
admin-saml-idp-entity-id = SP entity ID

# Audit pagination
admin-audit-range = Showing { $from }–{ $to } of { $total } rows.
admin-audit-page = Page { $page }
admin-saml-entity-id-note-prefix = The entity ID follows Jackson's
admin-saml-entity-id-note-suffix = setting; change it there if you override the default.

# SAML SSO new connection (saml_new.html)
admin-saml-new-page-title = New SAML connection
admin-saml-new-intro = Connect an organization to its identity provider. Paste the IdP's metadata XML, or give a metadata URL Jackson fetches itself: exactly one of the two.
admin-saml-new-field-org = Organization
admin-saml-new-org-hint = One connection per organization.
admin-saml-new-field-name = Connection name
admin-saml-new-name-hint = For your records only; members never see this.
admin-saml-new-field-metadata-url = Metadata URL
admin-saml-new-metadata-url-hint = Leave blank when pasting raw XML below.
admin-saml-new-metadata-url-https-note = Forseti fetches the URL itself: HTTPS and a public host only. For plain-HTTP or internal IdP metadata, paste the XML below instead.
admin-saml-new-field-metadata-xml = Metadata XML
admin-saml-new-metadata-xml-hint = Leave blank when using a metadata URL above.
admin-saml-new-action-create = Create connection
admin-saml-new-action-cancel = Cancel

# Inline-code splits (item 8: 2+ code elements per string)

# client_form.html - response-types hint (code: code, token)
admin-client-field-response-types-hint-part1 = Comma-separated, e.g.
admin-client-field-response-types-hint-part2 = (auth code) or
admin-client-field-response-types-hint-part3 = (client credentials).

# client_form.html - audience hint (code: audience=<value>)
admin-client-field-audience-hint-part1 = One per line. A client can request only the audience values registered here. Clients pass
admin-client-field-audience-hint-part2 = on the authorization request.

# client_form.html - PKCE hint (code: hydra.yml, oauth2.pkce.enforced_for_public_clients)
admin-client-field-pkce-hint-part1 = Global enforcement lives in
admin-client-field-pkce-hint-part2 = (
admin-client-field-pkce-hint-part3 = ). This flag is for operator intent.
admin-client-field-pkce-hint-native = Public clients (token endpoint auth method none) always need PKCE. This flag is for operator intent.

# client_form.html + client_show.html - webhook hint (code: account-purged, /.well-known/webhook-jwks.json)
admin-client-field-webhook-hint-part1 = When a user self-deletes, Forseti POSTs an RFC 8417 Security Event Token (RISC
admin-client-field-webhook-hint-part2 = ) here. Leave blank to opt out. Receivers verify the JWS against Forseti's JWKS at
admin-client-field-webhook-hint-part3 = .

# client_show.html - undocumented scopes desc (code: [oauth.scope_descriptions], config.toml)
admin-client-undoc-scopes-desc-part1 = These scopes are registered on this client but have no entry under
admin-client-undoc-scopes-desc-part2 = in
admin-client-undoc-scopes-desc-part3 = . The consent screen falls back to the raw scope name for them.

# client_show.html - discovery error (code: <hydra-public-url>/…)
admin-client-discovery-error-part1 = Couldn't reach Hydra's discovery endpoint, so the issuer and endpoints are hidden to avoid showing a wrong value. Fetch them yourself from
admin-client-discovery-error-part2 = .

# client_show.html - edit section intro (code: PUT /admin/clients/<id>)
admin-client-edit-intro-part1 = Update the client fields below. Changes are pushed via Hydra's
admin-client-edit-intro-part2 = ; unrelated fields are preserved.
admin-client-edit-intro-native = Update the client fields below; unrelated fields are preserved.

# client_type_picker.html - popular-apps desc (code: YOUR_DOMAIN, PROVIDER_NAME)
admin-client-type-popular-desc-part1 = Pre-filled for a known app. URLs use
admin-client-type-popular-desc-part2 = (and sometimes
admin-client-type-popular-desc-part3 = ) placeholders. Replace them with your app's values after landing on the form.

# posix_account.html - SSH keys paragraph (code: AuthorizedKeysCommand, ssh, authorized_keys, forseti-unix)
admin-posix-ssh-keys-desc-part1 = Public keys added here are served to the device's sshd (
admin-posix-ssh-keys-desc-part2 = ) so this user can
admin-posix-ssh-keys-desc-part3 = in with their key, no per-host
admin-posix-ssh-keys-desc-part4 = file needed. Requires the host's sshd hook (set up automatically by the
admin-posix-ssh-keys-desc-part5 = Guix service; manual sshd config on other distros). Not used for console / PAM login.

# posix_new.html - shell hint (code: /bin/sh, /bin/bash)
admin-posix-new-shell-hint-part1 = Must exist on the device(s) that serve this account;
admin-posix-new-shell-hint-part2 = is the safe cross-distro default (Guix has no
admin-posix-new-shell-hint-part3 = ). Home dir is derived from the home prefix + username.

# saml_list.html - not-configured block (code: [saml], config.toml, docs/operator-guide.md)
admin-saml-not-configured-part1 = isn't configured
admin-saml-not-configured-part2 = add the Jackson bridge settings to
admin-saml-not-configured-part3 = to enable SAML SSO. See
admin-saml-not-configured-part4 = .

# Admin flash messages (shown as banner after a redirect)
flash-identity-disabled = Identity disabled.
flash-identity-disabled-linux = Identity disabled. Its Linux account is disabled too.
flash-identity-disabled-linux-failed = Identity disabled. Its Linux account could not be disabled. Disable it under POSIX accounts.
flash-identity-enabled = Identity enabled.
flash-identity-enabled-linux = Identity enabled. Its Linux account stays disabled, because enabling it takes a seat. Enable it under POSIX accounts.
flash-identity-second-factors-reset = 2FA reset.
flash-identity-second-factors-none = This identity has no 2FA to reset.
flash-identity-password-removed = Password removed.
flash-identity-password-none = This identity has no password to remove.
flash-session-revoked = Session revoked.
flash-client-create-failed = Failed to create client: { $error }
flash-client-token-lifespans-rejected = Token lifespan line rejected: { $error }. Use field=value with a known field, each field once.
flash-client-account-deletion-url-rejected = Account-deletion URL rejected: { $error }
flash-client-secret-stage-failed = Client created, but we couldn't stage the secret for one-shot display. Rotate the secret to retrieve a fresh value.
