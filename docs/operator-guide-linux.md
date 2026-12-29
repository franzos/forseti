# Linux authentication

Forseti can back the login accounts on your Linux hosts. Instead of maintaining `/etc/passwd`, `/etc/group`, and per-user `~/.ssh/authorized_keys` by hand on every box, you provision a Kratos identity into a POSIX account once, and enrolled hosts resolve that account — uid/gid, login shell, home dir, and SSH keys — over a small HTTP API. The identity store stays the source of truth; a host is just a consumer.

This is the server side. The NSS/PAM client and the sshd / Guix wiring that actually plug a host into the resolver ship as the **`forseti-unix`** host client (under `forseti-unix/`, packaged for Guix in `infra/guix/`) — see [Connecting a host](#connecting-a-host) below.

## Trust model

The resolver lives on the **internal listener** (`[internal].bind`, default `127.0.0.1:8081`), the same loopback-by-default port as the audit webhook — see [Internal listener](./operator-guide.md#internal-listener) for the binding rules and the firewall warning. The short version: with the default bind only processes on the Forseti host reach it; remote hosts need the listener rebound to a private interface behind a firewall that admits only those hosts, and rebinding exposes the audit webhook on the same port.

Each request authenticates with the enrolled host's `host_id:secret` over HTTP Basic (the secret is stored SHA-256-hashed and compared in constant time). That credential is the only thing standing between a caller and your directory once the listener leaves loopback, so treat the network ACL in front of it as load-bearing, not optional. The resolver flow and route table are in [`docs/dev/flows.md` → POSIX resolver API](https://github.com/franzos/forseti/blob/master/docs/dev/flows.md#posix-resolver-api-linux-integration).

## `[posix]`

Account-materialisation knobs plus the interactive PAM device-auth settings. The defaults work out of the box; for the resolver you'll typically only touch `default_shell` (it's OS-specific) and `free_seats`. The device-auth keys (everything below `free_seats`) only matter once you [enable PAM login](#enabling-pam-login-device-auth).

| Key                         | Type            | Default              | Description                                                                                                          |
|-----------------------------|-----------------|----------------------|--------------------------------------------------------------------------------------------------------------------|
| `uid_base`                  | u32             | `1000000`            | First uid handed out. Accounts allocate monotonically upward from here, and ids are never reused. |
| `gid_base`                  | u32             | `2000000`            | First gid handed out for auto-created user-private groups. Deliberately disjoint from the uid space so uids and gids never numerically collide. |
| `user_uid_size`             | u32             | `1000000`            | Size of the user uid band `[uid_base, uid_base + user_uid_size)`.                                                   |
| `user_gid_size`             | u32             | `1000000`            | Size of the user-private gid band `[gid_base, gid_base + user_gid_size)`.                                           |
| `group_gid_base`            | u32             | `3000000`            | First gid handed out for team groups. The team-gid band must not overlap the user-private gid band (Forseti refuses to boot if they collide). |
| `group_gid_size`            | u32             | `1000000`            | Size of the team-gid band `[group_gid_base, group_gid_base + group_gid_size)`.                                      |
| `default_shell`             | string          | `"/bin/sh"`          | Login shell written onto a new account unless overridden per account. OS-specific — `/bin/bash` on Debian, `/run/current-system/profile/bin/bash` on Guix System. `/bin/sh` is the safe default because Guix has no `/bin/bash`. |
| `home_prefix`               | string          | `"/home"`            | Home dir is `{home_prefix}/{username}` unless overridden per account.                                               |
| `resolver_rate_per_minute`  | u32             | `600`                | Max `/posix/v1/*` requests per minute per source IP. The limit runs before host auth, so hosts behind one NAT share a bucket. `0` disables it. |
| `free_seats`                | u32             | `25`                 | Free-tier seat cap — how many *enabled* accounts you can provision without a commercial license. See [Seat cap](#seat-cap). |
| `pam_client_id`             | string          | `"forseti-linux-pam"` | The confidential OAuth client id Forseti drives the device grant as for PAM login. Created (if absent) by `forseti posix-init-client`. |
| `pam_client_secret`         | string          | *(unset)*            | `client_secret_basic` secret for `pam_client_id`. Leave unset to let `posix-init-client` mint one (revealed once). **Device-auth hard-fails while this is unset/empty** — see [Enabling PAM login](#enabling-pam-login-device-auth). |
| `device_poll_cap_secs`      | u64             | `90`                 | Accepted and not read by the server; the host daemon caps a device login with `device_session_cap_secs` in `/etc/forseti/unixd.toml` (default 90, keep it below sshd's `LoginGraceTime`). |
| `id_token_iat_window_secs`  | u64             | `120`                | `iat` freshness window (seconds) for the device id_token — rejects a token whose `iat` is older than this. A tight replay guard layered on top of `exp`. |
| `mfa_auth_time_window_secs` | u64             | `300`                | `auth_time` freshness window (seconds) for `force_mfa` hosts. An AAL2 session older than this won't unlock such a host — an hours-old MFA shouldn't grant a login. |
| `hydra_issuer`              | string          | *(unset)*            | Expected `iss` on the device id_token. Unset falls back to `[hydra].public_url`. Override when Hydra's own `urls.self.issuer` differs from that URL — see the [gotcha](#enabling-pam-login-device-auth) below. Hydra build only; the built-in OAuth build ignores it with a boot warning. |

```toml
[posix]
uid_base = 1000000
gid_base = 2000000
user_uid_size = 1000000
user_gid_size = 1000000
group_gid_base = 3000000
group_gid_size = 1000000
default_shell = "/bin/sh"
home_prefix = "/home"
resolver_rate_per_minute = 600
free_seats = 25

# Device-auth (PAM login) — only needed once you enable interactive login.
pam_client_id = "forseti-linux-pam"
# pam_client_secret = "..."          # mint via posix-init-client
device_poll_cap_secs = 90
id_token_iat_window_secs = 120
mfa_auth_time_window_secs = 300
# hydra_issuer = "http://localhost:4444"
```

The picked uid/gid bases sit well above the system range so Forseti-managed accounts never clash with packages that create their own service users.

Three numeric bands carve up the space: user uids `[uid_base, uid_base + user_uid_size)`, user-private gids `[gid_base, gid_base + user_gid_size)`, and team gids `[group_gid_base, group_gid_base + group_gid_size)`. The two gid bands must be disjoint, and Forseti validates this at startup, refusing to boot if they overlap, because a team gid colliding with a user-private gid would silently cross-grant file access. Ids are allocated monotonically and never reused (tracked in the `posix_sequences` table): a reused uid/gid would silently reassign ownership of files left on disk or in backups by a deleted account.

## Enrolling a host

A host has to identify itself to the resolver before it can resolve anything.

1. Go to **Admin → Hosts** (`/admin/hosts`), then **New** (`/admin/hosts/new`).
2. Name the host and submit. Forseti mints a `host_id` and a secret and shows the combined `host_id:secret` **once**. Copy it now — it's not stored in retrievable form and you can't see it again.
3. Put that credential into the host client's config — the `host-id` / `host-secret` fields of the `forseti-unix-configuration` (see [Connecting a host](#connecting-a-host)). For a manual check, it's the HTTP Basic username:password the resolver expects.

**Rotating** a host's secret: **Admin → Hosts → the host → Rotate** (`/admin/hosts/{id}/rotate`). This mints a fresh secret, reveals it once, and invalidates the old one immediately — so the host is locked out until you update its config. Rotate on a schedule, or right away if a host's credential might have leaked.

**Editing** a host: **Admin → Hosts → the host → Edit** (`/admin/hosts/{id}/edit`). Change the display name, the `force_mfa` flag, or the team scope (which of the org's teams the host resolves, covered below) after enrollment. A host's **organisation is fixed at enrollment** and can't be changed here; re-enroll under the right org if that has to change.

**Revoking** a host: **Admin → Hosts → the host → Revoke** (`/admin/hosts/{id}/revoke`). The host can no longer resolve anything. Use this when you're decommissioning a box.

**`force_mfa` is enforced on the PAM device-auth login path.** The enroll form captures a `force_mfa` flag against the host, and it's a real control on the [interactive PAM login](#enabling-pam-login-device-auth) — it does *not* gate the NSS resolver (resolving an already-provisioned account is never MFA-gated). For a `force_mfa` host, Forseti only tells the host `approved` when the approving session is a fresh AAL2 login: the id_token's `acr` must be `aal2`, its `amr` must carry a real second factor (TOTP, WebAuthn, a recovery code, or, on the Kratos build only, an emailed code used as the second factor — a password alone never counts), and its `auth_time` must fall within `mfa_auth_time_window_secs` (default 300s) so an hours-old MFA can't unlock a login. Forseti also suppresses the one-click `verification_uri_complete` link for these hosts, so the human has to type the user code by hand.

## Provisioning an account

Enrolling a host gives it the *right* to resolve; provisioning is what creates something to resolve.

1. Go to **Admin → POSIX accounts** (`/admin/posix`), then **New** (`/admin/posix/new`). This is a two-step, no-JS flow.
2. **Pick the identity.** Either click **Select user** to open the identity picker (a searchable, org-scoped list of identities — each row has a *Select* link that returns you to the form with that identity filled in), or type a Kratos identity UUID or an email address into the field. A typed email is resolved to its identity against Kratos at submit time. Identities that exist *only* via OIDC/SAML may not resolve by typed email — for those, use the picker; it's the reliable path.
3. **Set the account details.** Once an identity is chosen the form shows its email read-only and carries the resolved UUID. A **username** suggestion derived from the email's local-part is pre-filled and editable. The login shell defaults to `[posix].default_shell` and is editable too. uid and gid are allocated from the `[posix]` ranges and the home dir is `<home_prefix>/<username>`; the form doesn't offer them. The login shell must exist on the device(s) that serve this account; `/bin/sh` is the safe cross-distro default (Guix has no `/bin/bash`).
4. Submit. Forseti creates the POSIX account plus its primary group.

On the account page (`/admin/posix/{id}`):

- **Add SSH keys** — paste a public key (`/admin/posix/{id}/keys`): one OpenSSH line of type `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-*`, `sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com`; `ssh-dss` keys are refused. The resolver serves these to sshd's `AuthorizedKeysCommand`. Remove a key from the same page (`/admin/posix/{id}/keys/{key_id}/delete`).
- **Disable / enable** — toggle the account (`/admin/posix/{id}/disable`, `/admin/posix/{id}/enable`). A disabled account stops resolving (no login, no keys) but its row, uid/gid, and keys are retained, so enabling it again restores the same identifiers. **Disabling frees a seat** — a disabled account doesn't count against the cap. Disabling the identity on `/admin/identities/{id}` disables its account too; enabling the identity doesn't enable the account again, because that takes a seat. An identity disabled directly in Kratos (its admin API or CLI) keeps its Linux account, so disable that here.
- **Delete** (`/admin/posix/{id}/delete`) — remove the account and its POSIX rows outright. Deleting the underlying Kratos identity also purges its POSIX rows at every delete path (the settings page, the admin page, `forseti delete-identity`, email reclaim, `unverified-prune`; see [Deleting an identity](./operator-guide.md#deleting-an-identity)), and an hourly reconcile sweep catches identities deleted out-of-band via the Kratos admin API (it removes an account only when the identity is missing from the identity list and a lookup by id returns not found) — so an orphaned POSIX account can't keep a deleted identity's login alive.

## Seat cap

Provisioning a *new* enabled account consumes a seat. The cap depends on your license state:

- **No license (OSS):** up to `[posix].free_seats` enabled accounts (default 25).
- **Commercial license with Linux authentication:** the license's `max_seats` raises the cap. Provisioning beyond it is blocked with a clear message naming the current count and cap.
- **Grace window:** a license that's expired but still in its 30-day grace period falls back to the **free** cap for new provisioning — provisioning a new account is a write, and grace is read-only for writes. Existing accounts keep working.
- **Resolution is never gated.** A host can always resolve an already-provisioned account, regardless of license state. A lapsed or missing license can stop you *adding* accounts; it can never lock an existing user out of a machine they already log in to.

Disabling an account frees its seat (see above); deleting one frees it too. Re-enabling a disabled account takes a seat again and is checked against the same cap. The list page (`/admin/posix`) lists every account, disabled ones included, and shows the current `enabled / cap` count so you can see how much headroom you have.

Each host belongs to one organisation (set at enrollment). You can scope a host to the whole org (it resolves all of that org's provisioned members) or to specific **teams** within the org (it resolves only those teams' members). Team membership is resolved live by the resolver at request time — there is no mirroring step, so changes take effect on the next lookup. A team shows up on hosts as a Unix group named after its slug; when the slug isn't a valid POSIX name, is a reserved system name (`wheel`, `sudo`, `admin`, `docker`, `lxd`, `libvirt`, `git`, `core`, `deploy`, ...), or equals the username of a POSIX account, the group is named `team-<id>` instead, `<id>` being the team's uuid. That account's own primary group keeps the name; when a user is provisioned with a username equal to an existing team's slug, the team's group switches to `team-<id>`, on a host once its cached lookups expire (`cache_ttl_secs`). The slug and the OIDC `groups` claim stay the same. Creating and managing teams requires the commercial **Organizations** feature; without it a host resolves its org as a whole. A team can't be deleted while a host is scoped to it; the org's Teams page names those hosts, and you remove the team from each host's scope under **Admin → Hosts → the host → Edit** first. Provisioning a POSIX account always also creates that account's own primary group regardless of license.

## Enabling PAM login (device-auth)

The resolver hands a host the *shape* of an account (uid/gid, shell, home, keys). Interactive login - `ssh` without a key, a console login - is a separate path built on the OAuth 2.0 Device Authorization Grant (RFC 8628). The host's PAM module starts a device flow for the named account, the human approves it in their browser (on a console within 60 seconds, the time `login` allows), and Forseti binds the approving identity to the named account before the host is told the login is `approved`. The full mechanism is in [`docs/dev/flows.md` → POSIX device-auth login](https://github.com/franzos/forseti/blob/master/docs/dev/flows.md#posix-device-auth-login-rfc-8628).

This path needs one extra thing the resolver doesn't: a confidential OAuth client Forseti authenticates as when it drives the device grant, at Hydra or at the built-in OAuth server. The steps below are the same on both builds; on the built-in one the client lives in Forseti's database and `[posix].hydra_issuer` is ignored (see [Linux device sign-in](./operator-guide-native-oauth.md#linux-device-sign-in)).

1. **Mint the client.** Run

   ```sh
   forseti posix-init-client
   ```

   This creates the `forseti-linux-pam` confidential client in Hydra (if it doesn't already exist — it never overwrites one you've tuned) and prints the freshly-minted `client_secret` **once**. Hydra won't show it again.
2. **Store the secret.** Put that value into `[posix].pam_client_secret`. (If you'd rather supply your own secret, set it in config first and `posix-init-client` will use it instead of minting — it won't echo a secret you already hold.)

The device grant isn't only for PAM. Any client registered with the device code grant can use it, and its users approve on the same page, `/oauth/device`: a code that belongs to a Linux sign-in shows the host and account and can only be approved by that account, any other code shows a confirm form, and the consent screen always follows. On the Hydra build the user has to arrive through the `verification_uri` Hydra returns (a code entered at `/oauth/device` without Hydra's challenge is refused), and a Deny leaves the code pending until it expires. The built-in server's rules are in [Linux device sign-in](./operator-guide-native-oauth.md#linux-device-sign-in).

**sshd needs keyboard-interactive authentication.** The code, the prompt to press Enter and the offline passphrase prompt are a PAM conversation, and sshd only shows one for keyboard-interactive: set `UsePAM yes` and `KbdInteractiveAuthentication yes`. On Guix System that is `(use-pam? #t)` and `(challenge-response-authentication? #t)`, and the second is off by default. The service adds device login to `login` and `sshd` only; `sudo` and `su` keep their own authentication.

**Device-auth hard-fails while `pam_client_secret` is unset or empty.** A request to the device-auth endpoints in that state logs an error, returns `500`, and makes **no** call to Hydra — an empty secret would send `client_secret_basic` with a blank password, which Hydra rejects with a confusing `502`, so Forseti refuses up front. Set the secret before pointing any host's PAM stack at Forseti.

### `hydra_issuer` gotcha

The device id_token's issuer (`iss`) must match what Forseti expects, or validation fails with `InvalidIssuer` and every login is denied. By default Forseti expects `[hydra].public_url`. But Hydra advertises whatever its own `urls.self.issuer` is set to, which is not always the same string — the playground, for instance, issues tokens with `host.containers.internal:4444` while `public_url` is `localhost:4444`. When the two differ, set `[posix].hydra_issuer` to Hydra's actual issuer.

## Connecting a host

The host-side piece — the NSS module, the daemon, the sshd `AuthorizedKeysCommand` hook, **and the `pam_forseti.so` PAM module that drives device-auth login** — ships as the **`forseti-unix` client workspace** (under `forseti-unix/`), packaged for GNU Guix. On a Guix System you wire it in with one service plus the system-wide name-service-switch; everything else (the daemon account, the runtime directories, the `pam_mkhomedir` session entry, the nscd module load) is handled by the service.

The package and service split across two places:

- The **`forseti-unix`** package (`forseti-unixd`, `libnss_forseti.so.2`, `forseti_ssh_authorizedkeys`) lives in the **panther** channel as `forseti-unix` in `(px packages authentication)`. It carries the generated ~190-crate set so it builds offline; the earlier in-repo stub couldn't and has been removed.
- `infra/guix/forseti-unix-service.scm` — `forseti-unix-service-type` (defaults to panther's package), plus the ready-made `%forseti-name-service-switch` and `%forseti-nscd-caches` values you drop into your `operating-system`.

Minimal `operating-system` wiring:

```scheme
(use-modules (gnu) (gnu services ssh)
             (px packages authentication) ; the package
             (forseti-unix-service))      ; the service + nss/nscd helpers

(operating-system
  ;; …
  ;; Chain `forseti' after `files' for passwd/group. REQUIRED — without this
  ;; nscd loading the module does nothing; nsswitch must list it.
  (name-service-switch %forseti-name-service-switch)
  (services
   (cons*
    (service forseti-unix-service-type
             (forseti-unix-configuration
              (server-url "https://id.example.com")
              (host-id "host-abc")          ; from `/admin/hosts` enrollment
              ;; The one-time secret reveal, in a forseti:forseti 0600 file.
              (host-secret-file "/var/lib/forseti/host-secret")))
    (service openssh-service-type
             (openssh-configuration
              ;; HARD PRECONDITION: pam_mkhomedir only runs under PAM. Without
              ;; `use-pam? #t' an SSH login never creates a home directory.
              (use-pam? #t)
              ;; Device and offline login run as keyboard-interactive, which is
              ;; off by default.
              (challenge-response-authentication? #t)
              (extra-content
               #~(string-append
                  "AuthorizedKeysCommand "
                  #$(file-append forseti-unix "/bin/forseti_ssh_authorizedkeys")
                  "\nAuthorizedKeysCommandUser forseti\n"))))
    ;; Lower nscd's passwd/group positive TTL so it doesn't shadow the daemon's
    ;; own cache TTL with a long stale window.
    (modify-services %base-services
      (nscd-service-type config =>
        (nscd-configuration (inherit config) (caches %forseti-nscd-caches))))
    ;; … the rest of %base-services / %desktop-services
    )))
```

The credential from step 3 above (`host_id` + `host_secret`, the one-time reveal at `/admin/hosts`) goes into the `forseti-unix-configuration`: `host_id` into `host-id`, the secret into a file named by `host-secret-file` (owned by `forseti`, mode `0600`). The service renders `/etc/forseti/unixd.toml` from those fields (a world-readable link into the store), runs `forseti-unixd` as the unprivileged `forseti` user, and adds the NSS module to nscd. An inline `host-secret` field also works, but `unixd.toml` is a store item, so the secret is readable by every local user through `/gnu/store`; a host configured that way should rotate its secret and move to `host-secret-file`. `host-secret-file` needs a `forseti-unix` package whose daemon reads `host_secret_file`; an older daemon ignores the key. See [`infra/guix/README-linux-auth.md`](https://github.com/franzos/forseti/blob/master/infra/guix/README-linux-auth.md#host-secret) and the header comment block in `infra/guix/forseti-unix-service.scm` for the full mechanism notes.

**Host config** — the daemon's flat TOML at `/etc/forseti/unixd.toml` (offline-auth keys are listed under [Offline authentication](#offline-authentication)):

| Key                | Type   | Default                       | Description                                                                                                  |
|--------------------|--------|-------------------------------|--------------------------------------------------------------------------------------------------------------|
| `server_url`       | string | (required)                    | Forseti base URL. A plain `http://` URL to a non-loopback host is accepted but logged as an error at startup. |
| `host_id`          | string | (required)                    | Host id from `/admin/hosts` enrollment.                                                                       |
| `host_secret`      | string | `""`                          | Host secret inline. Exclusive with `host_secret_file`.                                                        |
| `host_secret_file` | string | unset                         | Path to a file holding the host secret; trailing whitespace is stripped. The daemon refuses to start when the file is empty, has any group or other permission bit, or when `host_secret` is also set. On Guix System use `/var/lib/forseti/host-secret`; `/etc/forseti` is a link into the store. |
| `socket_path`      | string | `/run/forseti/unixd.sock`     | Unix socket the daemon listens on. The NSS, PAM and `AuthorizedKeysCommand` clients have the default path compiled in, so with any other path nothing on the host resolves. |
| `cache_db`         | string | `/var/cache/forseti/unixd.db` | Lookup cache. Expired "not found" answers are pruned every 60 s and capped at 10,000 rows.                    |
| `cache_ttl_secs`   | u64    | `3600`                        | How long a cached lookup is served. When the server call fails with a transport error or a `5xx`, a cached entry is served for up to `offline_max_lifetime_secs` instead, and so does a `429`; any other `4xx` answer (revoked host) that arrives within 1.5 s serves nothing stale. When the server takes longer than that, a lookup with such an entry answers from it after 1.5 s, whatever the server says later; a successful answer within `request_timeout_secs` (default 3) replaces the entry, a late failure or refusal is only logged. A lookup without one waits for the server, but the NSS client gives up after 2 s, so it comes back absent. |
| `min_id`           | u32    | `1`                           | Lowest uid/gid accepted from the server; entries below it are dropped. The default only rejects uid/gid 0; setting it to the bottom of the deployment's id bands (`uid_base`, `gid_base`, `group_gid_base`) is recommended. |
| `max_id`           | u32    | `0`                           | Highest uid/gid accepted from the server; `0` means no upper limit.                                           |

**End to end:** `infra/guix/run-system-test.scm` boots a Guix System VM with this checkout and checks `getent`, `id`, key-based `ssh` into a `pam_mkhomedir` home, device and offline sign-in and a stopped daemon, against a mock resolver. It needs KVM and isn't part of CI. The smoke procedure against a live server is in `infra/guix/README-linux-auth.md`.

**A `forseti-unixd` outage denies Forseti users but never your local ones.** The service installs `pam_forseti.so` as the *sole arbiter* of the account stack for Forseti (NSS-only) accounts with an explicit control map. When the daemon is unreachable, a Forseti user's `account` check returns `PAM_AUTHINFO_UNAVAIL`, which the control map maps to `die` — they **cannot log in** (fail-closed). A local account (root and friends) is any name in the host's `/etc/passwd`. The module reads that file before it asks the daemon, in the `auth` and the `account` phase and in `setcred`, and returns `PAM_IGNORE` for such a name, so it falls through to `pam_unix` and **logs in normally** (fail-open), with a password or, for a key-only account, without one set. If the module can't read `/etc/passwd` it treats every name as a Forseti one. So an outage fails closed for Forseti users and fail-open for local ones — you don't get locked out of your own boxes, but a directory outage does stop directory-backed logins. The exact PAM control-map detail is in [`infra/guix/README-linux-auth.md`](https://github.com/franzos/forseti/blob/master/infra/guix/README-linux-auth.md).

**A name in the host's `/etc/passwd` never gets central data.** For such a name `forseti-unixd` serves no passwd entry (by name or by uid), drops it from enumeration and from group member lists, has the `AuthorizedKeysCommand` helper print no keys, starts neither a device login nor an offline-passphrase login, and answers the PAM account check with "not a Forseti user". The comparison is by name, and there is no override. A central account whose uid belongs to a local account is dropped from name, uid and enumeration lookups as well, so it can't log in on that host. While the daemon can't read `/etc/passwd` it refuses keys and logins for every name; name lookups keep working. Groups work the same way against `/etc/group`: a central group whose name or gid exists there is not served, by name, by gid or in enumeration, and neither is a passwd entry whose primary gid is a local gid. While the daemon can't read `/etc/group` it serves no central groups. This needs a `forseti-unix` package whose daemon carries this check.

**Only root and the daemon's user get SSH keys.** The daemon reads the connecting uid from the socket and answers a key lookup only for uid 0 and its own uid (`forseti` under the Guix service); any other uid gets no keys. sshd runs the helper as `AuthorizedKeysCommandUser`, so that must be `root` or the daemon's user, otherwise every key login fails. Every other uid gets fixed limits, with no config key: at most 16 open connections per uid and 96 for all of them together, which leaves 32 of the 128 slots to root and the daemon's user (sshd's PAM stack, nscd, the key helper). A connection over the limit is closed unanswered and the lookup comes back absent. Those uids also get 120 lookups per minute each that miss the cache; past that the daemon answers from the cache (up to `offline_max_lifetime_secs` old) or absent, without asking the server. Both limits count the uid that connects to the socket: a lookup a root process makes on a user's behalf, such as nscd under the Guix service or a setuid-root `sudo` or `su` resolving a name, arrives as uid 0 and is exempt. A response the peer doesn't read within 10 s closes the connection.

## Offline authentication

The [device-auth login](#enabling-pam-login-device-auth) above needs the network — it drives a browser device grant against Forseti. **Offline authentication** is an opt-in fallback for the case where a host's daemon is *up but cannot reach Forseti* (a laptop on a plane, a datacenter partition, Forseti maintenance): the host authenticates the user at the terminal against a **dedicated offline passphrase** they set earlier while online. Online device-auth is always preferred and always wins; offline is only offered when the server is genuinely unreachable.

This is **not** the same as the daemon being down. A `forseti-unixd` outage stays fail-closed (above) — offline auth needs the daemon running to verify the passphrase. It only kicks in on *server-unreachable, daemon-up*: a transport error, a `5xx`, or another unexpected status from the server's `device/init`. When the server hangs instead of failing, the passphrase prompt appears after the daemon's 8 s timeout. Over ssh the prompt needs [keyboard-interactive authentication](#enabling-pam-login-device-auth). A `404` (not a Forseti user on this host), a `429` (rate limited, denied with `rate_limited`) and a refusal are server answers and never offer the offline prompt. A refusal is a `401` or `403`: the server does not accept this host's credentials, for example after the host is revoked. On a refusal the host denies the login with `refused`, the account check answers "not a Forseti user" without consulting its cache, and the stored offline passphrases stay on the host, so a later real outage still allows offline login. Upgrade the server before the hosts: the server answers a database outage with `503`, while an older server answers it with `401`, which a newer `forseti-unixd` reads as a refusal.

**How a user enables it.** While online, the user sets a passphrase at `/settings/offline-access` in their dashboard. It must be **at least 8 characters** and is **separate from their Forseti account password** — it's a dedicated offline credential, never the primary one. Forseti stores only an Argon2id verifier (m=64 MiB, t=3, p=1); enrolled hosts pull it on an interval and re-pepper it locally. Clearing the passphrase there withdraws it from every host on their next sync.

**Each user's first login on a host must be online.** A host is provisioned offline verifiers only for the accounts it has already seen: a user's verifier is served to a given host only after that user has completed an online device-auth login *on that host*. On a freshly enrolled host every user therefore has to log in once while the host can reach Forseti; every later login on that host can fall back to offline, within the lifetime cap described under **Revocation latency** below. The point is to bound what a compromised or decommissioned-but-unrevoked host can walk away with: an offline-crackable corpus for the people who actually use that host, not for the whole org. The record is per host and does not expire on its own (expiring it would lock a returning user out of a partitioned host), so withdrawal is deleting the host, disabling the account, or de-scoping it, exactly as with any other verifier.

**`force_mfa` hosts refuse offline auth.** A host enrolled with `force_mfa` is provisioned **zero** offline verifiers — it always requires the network to log a user in. This is deliberate: it closes the AAL2-downgrade where a user could skip their second factor simply by going offline. If you depend on MFA at a host, leave `force_mfa` on and accept that a partition means no terminal login there.

**Reduced guarantee — state it plainly.** Offline auth is a weaker control than online device-auth, by construction. The host keeps its HMAC pepper in a `0600` file, so a **stolen host disk** *or* a **stolen server DB** permits an offline brute-force of the passphrase — bounded only by the Argon2id work factor times the passphrase's entropy. That's the whole reason for the 8-character floor. The per-user host lockout (`offline_lockout_max`) defends **live terminal guessing only**, not someone who walks off with the disk. TPM sealing (M3b) — which makes the verifier uncheckable off the host and is the planned hardening — is **not** in this release. Until then, treat a host that holds offline verifiers as carrying brute-forceable secrets at rest, and keep offline passphrases strong.

**Revocation latency.** Disabling an account stops new logins; an SSH session that is already open stays open until it ends or is killed on the host. Each provisioned verifier carries a TTL (`offline_ttl_hours`, default 24). A disabled, de-scoped, deleted, or passphrase-cleared user drops off the host's next pull — but on a *fully partitioned* host that pull may not happen, so the worst-case window between disabling an account and its offline credential becoming unusable is **≈ `offline_ttl_hours`**. A second hard cap (`offline_max_lifetime_secs` on the host, default 168h) counts from the user's last successful device login on that host, not from the last sync: neither a successful sync nor a successful offline login extends it, and once it has passed the daemon doesn't offer the offline prompt. A user who only logs in with SSH keys needs a device login on the host within that window to keep the offline passphrase usable there. A credential the server withdraws and later ships again (for example after the passphrase is cleared and set again) starts a new lifetime from the sync that delivers it. This needs a `forseti-unix` package whose daemon counts the cap this way. Offline-auth attempts are queued on the host and flushed into the server audit log on reconnect — so the events aren't lost, just delayed until the partition heals. The host queue keeps the newest 10,000 events; past that the daemon drops the oldest and logs a warning.

The full mechanism (the server-unreachable trigger, the gate, the host keystore, the explicit non-goals) is in [`docs/dev/flows.md` → POSIX offline auth](https://github.com/franzos/forseti/blob/master/docs/dev/flows.md#posix-offline-auth-passphrase-server-unreachable).

**Server config** — `[posix]`:

| Key                          | Type | Default | Description                                                                                                      |
|------------------------------|------|---------|----------------------------------------------------------------------------------------------------------------|
| `offline_auth_enabled`       | bool | `true`  | Master switch. When off, no verifiers are provisioned and `/settings/offline-access` 404s.                       |
| `offline_ttl_hours`          | u64  | `24`    | TTL stamped on each provisioned verifier. Bounds the offline window since the host's last poll — and the worst-case disable-to-revocation latency on a partitioned host. |
| `offline_max_lifetime_hours` | u64  | `168`   | Accepted and not read by the server; the host daemon enforces the cap with its own `offline_max_lifetime_secs` (below). |
| `offline_min_len`            | usize| `8`     | Passphrase length floor, enforced server-side. Never honoured below the hard wall of 8.                          |

**Host config** — the `forseti-unix` client's flat TOML (rendered by the Guix service into `/etc/forseti/unixd.toml`):

| Key                        | Type   | Default                          | Description                                                                                      |
|----------------------------|--------|----------------------------------|--------------------------------------------------------------------------------------------------|
| `credentials_db`           | string | `/var/lib/forseti/credentials.db`| Path to the `forseti-unixd`-owned `0600` offline keystore (re-peppered verifiers, lockout, audit queue, host pepper). |
| `offline_lockout_max`      | u32    | `5`                              | Consecutive offline failures before a per-user lockout (live-guessing defence only).             |
| `offline_poll_secs`        | u64    | `300`                            | How often the daemon pulls the current verifier set and flushes queued audit events.             |
| `offline_max_lifetime_secs`| u64    | `604800`                         | Host-side hard ceiling on offline login, counted from the user's last successful device login on this host; syncs and offline logins don't extend it. Mirror of the server's `offline_max_lifetime_hours`. Also the age limit for cached lookups served while the server is unreachable (see `cache_ttl_secs`). |
