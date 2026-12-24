# Forseti Linux auth on Guix System

This directory packages the `forseti-unix` client workspace for GNU Guix and
provides the service that wires it into a Guix System.

- The `forseti-unix` package — builds the cargo workspace under
  `../../forseti-unix` into:
  - `sbin/forseti-unixd` — the daemon
  - `bin/forseti_ssh_authorizedkeys` — the sshd `AuthorizedKeysCommand` helper
  - `lib/libnss_forseti.so.2` — the NSS module (dlopened by nscd)

  It lives in the **panther** channel as `forseti-unix` in
  `(px packages authentication)` (the E1 stub that used to live in
  `forseti-unix.scm` here is gone — it had no vendored crates and could not
  build offline).
- `forseti-unix-service.scm` — `forseti-unix-service-type` (defaults to
  panther's `forseti-unix`), plus `%forseti-name-service-switch` and
  `%forseti-nscd-caches` for the `operating-system`.

## Build

```sh
# The service module imports the package from panther, so load both trees:
guix build -L ~/git/panther -L infra/guix forseti-unix
```

> **Dependency-graph note.** Under `cargo-build-system` the ~190-crate
> dependency graph must be supplied as `#:cargo-inputs` (one Guix package per
> crate, vendored offline). Panther's `forseti-unix` carries that generated
> crate set, so it builds offline. The retired E1 stub in this directory did
> not — it left `#:cargo-inputs` empty and stopped at cargo's offline crate
> resolution — which is why the package now lives in panther.

## Host secret

`forseti-unix-configuration` takes exactly one of two fields; setting both or
neither is a configuration error at `guix system` time.

- `host-secret-file` (recommended): path to a file holding the host secret.
  The service writes only the path into `/etc/forseti/unixd.toml`
  (`host_secret_file`), so the secret stays out of `/gnu/store`. Create the
  file out of band at `/var/lib/forseti/host-secret` (the activation creates
  `/var/lib/forseti` as `forseti:forseti 0700`; `/etc/forseti` is a link into
  the read-only store and can't hold it), owned by `forseti:forseti` with mode
  `0600`. The daemon strips trailing whitespace from the contents and refuses
  to start when the file is empty or has any group or other permission bit.

  ```sh
  # as root, after the first reconfigure created /var/lib/forseti
  install -m 0600 -o forseti -g forseti /dev/null /var/lib/forseti/host-secret
  printf '%s\n' '<secret>' > /var/lib/forseti/host-secret
  ls -l /var/lib/forseti/host-secret   # -rw------- forseti forseti
  ```

- `host-secret`: the secret inline. `unixd.toml` is built with `plain-file`,
  so the secret is readable by every local user through `/gnu/store`.

`host-secret-file` needs a `forseti-unix` package whose daemon reads
`host_secret_file`; an older daemon ignores the key and starts with an empty
secret, so every lookup fails authentication. A host that had its secret
inline has it in the store: rotate it in **Admin → Hosts** and move the new
one into the file.

## The service, in one diagram

```
operating-system
├─ name-service-switch  = %forseti-name-service-switch   (files → forseti)
└─ services
   ├─ forseti-unix-service-type
   │   ├─ nscd-service-type        ← adds forseti-unix pkg to name-services
   │   │                             (THIS makes nscd dlopen the .so)
   │   ├─ account-service-type     ← forseti:forseti (unprivileged)
   │   ├─ etc-service-type         ← /etc/forseti/unixd.toml (link into
   │   │                             the store, world-readable)
   │   ├─ activation-service-type  ← /run/forseti 0755, /var/cache/forseti 0700
   │   │                             owned forseti:forseti
   │   ├─ pam-root-service-type    ← account control map (fails CLOSED on
   │   │                             daemon-down) + auth device and offline
   │   │                             sign-in, both before pam_unix.so +
   │   │                             optional pam_mkhomedir.so on session stack
   │   │                             (homes are created 0700)
   │   └─ shepherd-root-service-type ← forseti-unixd as forseti:forseti
   ├─ openssh-service-type (use-pam? #t + AuthorizedKeysCommand +
   │                          challenge-response-authentication? #t)
   └─ nscd-service-type override (caches = %forseti-nscd-caches, TTL 60s)
```

`files` comes before `forseti`, so a local `/etc/passwd` account wins name
resolution. The daemon also refuses every name present in `/etc/passwd`: no
passwd entry, no group membership, no SSH keys, no device or offline login, so
a central account that shares a local name is never served on that host.

## Auth stack (device and offline sign-in)

On `login` and `sshd` the service puts `pam_forseti.so` in front of the
inherited `auth` modules:

```
auth [success=done new_authtok_reqd=done default=ignore] pam_forseti.so
auth required pam_unix.so   # inherited tail
```

It has to come before `pam_unix.so`. A Forseti user has no `/etc/shadow` entry,
so `pam_unix` always fails for them, and a failed `required` module can't be
overridden by a later success. Anything but a successful sign-in is ignored and
falls through to `pam_unix.so`, so a local user gets the normal password prompt.

sshd only shows a PAM conversation (the code, the prompt to press Enter, the
offline passphrase prompt) for keyboard-interactive authentication. Set
`(challenge-response-authentication? #t)` in the `openssh-configuration`: the
default is `#f`. Without it browser sign-in can't complete over ssh, and offline
sign-in only works through password authentication, if that is on. Key logins
don't need it.

On a console, `login` gives the whole sign-in 60 seconds, so a browser approval
has to arrive within that.

A successful Forseti sign-in ends the auth stack. A module after it, such as a
`required` TOTP or U2F entry of your own, doesn't run for Forseti users.

## Account-stack invariant (fail-closed on daemon outage)

The service prepends `pam_forseti.so` onto each target's `account` stack with an
explicit control map and treats it as the **sole arbiter** for Forseti users:

```
account [success=done perm_denied=die authinfo_unavail=die default=ignore] pam_forseti.so
account required pam_unix.so   # inherited tail
```

- **Allowed** Forseti user → `PAM_SUCCESS` → `done` (clears).
- **Denied** Forseti user → `PAM_PERM_DENIED` → `die` (hard deny).
- **Daemon unreachable** → `PAM_AUTHINFO_UNAVAIL` → `die` (**fails closed** — a
  Forseti user cannot log in while `forseti-unixd` is down).
- **Local user** (a name in the host's `/etc/passwd`) → `PAM_IGNORE` → falls
  through to `pam_unix.so`. The module reads the file before it asks the daemon,
  so **local accounts log in as usual during an outage**, with or without a
  password set. If it can't read the file, it treats every name as a Forseti one.
- **Unknown to the daemon** (daemon up) → `PAM_IGNORE` → falls through to
  `pam_unix.so`.

The fail-closed decision on a daemon outage is made by `pam_forseti.so`, not
left to the inherited `required pam_unix.so`. `pam_unix` still denies a central
account that `pam_forseti.so` passes over with `PAM_IGNORE` (a removed or
out-of-scope account): a name NSS cannot resolve gives `PAM_USER_UNKNOWN`, and
a name NSS resolves (the forseti NSS module emits `x` in the passwd field) with
no `/etc/shadow` entry gives `PAM_AUTHINFO_UNAVAIL`. The stack must not set
`broken_shadow` on `pam_unix.so`: it turns that `PAM_AUTHINFO_UNAVAIL` into
success, so a removed central account would pass the account phase. You do
**not** need to add any trailing deny module of your own.

## VM test

`run-system-test.scm` boots a Guix System VM with this checkout and a mock
resolver. It checks `getent`, `id`, key-based `ssh` into a new home, device and
offline sign-in, and with the daemon stopped local logins and the refusal of a
Forseti user. The real console `login` is only driven for a local user. It needs
KVM and a panther checkout, and doesn't run in CI:

```sh
guix repl -L <panther> -L infra/guix infra/guix/run-system-test.scm
```

## Smoke test against a live server

This one needs a Forseti server with an enrolled host.

### 1. A minimal `operating-system`

```scheme
(use-modules (gnu) (gnu services base) (gnu services ssh)
             (px packages authentication)
             (forseti-unix-service))
(use-service-modules base networking ssh)

(operating-system
  (host-name "forseti-vm")
  (timezone "Etc/UTC")
  (locale "en_US.utf8")
  (bootloader (bootloader-configuration (bootloader grub-bootloader)
                                        (targets '("/dev/vda"))))
  (file-systems (cons (file-system (mount-point "/")
                                   (device "/dev/vda1")
                                   (type "ext4"))
                      %base-file-systems))
  (users %base-user-accounts)

  ;; (E2 point 2) Chain `forseti' after `files' for passwd/group. REQUIRED:
  ;; nscd loading the module is inert unless nsswitch routes lookups to it.
  (name-service-switch %forseti-name-service-switch)

  (services
   (cons*
    (service forseti-unix-service-type
             (forseti-unix-configuration
              (server-url "https://id.example.com")
              (host-id "host-abc")
              (host-secret-file "/var/lib/forseti/host-secret")
              (cache-ttl 300)))

    (service dhcpcd-service-type)
    (service openssh-service-type
             (openssh-configuration
              ;; HARD PRECONDITION: pam_mkhomedir runs only under PAM. With
              ;; use-pam? #f the SSH session never enters the PAM session
              ;; stack and NO home directory is created — the user logs into a
              ;; missing $HOME. This must be #t.
              (use-pam? #t)
              ;; Off by default. Browser and offline sign-in need it.
              (challenge-response-authentication? #t)
              (password-authentication? #f)
              ;; The command user is the daemon's own (or root): forseti-unixd
              ;; returns no keys to any other uid.
              (extra-content
               #~(string-append
                  "AuthorizedKeysCommand "
                  #$(file-append forseti-unix "/bin/forseti_ssh_authorizedkeys")
                  "\nAuthorizedKeysCommandUser forseti\n"))))

    ;; (E2 point 1, TTL) Lower nscd passwd/group positive TTL to 60s so nscd
    ;; doesn't shadow the daemon's TTL with a long stale window.
    (modify-services %base-services
      (nscd-service-type config =>
        (nscd-configuration (inherit config)
                            (caches %forseti-nscd-caches)))))))
```

Build and boot the VM:

```sh
guix system vm -L infra/guix /path/to/this-config.scm
# run the resulting script with a forwarded ssh port, e.g.
./$(guix system vm -L infra/guix config.scm) \
    -nic user,model=virtio-net-pci,hostfwd=tcp::10022-:22
```

### 2. Enroll + provision (Forseti side, on the server)

1. **Admin → Hosts → New**: enroll the VM as a host. Copy the one-time
   `host_id:secret`. Put `host_id` into the config's `host-id`, write the
   secret into the VM's `/var/lib/forseti/host-secret` (`forseti:forseti`, mode
   `0600`, see [Host secret](#host-secret)), then rebuild the VM.
2. **Admin → POSIX**: provision a Kratos identity into a POSIX account
   (uid/gid/shell/home) and add an SSH public key for it.

### 3. Smoke steps (on the booted VM)

```sh
# NSS resolution via the daemon:
getent passwd <user>          # uid/gid/shell/home from Forseti
getent group  <group>
id <user>                     # Forseti-supplied group membership

# sshd: key comes from AuthorizedKeysCommand; session creates the home dir.
ssh -p 10022 -i <user-key> <user>@localhost
#   → first login lands in a pam_mkhomedir-created $HOME (from /etc/skel, 0700)

# PAM precondition assertions (Guix has no /etc/ssh/sshd_config, so name the file):
sshd -T -f "$(herd configuration sshd)" | grep -iE 'usepam|kbdinteractive'
#   MUST print: usepam yes, kbdinteractiveauthentication yes
```

### 4. Teardown / negative check

```sh
# In Forseti admin: revoke the host OR delete/disable the identity.
# On the VM, drop the nscd cache so the change is visible immediately:
nscd -i passwd
nscd -i group
getent passwd <user>          # → no result; resolution has stopped
```

### Failure modes worth knowing

- `getent` empty but daemon up → check nsswitch lists `forseti`
  (`%forseti-name-service-switch`) AND that nscd has the module
  (`herd status nscd`; the package must be in nscd's `name-services`).
- `ssh` accepts the key but `$HOME` missing → `use-pam?` is not `#t`, so
  `pam_mkhomedir` never ran. The `sshd -T` check above confirms.
- `ssh` without a key is refused and shows no code or passphrase prompt →
  `challenge-response-authentication?` is not `#t`.
- a central user resolves to a local uid and gets no keys or login → the name
  is in `/etc/passwd`; the daemon serves nothing for it. Keys and logins
  refused for every user → the daemon can't read `/etc/passwd` (log line
  `local passwd file unusable`).
- daemon won't start → it refuses to run as root and refuses a
  group/world-writable socket dir. `herd status forseti-unixd` and the log at
  `/var/log/forseti-unixd.log`; the activation gexp must have created
  `/run/forseti` as `forseti:forseti 0755`.
