# Real-Linux NSS/PAM/sshd harness

Proves the `forseti-unix` client actually works on a stock Linux distro: a
Debian container with the client installed resolves and logs in a
Forseti-provisioned POSIX account through the real glibc NSS → daemon →
resolver chain, with sshd's `AuthorizedKeysCommand` and `pam_mkhomedir` in the
loop. This is the **foreign-distro / M4 path** — the honest "someone else's
glibc and init" case. Guix-System wiring (nscd-dlopen, the Shepherd service,
`pam-root-service-type`) is verified separately by a marionette VM test
(future); this harness does not cover it.

## What it asserts

1. `getent passwd <user>` resolves the Forseti account with the correct
   uid/gid/home/shell — the NSS module loads and resolves.
2. `id <user>` works, and `id -G <user>` lists the gid of the seeded team, which comes from the module's `initgroups` hook.
3. `ssh -i <key> <user>@localhost` succeeds via `AuthorizedKeysCommand`, landing
   in a `$HOME` that `pam_mkhomedir` created.
4. **Local account guard:** a second seeded central account (`linuxclash`)
   carries the same key as the first. Before a local account of that name
   exists it resolves and is served the key; after the entrypoint appends
   `linuxclash` to `/etc/passwd`, `forseti_ssh_authorizedkeys linuxclash` prints
   nothing, `ssh` as `linuxclash` with that key is refused, and the same key
   still logs `linuxtester` in (control).
5. **PAM stack:** `pamtester` drives `pam_forseti.so` under the shipped control maps (`forseti-test.pam`). A local user without a password (`linuxnopass`) passes the account phase and `setcred`, a local user with one (`linuxpass`) signs in with it, a wrong or missing password is refused, and `linuxtester` passes the account phase. With `pam_deny.so` behind `pam_forseti.so`, `setcred` reaches it for `linuxnopass` and succeeds before it for `linuxtester`.
6. **Daemon stopped:** local `getent passwd root` still works, `getent passwd <user>` returns empty (no hang), and `ssh` fails fast. The local PAM checks of step 5 give the same results, and `pam_forseti.so` denies `linuxtester` in the account phase.

Device and offline login aren't covered: they need a browser approval or a provisioned verifier.

## Topology

- Forseti runs **on the host** (`cargo run`), internal resolver on
  `0.0.0.0:8081` (`config.toml` `[internal] bind`). The playground
  (Kratos/Hydra/Postgres) runs via the usual compose.
- The test container reaches Forseti at `host.containers.internal:8081` via
  `podman run --add-host=host.containers.internal:host-gateway`.
- The client is built **inside the container** against Debian's glibc — the
  foreign-distro case, not the Guix build.

## Prereqs (same convention as `make e2e`)

The harness does **not** bring the stack up. Have both running first:

```bash
podman-compose -f infra/docker-compose.yml up -d
guix shell -m manifest.scm -- cargo run        # serves :3000 and the :8081 resolver
```

Wait for `http://localhost:3000/healthz`.

## One command

`make` isn't on PATH outside a guix shell on this host, so:

```bash
guix shell make -- make test-linux-host
```

That target: seeds `forseti.db` (host enrollment + two POSIX accounts sharing
one ssh key, a team with `linuxtester` in it, ephemeral keypair), builds the image, runs the container with the
privkey mounted and host_id/secret/users in env, captures the exit code, then
unseeds and removes the container. Exit 0 means all six assertions passed.

## Pieces

| File | Runs | Does |
|---|---|---|
| `Containerfile` | build | stage1 builds `forseti-unix/` (Debian glibc); stage2 = Debian + sshd + PAM + nscd + pamtester, the 4 artifacts installed, NSS/PAM/sshd wired, `forseti` user created |
| `forseti-test.pam` | container | PAM service `forseti-test`: `pam_forseti.so` before `pam_unix.so` with the control values of `infra/guix/forseti-unix-service.scm` |
| `entrypoint.sh` | container | runtime dirs + config, start nscd/daemon/sshd, create the local users, run the 6 assertions (PASS/FAIL per step, non-zero on any failure) |
| `seed.sh` | host | ephemeral ed25519 key; random secret; `sha256_hex(secret)`; `INSERT OR REPLACE` the rows via `guix shell sqlite`; write `.seed.env` |
| `unseed.sh` | host | delete the seeded rows + ephemeral keys |

## Helper targets

```bash
guix shell make -- make linux-test-build     # just build the image
guix shell make -- make linux-test-seed      # just seed forseti.db
guix shell make -- make linux-test-unseed    # just clean up
```

## Notes / gotchas

- **nscd is used** (mirroring Guix's nscd-dlopen path): the entrypoint creates
  `/run/nscd`, starts `nscd`, and invalidates `passwd`/`group` before each
  lookup. If nscd won't stay up it falls back to direct glibc loading and
  prints `USE_NSCD=0` — still a valid exercise of the `.so`, just without the
  cache layer. The run log states which path was used (`USE_NSCD=1` is the
  verified default here).
- **uid/gid must be inside the container's mapped id range.** Under rootless
  podman the user namespace maps gid 0 and one `/etc/subgid` block (typically
  `0..65535`); a gid *outside* it makes the kernel reject sshd's
  `setgroups()` at login with `EINVAL` — login fails even though `getent`/`id`
  resolve fine. So the defaults are `TEST_UID=60001`/`TEST_GID=60002` (high
  enough to dodge Debian's local accounts, low enough to stay mapped), not the
  1000000+ production base. For a rootful run, or with an extended `--gidmap`,
  override `TEST_UID`/`TEST_GID` to the real range.
- **PAM account stack.** Debian's `common-account` runs `pam_unix`, which
  returns `authinfo_unavail` for an NSS-only account (resolved by NSS, no
  shadow entry) and then trips `pam_deny`
  ("Access denied by PAM account configuration"). The image prepends
  `account sufficient pam_succeed_if.so uid >= 1000 quiet` to `/etc/pam.d/sshd`
  so NSS-resolved users clear the account phase; pubkey-only auth via
  `AuthorizedKeysCommand` is the real gate. sshd in this image doesn't use
  `pam_forseti.so`; only the `forseti-test` service does.
- **The host secret is hashed as plain `sha256_hex(secret)`** — single-pass
  SHA-256, lowercase hex — matching the server's `hash_token`. Not bcrypt, not
  salted.
- **Unscoped host** (`allowed_gid` NULL): resolves any enabled account by name
  and serves its `authorized_keys`; directory *enumeration* returns empty.
  The harness seeds a `user`-kind primary-group row alongside the account
  (real provisioning does this too) so the primary gid resolves by name.
- The seeded ssh key + env file under `infra/linux-test/.seed-keys/` and
  `.seed.env` are gitignored and regenerated each run.
