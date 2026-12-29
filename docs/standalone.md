# Standalone quickstart

For operators installing Forseti standalone: the build with the native identity backend and the built-in OAuth server, so there's no Kratos and no Hydra to run. It takes a fresh install to a first admin sign-in. What this build does differently from the one with Ory is in [Comparing the builds](./feature-comparison.md).

The short version: install it, let `forseti-config init --standalone` write `config.toml`, start it, then register the admin and enrol a second factor.

## Install

Every [release](https://github.com/franzos/forseti/releases/latest) carries the standalone build as a tarball for x86_64 and aarch64 Linux (glibc), a `.deb` and an `.rpm` for x86_64, and a container image. They all have `standalone` in the name; the files without it are the build with Ory.

```bash
curl -L -o forseti.tar.gz https://github.com/franzos/forseti/releases/latest/download/forseti-standalone-x86_64-unknown-linux-gnu.tar.gz
tar -xzf forseti.tar.gz
cd forseti-standalone-x86_64-unknown-linux-gnu
```

The packages install `/usr/bin/forseti`, `/usr/bin/forseti-config` and a systemd unit, `forseti.service`, and create a `forseti` user with `/etc/forseti` and `/var/lib/forseti`. The unit is installed but not enabled. They conflict with the `forseti` package, which installs the same paths:

```bash
sudo apt install ./forseti-standalone_0.2.45-1_amd64.deb      # Debian, Ubuntu
sudo dnf install ./forseti-standalone-0.2.45-1.x86_64.rpm     # Fedora, RHEL, openSUSE
```

The container image is a tag of the same repository:

```bash
podman pull ghcr.io/franzos/forseti:standalone         # or :0.2.45-standalone
```

Check which build you have:

```bash
$ forseti --version
forseti 0.2.45 (identity: native, oauth: native)
```

The binary links dynamically against `libpq`; on a bare host install `libpq5` (Debian, Ubuntu) or `libpq` (most other distros). The packages and the image bring it along.

## Configure

`forseti-config init --standalone` writes a complete `config.toml` with generated secrets, readable only by the user who runs it. It never overwrites an existing one.

```bash
./forseti-config init --standalone \
  --forseti-url https://accounts.example.com \
  --smtp-uri 'smtp://noreply%40example.com:password@smtp.example.com:587' \
  --admin-email you@example.com
```

From the tarball it's `./forseti-config`; the package puts it on the `PATH`. There, run it as the service user: `sudo -u forseti forseti-config init --standalone ... --forseti-out /etc/forseti/config.toml`. A value you leave out becomes a `CHANGEME_*` placeholder, and the command lists it. This checks the file, and lists every missing key at once:

```bash
./forseti-config check --standalone --forseti-config config.toml
```

What it writes, and what to know about each section:

- **`[self].url`** is where browsers reach Forseti, and it's the OAuth issuer: a bare `http` or `https` origin with no path. Every token carries it as `iss`, so treat it as fixed once clients are registered. `[self].bind` is `127.0.0.1:3000` unless you pass `--listen`.
- **`[proxy]`** is there when the URL is https, because Forseti serves plain HTTP and needs a [reverse proxy](./operator-guide-proxy.md) for TLS. `trust_forwarded_for = true` makes the proxy's `X-Forwarded-For` the client address, so only the proxy may reach Forseti's port; see [`[proxy]`](./operator-guide-configuration.md#proxy--reverse-proxy-trust).
- **`[security].cookie_secret`** is key material: it encrypts stored TOTP secrets and seals the token signing key. Back it up with the database. Losing it is described in [`cookie_secret` is key material](./operator-guide-native.md#cookie_secret-is-key-material).
- **`[brand].name`** is on every page; `--brand-name` sets it. Logo and colours are optional; see [`[brand]`](./operator-guide-configuration.md#brand).
- **`[email]`** is required: verification and recovery codes go out by mail, and without them nobody can finish registering. The other providers (`lettermint`, `postmark`, `sendgrid`) are in the [configuration reference](./operator-guide-configuration.md#email).
- **`[admin].allowed_emails`** lists who may open `/admin`. With the list empty, nobody can.
- **`[database].url`** is `sqlite://data/forseti.db`, relative to the working directory. `data/` also gets `webhook-signing-key.pem` on the first start, so there's one directory to back up. `--forseti-db-url` takes Postgres; see [`[database]`](./operator-guide-configuration.md#database).

Forseti reads `./config.toml`, or the file `FORSETI_CONFIG_PATH` names. `config.example.toml` documents every other key; its `[kratos]` and `[hydra]` sections are not read on this build.

## Start it and register the first admin

From the tarball, in a directory your user can write to:

```bash
./forseti
```

With the package:

```bash
sudo systemctl enable --now forseti
sudo -u forseti FORSETI_CONFIG_PATH=/etc/forseti/config.toml forseti healthcheck && echo ok
```

The unit reads `/etc/forseti/config.toml` and keeps its data in `/var/lib/forseti`. Environment overrides go into `/etc/forseti/forseti.env`, one `FORSETI_<SECTION>__<KEY>=value` per line. A package upgrade restarts the service only if it's running, and removing the package leaves `/etc/forseti` and `/var/lib/forseti` in place.

With the container image, run `init` and the server as the owner of the files, and keep `data` on a bind mount; only `/app/data` is writable in the image:

```bash
mkdir data
podman run --rm --user "$(id -u):$(id -g)" --userns=keep-id -v "$PWD:/out" \
  --entrypoint forseti-config ghcr.io/franzos/forseti:standalone \
  init --standalone --forseti-out /out/config.toml --listen 0.0.0.0:3000 \
  --forseti-url https://accounts.example.com --admin-email you@example.com \
  --smtp-uri 'smtp://noreply%40example.com:password@smtp.example.com:587'
podman run -d --name forseti --user "$(id -u):$(id -g)" --userns=keep-id \
  -p 127.0.0.1:3000:3000 -v ./config.toml:/app/config.toml:ro -v ./data:/app/data \
  ghcr.io/franzos/forseti:standalone
```

With Docker, leave out `--userns=keep-id`. `--listen 0.0.0.0:3000` is needed inside a container; publishing the port on `127.0.0.1` keeps it out of reach for everyone but the proxy.

There's no command that seeds an admin. The first admin registers like anyone else:

1. Open `/registration` and register with an address from `[admin].allowed_emails`.
2. Enter the code from the verification mail. If no mail arrives, fix `[email]` first; nothing below works without it.
3. Enrol TOTP or a security key at `/settings/2fa`. `/admin` requires a verified address and a second factor.
4. Open `/admin`.

If only people you invite should have accounts, set `[identity].registration_enabled = false` once the admin exists and restart. [Closing self-registration](./operator-guide-native.md#closing-self-registration) lists what that turns off.

## Check the OAuth side

```bash
$ curl -s https://accounts.example.com/.well-known/openid-configuration | jq .issuer
"https://accounts.example.com"
```

Register your first app at `/admin/clients`; the app templates fill in redirect URIs for the common self-hosted ones. The [integration guide](./integration-guide.md) covers the app's side.

## Where to go next

- [Native identity backend](./operator-guide-native.md) - sessions, passkeys, throttles, upstream sign-in providers, SAML.
- [Built-in OAuth server](./operator-guide-native-oauth.md) - endpoints, clients, the signing key and its rotation, token lifetimes, logout.
- [Operator guide](./operator-guide.md) - everything both builds share: branding, the audit log, backups, organizations, MCP.
- [Reverse proxy](./operator-guide-proxy.md) - TLS termination and forwarded headers. Skip the `/kratos` and `/hydra` routes; this build has neither.
