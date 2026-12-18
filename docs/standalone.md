# Standalone quickstart

For operators installing Forseti standalone: the build with the native identity backend and the built-in OAuth server, so there's no Kratos and no Hydra to run. It takes a fresh install to a first admin sign-in. What this build does differently from the one with Ory is in [Choosing the backends](./operator-guide.md#choosing-the-backends).

The short version: install it, set five things in `config.toml` (the URL, a cookie secret, the brand name, a mailer, the admin's address), start it, then register the admin and enrol a second factor.

## Install

Every [release](https://github.com/franzos/forseti/releases/latest) carries the standalone build as a tarball for x86_64 and aarch64 Linux (glibc), a `.deb` and an `.rpm` for x86_64, and a container image. They all have `standalone` in the name; the files without it are the build with Ory.

```bash
curl -L -o forseti.tar.gz https://github.com/franzos/forseti/releases/latest/download/forseti-standalone-x86_64-unknown-linux-gnu.tar.gz
tar -xzf forseti.tar.gz
cd forseti-standalone-x86_64-unknown-linux-gnu
```

The packages install `/usr/bin/forseti` and `/usr/bin/forseti-config`, with the example config at `/usr/share/doc/forseti/config.example.toml`. They conflict with the `forseti` package, which installs the same paths:

```bash
sudo apt install ./forseti-standalone_0.2.45-1_amd64.deb      # Debian, Ubuntu
sudo dnf install ./forseti-standalone-0.2.45-1.x86_64.rpm     # Fedora, RHEL, openSUSE
```

The container image is a tag of the same repository:

```bash
podman pull ghcr.io/franzos/forseti:standalone         # or :0.2.45-standalone
```

In the image only `/app/data` is writable. Mount a volume there and add `[database]` with `url = "sqlite://data/forseti.db"` (or a Postgres URL) to the config below:

```bash
podman run -d --name forseti -p 3000:3000 \
  -v ./config.toml:/app/config.toml:ro \
  -v forseti-data:/app/data \
  ghcr.io/franzos/forseti:standalone
```

Check which build you have:

```bash
$ forseti --version
forseti 0.2.45 (identity: native, oauth: native)
```

The binary links dynamically against `libpq`; on a bare host install `libpq5` (Debian, Ubuntu) or `libpq` (most other distros). The packages and the image bring it along.

## Configure

Forseti reads `./config.toml`, or the file `FORSETI_CONFIG_PATH` names. This is enough to start:

```toml
[self]
url = "https://accounts.example.com"

[security]
cookie_secret = "<output of: openssl rand -hex 32>"

[brand]
name = "Example"

[email]
enabled = true
from_address = "noreply@example.com"
provider = "smtp"
host = "smtp.example.com"
port = 587
tls = "start_tls"
user = "noreply@example.com"
pass = ""                        # set FORSETI_EMAIL__PASS instead

[admin]
allowed_emails = ["you@example.com"]
```

- **`[self].url`** is where browsers reach Forseti, and it's the OAuth issuer: a bare `http` or `https` origin with no path. Every token carries it as `iss`, so treat it as fixed once clients are registered.
- **`[security].cookie_secret`** is required and is key material: it encrypts stored TOTP secrets and seals the token signing key. Back it up with the database. Losing it is described in [`cookie_secret` is key material](./operator-guide-native.md#cookie_secret-is-key-material).
- **`[brand]`** is required for its `name`, which every page shows. Logo and colours are optional; see [`[brand]`](./operator-guide.md#brand).
- **`[email]`** is required with `enabled = true`: verification and recovery codes go out by mail, and without them nobody can finish registering. The other providers (`lettermint`, `postmark`, `sendgrid`) are in the [operator guide](./operator-guide.md#email).
- **`[admin].allowed_emails`** lists who may open `/admin`. With the list empty, nobody can.

Forseti writes two things to its working directory: the database, SQLite at `./forseti.db` by default, and `data/webhook-signing-key.pem`, generated on first boot. Start it from a directory its user can write to, and back both up. Set `[database].url` for another path or for Postgres; see [`[database]`](./operator-guide.md#database). `config.example.toml` documents every other key; its `[kratos]` and `[hydra]` sections are not read on this build.

## Start it and register the first admin

```bash
./forseti                                              # tarball, reads ./config.toml
FORSETI_CONFIG_PATH=/etc/forseti/config.toml forseti   # package
```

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
