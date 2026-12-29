# Quickstart with Kratos and Hydra

For operators installing the build with Ory: Forseti, Kratos, Hydra, Postgres and Caddy from one compose file, up to a first admin sign-in. If you'd rather run one binary without Ory, take the [Standalone quickstart](./standalone.md); [Comparing the builds](./feature-comparison.md) lists what differs.

The short version: fetch the compose directory, fill in `.env`, let `setup` write the config files, `up`, then register the admin and enrol a second factor.

## What you need

- A server with a public address, ports 80 and 443 free, and a DNS record for the host name, for example `accounts.example.com`. Caddy gets the certificate from Let's Encrypt.
- Docker with its compose plugin, or rootful podman with `podman-compose`. Docker before 27 works too, but all IPv6 visitors then share one rate limit. **Not rootless podman:** its port forwarder replaces the client address, so all visitors would share one rate limit.
- An SMTP relay. Registration ends with a mailed code; without mail nobody finishes it.

Docker publishes ports past `ufw` and `firewalld`. Only Caddy publishes any here (80 and 443), so that's fine as long as you don't add `ports:` to another service.

## Get the files

```bash
mkdir forseti && cd forseti
curl -L https://github.com/franzos/forseti/archive/refs/heads/master.tar.gz \
  | tar -xz --strip-components=3 forseti-master/deploy/compose
mkdir -p config/kratos config/hydra config/forseti data/forseti
```

Create the directories yourself. Docker creates a missing one as root, and then nothing in the containers can write to it.

## Fill in `.env`

```bash
cp .env.example .env && chmod 600 .env
sed -i "s/^RUN_UID=.*/RUN_UID=$(id -u)/; s/^RUN_GID=.*/RUN_GID=$(id -g)/" .env
for name in POSTGRES KRATOS_DB HYDRA_DB FORSETI_DB; do
  sed -i "s/^${name}_PASSWORD=.*/${name}_PASSWORD=$(openssl rand -hex 24)/" .env
done
```

Then set the remaining three by hand:

| Key | Value |
|---|---|
| `FORSETI_DOMAIN` | The public host name, without `https://`. It ends up in every token's issuer and in every passkey, so treat it as fixed. |
| `ADMIN_EMAIL` | The address that may open `/admin`. |
| `SMTP_URI` | `smtps://user:password@host:465` or `smtp://user:password@host:587`. Kratos needs the port, and special characters have to be percent-encoded (`@` is `%40`). Put single quotes around the value if it contains a `$`. |

`RUN_UID` and `RUN_GID` are the owner of `config/` and `data/`. The config files hold secrets and are readable only by that owner, so the containers run as the same user.

## Write the config and start

```bash
docker compose run --rm setup                    # writes config/
docker compose run --rm setup check --strict     # 0 FAIL, 0 WARN
docker compose up -d --build                     # builds Caddy with its rate-limit module
```

With `podman-compose`, name the profile: `podman-compose --profile setup run --rm setup`.

`setup` is [`forseti-config init`](./operator-guide-kratos.md#forseti-config-init) with the values from `.env`. It writes five files: `kratos.yml`, `identity.schema.json` and `audit_event.jsonnet` for Kratos, `hydra.yml`, and `config.toml`. It refuses to run again while `kratos.yml` exists; `--force` would generate new secrets, and Kratos and Hydra can't read their databases without the old ones.

Check that it runs:

```bash
$ docker compose exec forseti forseti healthcheck && echo ok
ok
$ curl -s https://accounts.example.com/hydra/.well-known/openid-configuration | jq .issuer
"https://accounts.example.com/hydra"
```

`forseti healthcheck` prints one line per service that isn't ready. `docker compose logs caddy` shows why a certificate is missing.

## Register the first admin

There's no command that seeds an admin. The first admin registers like anyone else:

1. Open `/registration` and register with the address from `ADMIN_EMAIL`.
2. Enter the code from the verification mail. If no mail arrives, look at `docker compose logs kratos`.
3. Enrol TOTP or a security key at `/settings/2fa`. `/admin` requires a verified address and a second factor.
4. Open `/admin`, and register your first app at `/admin/clients`. The [integration guide](./integration-guide.md) covers the app's side.

## What Caddy does

| Request | Goes to |
|---|---|
| `/kratos/self-service/`, `/kratos/sessions`, `/kratos/schemas`, `/kratos/.well-known/` | Kratos, body up to 24 KiB |
| Anything else under `/kratos/` | 404. Kratos's public port redirects admin paths to its internal admin URL. |
| Everything else, `/hydra/` included | Forseti, which passes `/hydra/` on to Hydra. Bodies under `/hydra/` go up to 64 KiB. |

Kratos doesn't limit password attempts, so Caddy does: 10 sign-in submits per minute, and 20 submits in 10 minutes across the forms that send mail (recovery, verification, registration, settings), per IPv4 address or IPv6 /64. On port 80 only `GET` and `HEAD` are redirected; anything else, and any request with an `Authorization` header, gets a 403.

To add to the site's Caddy configuration, for example your own certificate, mount a directory at `/etc/caddy/site.d` in a `compose.override.yml`. Every `*.caddy` file in it is imported:

```caddyfile
tls /etc/caddy/site.d/cert.pem /etc/caddy/site.d/key.pem
```

## Change the configuration

Edit the files in `config/` and restart the service: `docker compose restart forseti`, `kratos` or `hydra`. The keys are in the [Configuration reference](./operator-guide-configuration.md) and the [Kratos guide](./operator-guide-kratos.md#kratos-configuration).

`setup` runs every `forseti-config` command with the paths already set:

```bash
docker compose run --rm setup rotate webhook-token --yes
docker compose restart forseti
```

`.env` is read by `setup` once. Changing `SMTP_URI` there later changes nothing; use `setup smtp set` for Kratos and edit `[email]` in `config.toml` for Forseti.

## Back it up

Four things, and the secrets are worth as much as the data: without `config/` the database dump can't be decrypted.

```bash
docker compose exec -T postgres pg_dumpall -U postgres > forseti.sql
sudo tar -czf forseti-files.tar.gz config data .env
```

`data/forseti` holds the key that signs account deletion webhooks. Caddy's certificates are in the `caddy-data` volume and can be issued again.

## Upgrade

The image tag is in `compose.yml`; `FORSETI_IMAGE` in `.env` overrides it.

1. Read the changelog. A release that changes what Kratos or Hydra should be configured with has an "Ory files changed" line.
2. Set the new tag, then run `docker compose run --rm setup check`. It names files from an earlier release and settings that no longer match; [Upgrading](./operator-guide-kratos.md#upgrading) has the steps.
3. `docker compose up -d --build`. Every service migrates its own database when it starts.

## Where to go next

- [Operator guide](./operator-guide.md) - admin access, the audit log, Hydra settings, backups, organizations.
- [Kratos guide](./operator-guide-kratos.md) - 2FA enforcement, sign-in with Google and others, secret rotation.
- [Reverse proxy](./operator-guide-proxy.md) - the same routing for haproxy, if you already run one.
- [MCP](./operator-guide-mcp.md) - using Hydra as the authorization server for MCP servers.

One caveat: a compose file on one host is one point of failure. For more than that, run the same four services on your own platform and take the config from `forseti-config init`.
