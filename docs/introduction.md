# Forseti

Forseti is a self-service UI and OAuth2 login / consent / logout bridge. It runs on [Ory Kratos](https://www.ory.sh/kratos/) or on its own native identity backend, and on [Ory Hydra](https://www.ory.sh/hydra/) or its own built-in server for OAuth2 and OIDC. It gives your identity stack the pages it's missing: login, registration, account recovery, MFA, consent, and admin tooling, all server-rendered in Rust.

Every release ships two builds. **Forseti** runs with Kratos and Hydra and is what most of these docs describe. **Forseti standalone** has both native backends, so it's one binary and one database; the [Standalone quickstart](./standalone.md) gets it running. The [Quickstart with Kratos and Hydra](./quickstart-ory.md) does the same for the other one. [Comparing the builds](./feature-comparison.md) lists every feature that differs between them.

These docs are split by what you're here to do:

- [User guide](./user-guide.md) — for people using an account: signing in, registering, recovery, MFA, and account settings.
- [Quickstart with Kratos and Hydra](./quickstart-ory.md) - the whole stack from one compose file, up to the first admin.
- [Operator guide](./operator-guide.md) — deployment topology, admin access, Hydra, secrets, backups.
- [Configuration reference](./operator-guide-configuration.md) - every section of `config.toml`.
- [Comparing the builds](./feature-comparison.md) - what Forseti and Forseti standalone each support, feature by feature.
- [Standalone quickstart](./standalone.md) - installing Forseti standalone, the settings it needs, and the first admin.
- [Identity: Kratos](./operator-guide-kratos.md) — what only the Kratos build needs: `kratos.yml`, 2FA enforcement, the `forseti-config` tooling.
- [Identity: native](./operator-guide-native.md) — the build without Kratos: building it, sessions, throttles, upstream providers.
- [OAuth: built in](./operator-guide-native-oauth.md) - the build without Hydra: the issuer, the signing key, clients, tokens, logout, what it doesn't serve.
- [Reverse proxy](./operator-guide-proxy.md) — proxy topology, cookies, CSRF, CORS.
- [MCP](./operator-guide-mcp.md) - Hydra as the authorization server for MCP servers.
- [Linux authentication](./operator-guide-linux.md) - POSIX accounts, SSH keys and PAM sign-in for your hosts.
- [Integration guide](./integration-guide.md) — consuming Forseti as an OIDC provider.
- [Commercial features](./commercial/index.md) — organizations, enterprise SAML SSO, and observability.

The source lives on [GitHub](https://github.com/franzos/forseti). Forseti is AGPL-3.0 with a commercial option.
