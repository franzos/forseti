//! Integration test entry point.
//!
//! These tests drive the running portal at <http://127.0.0.1:3000> against
//! the live playground stack (Kratos :4433/:4434, Hydra :4444/:4445,
//! Mailcrab :4436) via plain `reqwest` calls — no Playwright, no browser.
//!
//! Prerequisites — **start these in another terminal before running**:
//!
//! ```sh
//! podman-compose -f infra/docker-compose.yml up -d
//! make run     # or: cargo run --release   (portal at :3000)
//! ```
//!
//! Run:
//!
//! ```sh
//! cargo test --test integration -- --test-threads=1
//! ```
//!
//! `--test-threads=1` is REQUIRED. The tests share Kratos / Hydra / Mailcrab
//! state — running concurrently produces non-deterministic failures (email
//! inbox contention, recovery flow code mix-ups, …). Each test still creates
//! its own identity with a timestamp-prefixed email to avoid colliding with
//! identities left behind by previous runs.
//!
//! Modules are declared inline so cargo finds `tests/integration/<name>.rs`
//! files directly (rather than treating `tests/integration/mod.rs` as the
//! root, which would clash with `tests/integration.rs`).

// Test fixtures write RFC3339 directly; the DB timestamp writer is crate-internal.
#![allow(clippy::disallowed_methods)]

#[macro_use]
#[path = "integration/common.rs"]
mod common;

#[cfg(feature = "identity-native")]
#[path = "integration/native.rs"]
mod native;

#[cfg(feature = "identity-native")]
#[path = "support/native_seed.rs"]
mod native_seed;

#[cfg(feature = "oauth-ory")]
#[path = "support/oauth_ory.rs"]
mod oauth_ory;

#[cfg(feature = "oauth-native")]
#[path = "support/native_clients.rs"]
mod native_clients;

#[cfg(feature = "oauth-native")]
#[path = "support/oauth_native.rs"]
mod oauth_native;

#[path = "integration/aal2_enforcement.rs"]
mod aal2_enforcement;

#[path = "integration/accounts.rs"]
mod accounts;

#[path = "integration/account_delete.rs"]
mod account_delete;

#[path = "integration/account_export.rs"]
mod account_export;

#[path = "integration/admin.rs"]
mod admin;

#[path = "integration/admin_tiers.rs"]
mod admin_tiers;

#[path = "integration/bug_regressions.rs"]
mod bug_regressions;

#[path = "integration/cimd.rs"]
mod cimd;

#[path = "integration/cli_delete.rs"]
mod cli_delete;

#[path = "integration/kratos_contracts.rs"]
mod kratos_contracts;

#[path = "integration/login.rs"]
mod login;

#[path = "integration/logout.rs"]
mod logout;

#[path = "integration/member_visibility.rs"]
mod member_visibility;

#[path = "integration/oauth.rs"]
mod oauth;

#[path = "integration/org_isolation.rs"]
mod org_isolation;

#[path = "integration/oidc_contracts.rs"]
mod oidc_contracts;

#[path = "integration/posix.rs"]
mod posix;

#[path = "integration/recovery.rs"]
mod recovery;

#[path = "integration/regressions.rs"]
mod regressions;

#[path = "integration/registration.rs"]
mod registration;

#[path = "integration/resource_claims.rs"]
mod resource_claims;

#[path = "integration/resources_admin.rs"]
mod resources_admin;

#[path = "integration/saml.rs"]
mod saml;

#[path = "integration/sessions.rs"]
mod sessions;

#[path = "integration/settings.rs"]
mod settings;

#[cfg(feature = "identity-native")]
#[path = "integration/upstream.rs"]
mod upstream;

#[cfg(feature = "identity-native")]
#[path = "integration/native_codes.rs"]
mod native_codes;

#[cfg(feature = "identity-native")]
#[path = "integration/native_saml_hooks.rs"]
mod native_saml_hooks;

#[path = "integration/verification.rs"]
mod verification;

#[path = "integration/sso_spec.rs"]
mod sso_spec;
