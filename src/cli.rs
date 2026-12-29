use clap::{Parser, Subcommand};

#[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (identity: kratos, oauth: hydra)"
);
#[cfg(all(feature = "identity-native", feature = "oauth-ory"))]
const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (identity: native, oauth: hydra)"
);
#[cfg(all(feature = "identity-ory", feature = "oauth-native"))]
const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (identity: kratos, oauth: native)"
);
#[cfg(all(feature = "identity-native", feature = "oauth-native"))]
const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (identity: native, oauth: native)"
);

#[derive(Parser)]
#[command(
    name = "forseti",
    version = VERSION,
    about = "identity + OAuth2/OIDC frontend for Ory Kratos & Hydra"
)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Option<Cmd>,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Exit 0 if the server answers on [self].bind and, on Ory builds, Kratos and Hydra report ready; otherwise print one line per failure and exit 1. Takes at most 5 seconds and opens no database
    Healthcheck,
    /// Delete audit-log rows older than [audit].audit_retention_days
    AuditPrune,
    /// Delete identities whose addresses are all unverified and older than [identity].unverified_ttl_days
    UnverifiedPrune,
    /// Delete one identity: notify consented apps, remove its rows, clear references to it
    DeleteIdentity {
        /// Kratos identity id
        id: String,
        /// Skip the confirmation prompt (required when stdin is not a terminal). An id that doesn't exist counts as deleted: exit 0 and an audit row
        #[arg(long)]
        yes: bool,
        /// Delete even if the identity is the only owner of an organization with other members, or its OAuth sessions could not all be ended
        #[arg(long)]
        force: bool,
    },
    /// Set or remove one metadata_admin key on an identity, such as a resource's access-token claim; other keys stay
    SetResourceClaim {
        /// Identity id
        id: String,
        /// metadata_admin key, e.g. forgejo_aud
        key: String,
        /// Value to store as a string
        #[arg(required_unless_present = "remove", conflicts_with = "remove")]
        value: Option<String>,
        /// Remove the key instead of setting it
        #[arg(long)]
        remove: bool,
    },
    /// Drop POSIX accounts, offline secrets and device sessions whose Kratos identity is gone
    PosixReconcile,
    /// Create the Hydra OAuth2 client the POSIX/PAM device flow logs in with
    PosixInitClient,
    /// Publish a new OAuth signing key for one algorithm; it starts signing 364 seconds later, maintenance then retires the old key, and retired keys stay published for [oauth].refresh_token_max_age_secs plus a day. Refuses while a key of that algorithm is pending
    #[cfg(feature = "oauth-native")]
    RotateOauthKey {
        /// Algorithm of the key to rotate
        #[arg(long, default_value = "RS256", value_parser = ["RS256", "ES256"])]
        alg: String,
    },
    /// Delete a retired OAuth signing key; refuses an active, pending or unknown kid. Running instances drop it at their next key reload
    #[cfg(feature = "oauth-native")]
    RemoveOauthKey {
        /// kid of the retired key
        kid: String,
    },
    /// Reseal stored secrets under the first [security].cookie_secret entry; exits 1 when a row opens under no entry
    #[cfg(any(feature = "identity-native", feature = "oauth-native"))]
    Reseal,
    /// Stamp every Hydra client Forseti has no trust row for as operator-created.
    /// Run this ONCE before upgrading, while a missing row still reads as verified.
    ReconcileClientMetadata,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn unknown_subcommand_errors() {
        assert!(Cli::try_parse_from(["forseti", "confi-check"]).is_err());
    }

    #[test]
    fn healthcheck_takes_no_arguments() {
        let parsed = Cli::try_parse_from(["forseti", "healthcheck"]).map(|c| c.cmd);
        assert!(matches!(parsed, Ok(Some(Cmd::Healthcheck))));
        assert!(Cli::try_parse_from(["forseti", "healthcheck", "x"]).is_err());
    }

    #[test]
    fn rotate_oauth_key_exists_only_on_the_native_oauth_build() {
        let parsed = Cli::try_parse_from(["forseti", "rotate-oauth-key"]);
        assert_eq!(parsed.is_ok(), cfg!(feature = "oauth-native"));
    }

    #[cfg(feature = "oauth-native")]
    #[test]
    fn rotate_oauth_key_takes_rs256_or_es256_and_defaults_to_rs256() {
        let alg = |args: &[&str]| match Cli::try_parse_from(args).map(|c| c.cmd) {
            Ok(Some(Cmd::RotateOauthKey { alg })) => Some(alg),
            _ => None,
        };
        assert_eq!(
            alg(&["forseti", "rotate-oauth-key"]).as_deref(),
            Some("RS256")
        );
        assert_eq!(
            alg(&["forseti", "rotate-oauth-key", "--alg", "ES256"]).as_deref(),
            Some("ES256")
        );
        assert_eq!(
            alg(&["forseti", "rotate-oauth-key", "--alg", "HS256"]),
            None
        );
    }

    #[test]
    fn remove_oauth_key_exists_only_on_the_native_oauth_build() {
        let parsed = Cli::try_parse_from(["forseti", "remove-oauth-key", "some-kid"]);
        assert_eq!(parsed.is_ok(), cfg!(feature = "oauth-native"));
    }

    #[cfg(feature = "oauth-native")]
    #[test]
    fn remove_oauth_key_requires_a_kid() {
        assert!(Cli::try_parse_from(["forseti", "remove-oauth-key"]).is_err());
        let kid = match Cli::try_parse_from(["forseti", "remove-oauth-key", "k1"]).map(|c| c.cmd) {
            Ok(Some(Cmd::RemoveOauthKey { kid })) => Some(kid),
            _ => None,
        };
        assert_eq!(kid.as_deref(), Some("k1"));
    }

    #[test]
    fn reseal_exists_only_on_a_native_build() {
        let parsed = Cli::try_parse_from(["forseti", "reseal"]);
        assert_eq!(
            parsed.is_ok(),
            cfg!(any(feature = "identity-native", feature = "oauth-native"))
        );
    }

    #[test]
    fn set_resource_claim_takes_a_value_or_remove() {
        let parse = |args: &[&str]| match Cli::try_parse_from(args).map(|c| c.cmd) {
            Ok(Some(Cmd::SetResourceClaim {
                id,
                key,
                value,
                remove,
            })) => Some((id, key, value, remove)),
            _ => None,
        };
        assert_eq!(
            parse(&[
                "forseti",
                "set-resource-claim",
                "i1",
                "forgejo_aud",
                "u:1:x"
            ]),
            Some((
                "i1".to_string(),
                "forgejo_aud".to_string(),
                Some("u:1:x".to_string()),
                false
            ))
        );
        assert_eq!(
            parse(&[
                "forseti",
                "set-resource-claim",
                "i1",
                "forgejo_aud",
                "--remove"
            ]),
            Some(("i1".to_string(), "forgejo_aud".to_string(), None, true))
        );
    }

    #[test]
    fn set_resource_claim_refuses_both_or_neither() {
        assert!(
            Cli::try_parse_from(["forseti", "set-resource-claim", "i1", "k", "v", "--remove"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["forseti", "set-resource-claim", "i1", "k"]).is_err());
        assert!(Cli::try_parse_from(["forseti", "set-resource-claim", "i1"]).is_err());
    }

    #[test]
    fn bare_invocation_parses_to_server() {
        assert!(Cli::try_parse_from(["forseti"]).unwrap().cmd.is_none());
    }
}
