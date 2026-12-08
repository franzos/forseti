//! Decode + verify a base64-encoded license blob against the baked-in
//! public keys (offline root, and the licence shop's web key). The
//! OPLB/CBOR wire-format decode and the ML-DSA-65 + Ed25519 composite
//! signature check live in the MIT-licensed `signetlib` crate; this module
//! only maps its verified claims into Forseti's typed [`License`] and
//! applies entitlement policy. Forseti never signs licenses.

use std::sync::{Arc, LazyLock};

use chrono::{DateTime, TimeZone, Utc};
use signetlib::claims::Claims;
use signetlib::{DecodeError, TrustedKey, Verifier};

use crate::commercial::license::{Feature, License};
use crate::commercial::{PUBLIC_KEY_DER, WEB_PUBLIC_KEY_DER};

// Parsing the ML-DSA keys is the expensive part, so it happens once.
static EMBEDDED: LazyLock<Arc<Verifier>> = LazyLock::new(|| {
    let key = |der| {
        // Compile-time constants; `tests::both_embedded_keys_parse_and_differ` guards them.
        TrustedKey::from_spki_der(der).expect("embedded license public key is valid")
    };
    Arc::new(Verifier::new(vec![
        key(PUBLIC_KEY_DER),
        key(WEB_PUBLIC_KEY_DER),
    ]))
});

/// Verifier trusting the embedded root and web keys. v1 (Ed25519-only)
/// blobs are rejected: no legacy allowlist is configured.
pub fn embedded_verifier() -> Arc<Verifier> {
    EMBEDDED.clone()
}

#[derive(Debug)]
pub enum VerifyError {
    /// Empty input. Surfaces nicer in the UI than "base64 error".
    Empty,
    /// Couldn't base64-decode, doesn't carry the magic, unknown version,
    /// or CBOR parse failure.
    Malformed(String),
    /// Parses fine, but doesn't verify against either baked-in key:
    /// tampered, or signed with a key this build doesn't trust (e.g. an old
    /// key after rotation).
    BadSignature,
    /// A v1 (Ed25519-only) blob. This build accepts v2 blobs only.
    UnsupportedFormat,
    /// `issued_at` or `expires_at` couldn't be coerced into a UTC
    /// `DateTime`. Should never happen for issuer-emitted blobs but is
    /// recorded explicitly so we don't accidentally accept zero-stamp
    /// licenses.
    BadTimestamp,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::Empty => write!(f, "no license provided"),
            VerifyError::Malformed(s) => write!(f, "malformed license blob: {s}"),
            VerifyError::BadSignature => {
                write!(
                    f,
                    "license signature did not verify (wrong key or tampered)"
                )
            }
            VerifyError::UnsupportedFormat => write!(
                f,
                "license is in the v1 format, which this version of Forseti no longer \
                 accepts; request a new license key"
            ),
            VerifyError::BadTimestamp => write!(f, "license carries an invalid timestamp"),
        }
    }
}

impl std::error::Error for VerifyError {}

impl From<DecodeError> for VerifyError {
    fn from(e: DecodeError) -> Self {
        match e {
            DecodeError::Malformed(s) => VerifyError::Malformed(s),
            DecodeError::BadSignature
            | DecodeError::UnknownKey
            | DecodeError::AlgorithmMismatch => VerifyError::BadSignature,
            // The only v1 outcome without a legacy allowlist.
            DecodeError::NotAllowlisted => VerifyError::UnsupportedFormat,
        }
    }
}

/// User-facing message for the activate page. Deliberately terse and
/// non-technical; the detailed `Display` form goes into `tracing::warn`
/// for the operator.
pub fn user_message(err: &VerifyError) -> &'static str {
    match err {
        VerifyError::Empty => "Paste your license key to activate.",
        VerifyError::BadSignature => {
            "This license isn't valid for this installation. Double-check you pasted the right key."
        }
        VerifyError::UnsupportedFormat => {
            "This license key uses an older format that this version of Forseti no longer accepts. Request a new license key."
        }
        _ => "We couldn't read that license. Please check it and try again.",
    }
}

/// Decode a base64 license blob, verify its signature against `verifier`'s
/// trusted keys, and convert it into the typed [`License`].
pub fn decode_and_verify(verifier: &Verifier, b64: &str) -> Result<License, VerifyError> {
    let trimmed = b64.trim();
    if trimmed.is_empty() {
        return Err(VerifyError::Empty);
    }
    into_license(verifier.verify(trimmed)?)
}

fn into_license(claims: Claims) -> Result<License, VerifyError> {
    let issued_at = unix_to_utc(claims.issued_at)?;
    let expires_at = match claims.expires_at {
        Some(ts) => Some(unix_to_utc(ts)?),
        None => None,
    };
    let features = claims
        .features
        .iter()
        .filter_map(|s| Feature::from_wire(s))
        .collect();
    Ok(License {
        license_id: claims.license_id,
        customer: claims.customer,
        email: claims.email,
        issued_at,
        expires_at,
        features,
        max_orgs: claims.max_orgs,
        max_seats: claims.max_seats,
    })
}

fn unix_to_utc(ts: i64) -> Result<DateTime<Utc>, VerifyError> {
    match Utc.timestamp_opt(ts, 0).single() {
        Some(dt) => Ok(dt),
        None => Err(VerifyError::BadTimestamp),
    }
}

/// Issue licences against a throwaway composite key.
#[cfg(test)]
pub(crate) mod test_issuer {
    use signetlib::{IssueParams, IssuerKey, Verifier};

    /// A real v1 (Ed25519-only) blob for product=forseti, signed with a throwaway key.
    pub(crate) const V1_BLOB: &str = "T1BMQgGiYWNY0qxhdgFqbGljZW5zZV9pZHggOGVhYTI3MTZlNjhhNzJjYTlmZjVjYzlkNDMwMTIzMjhoY3VzdG9tZXJsRm9yc2V0aSBUZXN0ZWVtYWlscXRlc3RAZm9yc2V0aS50ZXN0ZHRpZXJoYnVzaW5lc3NncHJvZHVjdGdmb3JzZXRpaWlzc3VlZF9hdBpqGKUAamV4cGlyZXNfYXT2aGZlYXR1cmVzg2RvcmdzZHNhbWxqbGludXhfYXV0aGhtYXhfb3Jnc/ZpbWF4X3NlYXRz9mRub3RlYGFzWECD4zyDBhe6Qwm34m9B3cRKdKBddJCS7LFkP84HSbcE0GXgTZsj1Xp93gy1BuPXIQbZ5yCiLzIR3OYC1EqFEj4J";

    pub(crate) struct TestIssuer {
        key: IssuerKey,
    }

    impl TestIssuer {
        pub(crate) fn new() -> Self {
            Self {
                key: IssuerKey::generate().expect("generate test issuer key"),
            }
        }

        pub(crate) fn verifier(&self) -> Verifier {
            Verifier::new(vec![self.key.trusted_key().clone()])
        }

        pub(crate) fn issue(
            &self,
            expires_at: Option<i64>,
            features: &[&str],
            max_seats: Option<u32>,
        ) -> String {
            let params = IssueParams {
                product: "forseti".into(),
                customer: "Forseti Test".into(),
                email: "test@forseti.test".into(),
                tier: "business".into(),
                expires_at,
                features: features.iter().map(|f| (*f).to_string()).collect(),
                max_orgs: Some(25),
                max_seats,
                note: String::new(),
            };
            signetlib::issue(params, chrono::Utc::now().timestamp(), &self.key)
                .expect("issue test license")
                .blob
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_issuer::{TestIssuer, V1_BLOB};
    use super::*;
    use crate::commercial::GRACE_DAYS;
    use crate::commercial::license::{FeatureStatus, LicenseStatus, classify, evaluate_feature};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    fn in_a_year() -> Option<i64> {
        Some(Utc::now().timestamp() + 365 * 86_400)
    }

    #[test]
    fn empty_input_rejected() {
        assert!(matches!(
            decode_and_verify(&embedded_verifier(), ""),
            Err(VerifyError::Empty)
        ));
    }

    #[test]
    fn garbage_rejected() {
        assert!(matches!(
            decode_and_verify(&embedded_verifier(), "not-a-license"),
            Err(VerifyError::Malformed(_))
        ));
    }

    #[test]
    fn valid_license_verifies() {
        let issuer = TestIssuer::new();
        let blob = issuer.issue(in_a_year(), &["orgs"], Some(100));
        assert!(blob.len() > 4_500, "v2 blob is only {} chars", blob.len());
        let license = decode_and_verify(&issuer.verifier(), &format!("  {blob}\n"))
            .expect("issued blob verifies");
        assert_eq!(license.customer, "Forseti Test");
        assert_eq!(license.email, "test@forseti.test");
        assert_eq!(license.max_orgs, Some(25));
        assert_eq!(license.max_seats, Some(100));
        assert!(license.expires_at.is_some());
    }

    #[test]
    fn tampered_license_rejected() {
        let issuer = TestIssuer::new();
        let blob = issuer.issue(in_a_year(), &["orgs"], None);
        let mut bytes = STANDARD.decode(&blob).expect("blob is base64");
        // The signature ends the envelope.
        let at = bytes.len() - 10;
        bytes[at] ^= 0x01;
        assert!(matches!(
            decode_and_verify(&issuer.verifier(), &STANDARD.encode(&bytes)),
            Err(VerifyError::BadSignature)
        ));
    }

    #[test]
    fn license_from_another_key_rejected() {
        let blob = TestIssuer::new().issue(in_a_year(), &["orgs"], None);
        let err = decode_and_verify(&TestIssuer::new().verifier(), &blob).unwrap_err();
        assert!(matches!(err, VerifyError::BadSignature), "{err:?}");
        assert_eq!(
            user_message(&err),
            "This license isn't valid for this installation. Double-check you pasted the right key."
        );
        assert!(matches!(
            decode_and_verify(&embedded_verifier(), &blob),
            Err(VerifyError::BadSignature)
        ));
    }

    #[test]
    fn expired_license_verifies_then_classifies_as_grace_or_expired() {
        let issuer = TestIssuer::new();
        let ten_days_ago = Utc::now().timestamp() - 10 * 86_400;
        let blob = issuer.issue(Some(ten_days_ago), &["orgs"], None);
        let license = decode_and_verify(&issuer.verifier(), &blob).expect("expired still verifies");
        let now = Utc::now();
        let grace = classify(license.clone(), GRACE_DAYS, now);
        assert!(matches!(grace, LicenseStatus::Grace(_)));
        assert!(matches!(
            evaluate_feature(&grace, Feature::Orgs),
            FeatureStatus::GraceReadOnly
        ));
        let expired = classify(
            license,
            GRACE_DAYS,
            now + chrono::Duration::days(GRACE_DAYS),
        );
        assert!(matches!(expired, LicenseStatus::Expired(_)));
        assert!(matches!(
            evaluate_feature(&expired, Feature::Orgs),
            FeatureStatus::Locked
        ));
    }

    #[test]
    fn v1_license_rejected_as_unsupported_format() {
        let err = decode_and_verify(&embedded_verifier(), V1_BLOB).unwrap_err();
        assert!(matches!(err, VerifyError::UnsupportedFormat), "{err:?}");
        assert!(user_message(&err).contains("Request a new license key"));
        assert!(err.to_string().contains("request a new license key"));
    }

    #[test]
    fn features_gate_as_before() {
        let issuer = TestIssuer::new();
        let blob = issuer.issue(
            in_a_year(),
            &["orgs", "saml", "linux_auth", "not-a-forseti-feature"],
            None,
        );
        let license = decode_and_verify(&issuer.verifier(), &blob).expect("verifies");
        assert_eq!(
            license.features,
            vec![Feature::Orgs, Feature::Saml, Feature::LinuxAuth]
        );
        let status = classify(license, GRACE_DAYS, Utc::now());
        for allowed in [Feature::Orgs, Feature::Saml, Feature::LinuxAuth] {
            assert!(
                matches!(evaluate_feature(&status, allowed), FeatureStatus::Allowed),
                "{allowed:?}"
            );
        }
        for locked in [
            Feature::Observability,
            Feature::Scim,
            Feature::SiemStreaming,
            Feature::BulkAdmin,
        ] {
            assert!(
                matches!(evaluate_feature(&status, locked), FeatureStatus::Locked),
                "{locked:?}"
            );
        }
    }

    /// The blob the licence shop actually sells is signed with the web key, not
    /// the root one. Self-gating on the fixture because signed blobs are
    /// gitignored (anyone holding one can unlock the features): run
    /// `make license-fixtures` and this starts asserting.
    #[test]
    fn web_signed_blob_verifies_when_fixture_present() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/license/web-signed.blob"
        );
        let Ok(blob) = std::fs::read_to_string(path) else {
            eprintln!("skipping: no web-signed.blob, run `make license-fixtures`");
            return;
        };
        let license =
            decode_and_verify(&embedded_verifier(), &blob).expect("web-signed blob verifies");
        assert!(license.has_feature(Feature::Saml));
        assert!(license.has_feature(Feature::Observability));
        assert_eq!(license.max_orgs, Some(25));
        assert_eq!(license.max_seats, Some(500));
    }

    /// A truncated file, or web-pubkey.der holding a copy of the root key,
    /// would silently collapse this back to single-key verification.
    #[test]
    fn both_embedded_keys_parse_and_differ() {
        let root = TrustedKey::from_spki_der(PUBLIC_KEY_DER).expect("root pubkey parses");
        let web = TrustedKey::from_spki_der(WEB_PUBLIC_KEY_DER).expect("web pubkey parses");
        assert_ne!(
            root.key_id(),
            web.key_id(),
            "web-pubkey.der must not be a copy of pubkey.der"
        );
        let _ = embedded_verifier();
    }
}
