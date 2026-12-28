//! Ed25519 or P-384 signing key load/generate, JWS signing, SET minting, subject extraction.
//!
//! ## Signing
//!
//! Every payload is a compact-serialised RFC 8417 Security Event Token
//! (SET) signed EdDSA (RFC 8037, the default) or ES384 against the
//! Forseti-owned key at `[webhook].signing_key_path`. Receivers verify with the matching JWK
//! served from `/.well-known/webhook-jwks.json` — same library + pattern
//! they already use for id_token validation.
//!
//! The event type is RISC 1.0's `account-purged`; the subject is a top-level
//! `sub_id` in the `iss_sub` format (SSF 1.0 section 3.1, RFC 9493). The JWS
//! header carries `typ: "secevent+jwt"` (RFC 8417 §2.3) and a `kid`
//! deterministically derived from SHA-256(public_key) so receivers
//! can cache JWKS by `kid` across Forseti restarts.

use std::path::Path;

use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::pkcs8::spki::der::pem::{self, LineEnding};
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey, SecretDocument};
use ed25519_dalek::{SigningKey as EdSigningKey, VerifyingKey};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::event_type;
use crate::config::WebhookSigningAlg;

fn alg_name(alg: WebhookSigningAlg) -> &'static str {
    match alg {
        WebhookSigningAlg::EdDsa => "EdDSA",
        WebhookSigningAlg::Es384 => "ES384",
    }
}

/// The PKCS#8 DER of `pem` when it holds a P-384 private key.
fn p384_der(pem: &str) -> Option<SecretDocument> {
    let (label, doc) = SecretDocument::from_pem(pem).ok()?;
    (label == "PRIVATE KEY"
        && EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, doc.as_bytes()).is_ok())
    .then_some(doc)
}

/// Forseti-owned Ed25519 or P-384 signing key + the pre-derived public JWK we hand
/// out at `/.well-known/webhook-jwks.json`. `AppState` shares one behind an
/// `Arc`, so no request re-parses the PEM.
pub struct SigningKey {
    /// Pre-parsed `EncodingKey` built once at load time.
    encoding_key: EncodingKey,
    alg: Algorithm,
    /// Deterministic JWK `kid`: base64url(SHA-256(public key bytes))[..16] for Ed25519, the
    /// RFC 7638 thumbprint for P-384.
    pub kid: String,
    /// Pre-serialised JWK ready for the JWKS endpoint. `serde_json::Value`
    /// rather than the typed `jsonwebtoken::jwk::Jwk` because the endpoint
    /// just splats the value into a `{ "keys": [...] }` envelope.
    pub jwk: serde_json::Value,
    /// Verification-only public JWKs published after [`Self::jwk`]; see `load_verification_jwks`.
    pub verification_jwks: std::sync::Arc<[serde_json::Value]>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .finish()
    }
}

impl SigningKey {
    /// Load the `alg` private key from `path`, generating + persisting a
    /// fresh key when the file is missing. The file is created with `0600`
    /// permissions from the start. An existing file that isn't a valid
    /// PKCS#8 PEM key of that algorithm is a hard error — the operator must
    /// remove or replace it deliberately.
    pub fn load_or_generate(path: &Path, alg: WebhookSigningAlg) -> anyhow::Result<Self> {
        let name = alg_name(alg);
        if !path.exists() {
            tracing::warn!(
                path = %path.display(),
                alg = name,
                "webhook signing key not found; generating a fresh key. \
                 Back up this file with the rest of your Forseti state — losing it \
                 forces every integrator to reload their JWKS cache."
            );
            return match alg {
                WebhookSigningAlg::EdDsa => Self::from_key(&generate_and_persist(path)?),
                WebhookSigningAlg::Es384 => {
                    let pkcs8 = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING)
                        .and_then(|pair| pair.to_pkcs8v1())
                        .map_err(|_| anyhow::anyhow!("generate a P-384 webhook signing key"))?;
                    let pem = pem::encode_string("PRIVATE KEY", LineEnding::LF, pkcs8.as_ref())
                        .map_err(|e| anyhow::anyhow!("encode webhook signing key: {e}"))?;
                    persist_new_key(path, &pem)?;
                    Self::from_p384_der(pkcs8.as_ref())
                }
            };
        }
        let pem = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("read webhook signing key {path:?}: {e}"))?;
        warn_if_group_or_world_accessible(path);
        let ed = EdSigningKey::from_pkcs8_pem(&pem).ok();
        let p384 = p384_der(&pem);
        match (alg, ed, p384) {
            (WebhookSigningAlg::EdDsa, Some(key), _) => Self::from_key(&key),
            (WebhookSigningAlg::Es384, _, Some(der)) => Self::from_p384_der(der.as_bytes()),
            (_, Some(_), _) | (_, _, Some(_)) => {
                let found = if alg == WebhookSigningAlg::EdDsa {
                    "ES384"
                } else {
                    "EdDSA"
                };
                Err(anyhow::anyhow!(
                    "webhook signing key {path:?} holds an {found} key but [webhook].signing_alg is \
                     \"{name}\"; set signing_alg = \"{found}\" or point signing_key_path at an \
                     {name} key"
                ))
            }
            _ => Err(anyhow::anyhow!(
                "webhook signing key {path:?} is not a valid {name} PKCS#8 PEM; remove or \
                 replace it with a valid key, or delete it to have Forseti generate a fresh one"
            )),
        }
    }

    /// The `kid` is the RFC 7638 thumbprint of the public JWK.
    fn from_p384_der(pkcs8: &[u8]) -> anyhow::Result<Self> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8)
            .map_err(|_| anyhow::anyhow!("webhook signing key is not a P-384 PKCS#8 key"))?;
        let point = pair.public_key().as_ref();
        let [0x04, coords @ ..] = point else {
            anyhow::bail!("webhook signing key has no uncompressed P-384 public point");
        };
        if coords.len() != 96 {
            anyhow::bail!("webhook signing key has no uncompressed P-384 public point");
        }
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let (x, y) = (b64(&coords[..48]), b64(&coords[48..]));
        let canonical = format!(r#"{{"crv":"P-384","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let kid = b64(&Sha256::digest(canonical.as_bytes()));
        let jwk = json!({
            "kty": "EC",
            "crv": "P-384",
            "use": "sig",
            "alg": "ES384",
            "kid": kid,
            "x": x,
            "y": y,
        });
        Ok(Self {
            encoding_key: EncodingKey::from_ec_der(pkcs8),
            alg: Algorithm::ES384,
            kid,
            jwk,
            verification_jwks: std::sync::Arc::new([]),
        })
    }

    /// A key that lives only in memory.
    #[cfg(test)]
    pub(crate) fn ephemeral() -> Self {
        Self::from_key(&EdSigningKey::from_bytes(&[7; 32])).expect("fixed test key encodes")
    }

    fn from_key(key: &EdSigningKey) -> anyhow::Result<Self> {
        // DER (not PEM) so the transient private-key bytes stay in a
        // `SecretDocument`, which zeroizes on drop — jsonwebtoken has no
        // raw-seed constructor, so some intermediate copy is unavoidable.
        let der = key
            .to_pkcs8_der()
            .map_err(|e| anyhow::anyhow!("re-encode webhook signing key as DER: {e}"))?;
        let encoding_key = EncodingKey::from_ed_der(der.as_bytes());

        let verifying: VerifyingKey = key.verifying_key();
        let pub_bytes = verifying.as_bytes();
        let kid = compute_kid(pub_bytes);

        // JWK shape per RFC 8037: OKP / Ed25519 / x = base64url(public key
        // bytes), no padding. JWA `alg` is `EdDSA`. Receivers' libraries
        // (Node `jose`, PyJWT, etc.) consume this verbatim.
        let x_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pub_bytes);
        let jwk = json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": kid,
            "x":   x_b64,
        });

        Ok(Self {
            encoding_key,
            alg: Algorithm::EdDSA,
            kid,
            jwk,
            verification_jwks: std::sync::Arc::new([]),
        })
    }

    /// Every `kid` the JWKS endpoint publishes: this key's, then the verification-only ones.
    pub fn published_kids(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.kid.as_str()).chain(
            self.verification_jwks
                .iter()
                .filter_map(|k| k["kid"].as_str()),
        )
    }

    /// Encode a SET as a compact JWS using this key. Headers carry
    /// `alg=<EdDSA|ES384>`, `kid=<this key>`, `typ=secevent+jwt` (RFC 8417 §2.3).
    fn sign<T: Serialize>(&self, claims: &T) -> anyhow::Result<String> {
        let mut header = Header::new(self.alg);
        header.kid = Some(self.kid.clone());
        header.typ = Some("secevent+jwt".to_string());
        jsonwebtoken::encode(&header, claims, &self.encoding_key)
            .map_err(|e| anyhow::anyhow!("encode SET JWS: {e}"))
    }
}

/// Whether a file mode grants any group or other permission bit.
fn mode_is_group_or_world_accessible(mode: u32) -> bool {
    mode & 0o077 != 0
}

/// Warn, never refuse: an operator-provisioned key with a loose mode still loads.
fn warn_if_group_or_world_accessible(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    if let Ok(meta) = std::fs::metadata(path) {
        let mode = meta.permissions().mode();
        if mode_is_group_or_world_accessible(mode) {
            tracing::warn!(
                path = %path.display(),
                mode = %format_args!("{:o}", mode & 0o777),
                "webhook signing key is accessible to group or others; chmod 600 it"
            );
        }
    }
}

/// Generate a fresh Ed25519 key and persist it to `path`. Returns the
/// in-memory key so the caller can derive the public half + JWK.
fn generate_and_persist(path: &Path) -> anyhow::Result<EdSigningKey> {
    // Fallible seed draw so an OS RNG failure is an error, not a panic.
    use rand::TryRng;
    use rand::rngs::SysRng;
    let mut seed = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut seed)
        .map_err(|e| anyhow::anyhow!("draw Ed25519 key seed from SysRng: {e}"))?;
    let key = EdSigningKey::from_bytes(&seed);
    let pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("serialise generated webhook signing key: {e}"))?;
    persist_new_key(path, &pem)?;
    Ok(key)
}

/// Write a freshly-generated PEM key to `path`, created `0600` at open time so
/// the private key is never world-readable, even transiently. Creates the
/// parent directory if needed. `create_new` (O_EXCL) is safe here: the
/// caller only generates when the file is missing.
fn persist_new_key(path: &Path, pem: &str) -> anyhow::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            anyhow::anyhow!("create parent dir {parent:?} for webhook signing key: {e}")
        })?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| anyhow::anyhow!("write webhook signing key {path:?}: {e}"))?;
    file.write_all(pem.as_bytes())
        .map_err(|e| anyhow::anyhow!("write webhook signing key {path:?}: {e}"))?;
    Ok(())
}

/// Compute a deterministic JWK `kid` from the public key bytes. SHA-256,
/// base64url-no-pad, first 16 chars — collision-resistant in the trust
/// model (one Forseti, a handful of keys over its lifetime) and short
/// enough to log without clutter.
fn compute_kid(pub_bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(pub_bytes);
    let digest = h.finalize();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    b64.chars().take(16).collect()
}

/// The two issuer URLs a SET carries. They differ in a front-proxy
/// deployment, and mixing them up is silent: the receiver just never matches
/// the event, so keep them named rather than positional.
#[derive(Clone, Copy)]
pub struct SetIssuers<'a> {
    /// Envelope `iss`: Forseti's own externally reachable URL. It issued the
    /// SET, which is what RFC 8417 §2 asks the envelope `iss` to name, and it
    /// is the value a receiver pins to verify against Forseti's webhook JWKS.
    /// Signed as [`crate::discovery::issuer`] of this value.
    pub set: &'a str,
    /// `sub_id.iss`: the OIDC issuer. An RFC 9493 §3.2.1 `iss_sub` identifier
    /// has to name the issuer that minted the `sub`, and receivers compare it
    /// byte for byte with the `iss` of their id_tokens, so it is signed as given.
    pub subject: &'a str,
}

/// Sign an `account-purged` SET targeting a single receiver. Returns the
/// compact-serialised JWS that becomes the body of the webhook POST.
pub fn sign_set(
    key: &SigningKey,
    issuers: SetIssuers<'_>,
    event_id: Uuid,
    subject_kratos_id: &str,
    audience_client_id: &str,
    issued_at: DateTime<Utc>,
) -> anyhow::Result<String> {
    let SetIssuers { set, subject } = issuers;
    let claims = json!({
        "iss": crate::discovery::issuer(set),
        "aud": audience_client_id,
        "iat": issued_at.timestamp(),
        "jti": event_id.to_string(),
        "sub_id": {
            "format": "iss_sub",
            "iss": subject,
            "sub": subject_kratos_id,
        },
        "events": { event_type::ACCOUNT_PURGED: {} },
    });
    key.sign(&claims)
}

/// Pull the deleted identity's id out of an outbox payload: `sub_id.sub`, or
/// `events.<account-purged>.subject.sub` in a payload without `sub_id`.
/// Decode the middle JWS segment as base64url JSON without verifying the
/// signature — we wrote it ourselves and the only field we need is the
/// kratos identity id we already trusted on enqueue.
///
/// Never run this on externally-controlled JWS: only on Forseti's own
/// stored SETs, since it trusts the payload without signature verification.
pub(super) fn extract_subject_from_jws(compact: &str) -> Option<String> {
    let middle = compact.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(middle)
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let subject = match claims.get("sub_id") {
        Some(sub_id) => sub_id,
        None => claims
            .get("events")?
            .get(event_type::ACCOUNT_PURGED)?
            .get("subject")?,
    };
    subject.get("sub")?.as_str().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUERS: SetIssuers<'static> = SetIssuers {
        set: "https://forseti.example.com",
        subject: "https://forseti.example.com/hydra",
    };

    fn test_key() -> &'static SigningKey {
        use std::sync::OnceLock;
        static KEY: OnceLock<SigningKey> = OnceLock::new();
        KEY.get_or_init(|| {
            let dir = tempdir_path();
            let path = dir.join("test-key.pem");
            SigningKey::load_or_generate(&path, WebhookSigningAlg::EdDsa)
                .expect("generate test key")
        })
    }

    fn tempdir_path() -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("forseti-webhook-test-{}", std::process::id()));
        std::fs::create_dir_all(&p).expect("create tempdir");
        p
    }

    #[test]
    fn sign_set_produces_three_segment_compact_jws() {
        let key = test_key();
        let evt = Uuid::new_v4();
        let when = DateTime::parse_from_rfc3339("2026-05-21T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let jws = sign_set(key, ISSUERS, evt, "kratos-user-id", "client-abc", when).expect("sign");
        let segments: Vec<&str> = jws.split('.').collect();
        assert_eq!(segments.len(), 3, "compact JWS has three segments");
        assert!(!segments[0].is_empty());
        assert!(!segments[1].is_empty());
        assert!(!segments[2].is_empty());
    }

    #[test]
    fn sign_set_header_carries_typ_and_kid() {
        let key = test_key();
        let evt = Uuid::new_v4();
        let when = Utc::now();
        let jws = sign_set(key, ISSUERS, evt, "kratos-user-id", "client-abc", when).expect("sign");
        let header_b64 = jws.split('.').next().unwrap();
        let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header_b64)
            .expect("base64url header");
        let header: serde_json::Value = serde_json::from_slice(&header_bytes).expect("json header");
        assert_eq!(header["alg"], "EdDSA");
        assert_eq!(header["typ"], "secevent+jwt");
        assert_eq!(header["kid"], key.kid);
    }

    #[test]
    fn sign_set_claims_name_the_account_in_a_top_level_sub_id() {
        let key = test_key();
        let evt = Uuid::parse_str("12345678-1234-1234-1234-1234567890ab").unwrap();
        let when = DateTime::parse_from_rfc3339("2026-05-21T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let slashed = SetIssuers {
            set: "https://forseti.example.com/",
            subject: "https://forseti.example.com/hydra/",
        };
        let jws = sign_set(key, slashed, evt, "kratos-user-id", "client-abc", when).expect("sign");
        let payload_b64 = jws.split('.').nth(1).unwrap();
        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .expect("base64url payload");
        let claims: serde_json::Value = serde_json::from_slice(&payload_bytes).expect("claims");
        assert_eq!(
            claims,
            json!({
                "iss": "https://forseti.example.com",
                "aud": "client-abc",
                "iat": when.timestamp(),
                "jti": "12345678-1234-1234-1234-1234567890ab",
                "sub_id": {
                    "format": "iss_sub",
                    "iss": "https://forseti.example.com/hydra/",
                    "sub": "kratos-user-id",
                },
                "events": {
                    "https://schemas.openid.net/secevent/risc/event-type/account-purged": {},
                },
            })
        );
    }

    #[test]
    fn extract_subject_from_jws_round_trip() {
        let key = test_key();
        let evt = Uuid::new_v4();
        let jws = sign_set(
            key,
            ISSUERS,
            evt,
            "kratos-user-42",
            "client-abc",
            Utc::now(),
        )
        .expect("sign");
        assert_eq!(
            extract_subject_from_jws(&jws),
            Some("kratos-user-42".to_string())
        );
    }

    #[test]
    fn extract_subject_from_jws_reads_the_subject_type_shape() {
        let claims = json!({
            "iss": "https://forseti.example.com/",
            "aud": "client-abc",
            "iat": 1_779_357_600,
            "jti": "12345678-1234-1234-1234-1234567890ab",
            "events": {
                event_type::ACCOUNT_PURGED: {
                    "subject": {
                        "subject_type": "iss-sub",
                        "iss": "https://forseti.example.com/hydra",
                        "sub": "kratos-user-42",
                    }
                }
            }
        });
        let jws = test_key().sign(&claims).expect("sign");
        assert_eq!(
            extract_subject_from_jws(&jws),
            Some("kratos-user-42".to_string())
        );
    }

    #[test]
    fn kid_is_deterministic() {
        // Two `SigningKey::load_or_generate` calls against the same
        // on-disk PEM produce the same `kid`.
        let dir = tempdir_path();
        let path = dir.join("kid-stability.pem");
        let _ = std::fs::remove_file(&path);
        let a = SigningKey::load_or_generate(&path, WebhookSigningAlg::EdDsa).expect("first load");
        let b = SigningKey::load_or_generate(&path, WebhookSigningAlg::EdDsa).expect("second load");
        assert_eq!(a.kid, b.kid);
        assert_eq!(a.kid.len(), 16);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn jwk_shape_advertises_eddsa_signing_key() {
        let key = test_key();
        assert_eq!(key.jwk["kty"], "OKP");
        assert_eq!(key.jwk["crv"], "Ed25519");
        assert_eq!(key.jwk["use"], "sig");
        assert_eq!(key.jwk["alg"], "EdDSA");
        assert_eq!(key.jwk["kid"], key.kid);
        assert!(
            key.jwk["x"]
                .as_str()
                .map(|s| !s.is_empty())
                .unwrap_or(false)
        );
    }

    #[test]
    fn generated_key_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempdir_path();
        let path = dir.join("perms.pem");
        let _ = std::fs::remove_file(&path);
        SigningKey::load_or_generate(&path, WebhookSigningAlg::EdDsa).expect("generate");
        let mode = std::fs::metadata(&path)
            .expect("stat generated key")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn group_or_world_bits_are_flagged() {
        for (mode, flagged) in [
            (0o600, false),
            (0o400, false),
            (0o100_600, false),
            (0o640, true),
            (0o644, true),
            (0o604, true),
            (0o100_644, true),
        ] {
            assert_eq!(mode_is_group_or_world_accessible(mode), flagged, "{mode:o}");
        }
    }

    #[test]
    fn a_world_readable_key_still_loads() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempdir_path();
        let path = dir.join("loose.pem");
        let _ = std::fs::remove_file(&path);
        let generated =
            SigningKey::load_or_generate(&path, WebhookSigningAlg::EdDsa).expect("generate");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let loaded =
            SigningKey::load_or_generate(&path, WebhookSigningAlg::EdDsa).expect("loose key loads");
        assert_eq!(loaded.kid, generated.kid);
        let _ = std::fs::remove_file(&path);
    }

    /// Written by ed25519-dalek 2.2.0 `to_pkcs8_pem(LineEnding::LF)` from seed `0..32`.
    const DALEK2_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
        MFECAQEwBQYDK2VwBCIEIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n\
        gSEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=\n\
        -----END PRIVATE KEY-----\n";

    #[test]
    fn key_file_written_by_dalek2_loads_unchanged() {
        let dir = tempdir_path();
        let path = dir.join("dalek2.pem");
        std::fs::write(&path, DALEK2_PEM).expect("write golden pem");
        let loaded = SigningKey::load_or_generate(&path, WebhookSigningAlg::EdDsa)
            .expect("dalek 2 key loads");
        assert_eq!(loaded.kid, "Vkdap1RjR0wChd9d");
        assert_eq!(
            loaded.jwk,
            json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": "EdDSA",
                "kid": "Vkdap1RjR0wChd9d",
                "x": "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
            })
        );
        let reencoded = EdSigningKey::from_pkcs8_pem(DALEK2_PEM)
            .expect("decode golden pem")
            .to_pkcs8_pem(LineEnding::LF)
            .expect("re-encode");
        assert_eq!(reencoded.as_str(), DALEK2_PEM);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn invalid_pem_is_a_hard_error() {
        // A file that exists but isn't a valid Ed25519 PKCS#8 PEM must
        // fail loudly rather than silently regenerate.
        let dir = tempdir_path();
        let path = dir.join("invalid.pem");
        let _ = std::fs::remove_file(&path);
        std::fs::write(
            &path,
            "-----BEGIN PRIVATE KEY-----\nnot-actually-a-key\n-----END PRIVATE KEY-----\n",
        )
        .expect("seed invalid pem");
        assert!(SigningKey::load_or_generate(&path, WebhookSigningAlg::EdDsa).is_err());
        let _ = std::fs::remove_file(&path);
    }

    fn fresh_key(name: &str, alg: WebhookSigningAlg) -> (std::path::PathBuf, SigningKey) {
        let path = tempdir_path().join(name);
        let _ = std::fs::remove_file(&path);
        let key = SigningKey::load_or_generate(&path, alg).expect("generate");
        (path, key)
    }

    #[test]
    fn es384_set_verifies_against_the_published_jwk() {
        use jsonwebtoken::jwk::{Jwk, ThumbprintHash};
        use std::os::unix::fs::PermissionsExt as _;
        let (path, key) = fresh_key("es384.pem", WebhookSigningAlg::Es384);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        let jws = sign_set(
            &key,
            ISSUERS,
            Uuid::new_v4(),
            "user-1",
            "client-abc",
            Utc::now(),
        )
        .expect("sign");
        let header = jsonwebtoken::decode_header(&jws).unwrap();
        assert_eq!(header.alg, Algorithm::ES384);
        assert_eq!(header.typ.as_deref(), Some("secevent+jwt"));
        assert_eq!(header.kid.as_deref(), Some(key.kid.as_str()));

        let jwk: Jwk = serde_json::from_value(key.jwk.clone()).unwrap();
        assert_eq!(jwk.thumbprint(ThumbprintHash::SHA256).unwrap(), key.kid);
        let mut validation = jsonwebtoken::Validation::new(Algorithm::ES384);
        validation.set_audience(&["client-abc"]);
        validation.set_issuer(&[ISSUERS.set]);
        validation.set_required_spec_claims(&["iss", "aud"]);
        let decoding = jsonwebtoken::DecodingKey::from_jwk(&jwk).unwrap();
        let data = jsonwebtoken::decode::<serde_json::Value>(&jws, &decoding, &validation)
            .expect("verifies with the published JWK");
        assert_eq!(data.claims["sub_id"]["sub"], "user-1");

        let reloaded = SigningKey::load_or_generate(&path, WebhookSigningAlg::Es384).unwrap();
        assert_eq!(reloaded.kid, key.kid);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn es384_jwk_shape() {
        let (path, key) = fresh_key("es384-shape.pem", WebhookSigningAlg::Es384);
        let mut members: Vec<_> = key.jwk.as_object().unwrap().keys().cloned().collect();
        members.sort();
        assert_eq!(members, ["alg", "crv", "kid", "kty", "use", "x", "y"]);
        assert_eq!(key.jwk["kty"], "EC");
        assert_eq!(key.jwk["crv"], "P-384");
        assert_eq!(key.jwk["alg"], "ES384");
        assert_eq!(key.jwk["use"], "sig");
        assert_eq!(key.jwk["kid"], key.kid);
        for c in ["x", "y"] {
            let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(key.jwk[c].as_str().unwrap())
                .unwrap();
            assert_eq!(raw.len(), 48, "{c}");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn key_type_must_match_signing_alg() {
        let (ed_path, _) = fresh_key("mismatch-ed.pem", WebhookSigningAlg::EdDsa);
        let err = SigningKey::load_or_generate(&ed_path, WebhookSigningAlg::Es384)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(r#"holds an EdDSA key but [webhook].signing_alg is "ES384""#),
            "{err}"
        );
        let (ec_path, _) = fresh_key("mismatch-ec.pem", WebhookSigningAlg::Es384);
        let err = SigningKey::load_or_generate(&ec_path, WebhookSigningAlg::EdDsa)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(r#"holds an ES384 key but [webhook].signing_alg is "EdDSA""#),
            "{err}"
        );
        let _ = std::fs::remove_file(&ed_path);
        let _ = std::fs::remove_file(&ec_path);
    }

    #[test]
    fn a_p256_key_is_not_an_es384_key() {
        let path = tempdir_path().join("p256.pem");
        std::fs::write(&path, crate::oidc_rp::id_token::tests::EC_PEM).unwrap();
        let err = SigningKey::load_or_generate(&path, WebhookSigningAlg::Es384)
            .unwrap_err()
            .to_string();
        assert!(err.contains("is not a valid ES384 PKCS#8 PEM"), "{err}");
        let _ = std::fs::remove_file(&path);
    }
}
