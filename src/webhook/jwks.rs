//! Public JWKS endpoint for SET signature verification.

use std::collections::HashSet;
use std::path::Path;

use anyhow::anyhow;
use serde_json::{Value, json};

/// JWK members that carry private or symmetric key material (RFC 7518 section 6).
const PRIVATE_MEMBERS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// `GET /.well-known/webhook-jwks.json` — public JWKS for receivers to
/// verify SET signatures. Distinct from Hydra's `/.well-known/jwks.json`
/// (id_token signing) so a receiver can pin them separately if they want.
///
/// Cached for a day at the receiver — `kid` is deterministic across
/// Forseti restarts (derived from the public key), so cache hits survive
/// rolling restarts.
pub async fn jwks_endpoint(
    axum::extract::State(state): axum::extract::State<crate::state::AppState>,
) -> axum::response::Response {
    use axum::http::header;
    use axum::response::IntoResponse;
    let body = jwks_body(&state.signing_key);
    (
        axum::http::StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "max-age=86400, public"),
        ],
        body.to_string(),
    )
        .into_response()
}

fn jwks_body(key: &super::SigningKey) -> Value {
    let keys: Vec<&Value> = std::iter::once(&key.jwk)
        .chain(key.verification_jwks.iter())
        .collect();
    json!({ "keys": keys })
}

/// The public keys in the JWKS file at `path` (`[webhook].verification_jwks_path`). Refuses a key
/// with private members, a `kty` other than RSA, EC or OKP, or a `kid` that is missing, repeated
/// or equal to `signing_kid`.
pub fn load_verification_jwks(path: &Path, signing_kid: &str) -> anyhow::Result<Vec<Value>> {
    let err = |msg: String| anyhow!("webhook verification JWKS {path:?}: {msg}");
    let raw = std::fs::read_to_string(path).map_err(|e| err(e.to_string()))?;
    let keys = match serde_json::from_str::<Value>(&raw) {
        Ok(Value::Object(mut set)) => match set.remove("keys") {
            Some(Value::Array(keys)) => keys,
            _ => return Err(err(r#"expected {"keys": [...]}"#.into())),
        },
        Ok(_) => return Err(err(r#"expected {"keys": [...]}"#.into())),
        Err(e) => return Err(err(format!("not JSON: {e}"))),
    };
    let mut kids = HashSet::from([signing_kid]);
    for key in &keys {
        let Some(jwk) = key.as_object() else {
            return Err(err("every key must be a JSON object".into()));
        };
        let Some(kid) = jwk
            .get("kid")
            .and_then(Value::as_str)
            .filter(|k| !k.is_empty())
        else {
            return Err(err("every key needs a kid".into()));
        };
        if !matches!(
            jwk.get("kty").and_then(Value::as_str),
            Some("RSA" | "EC" | "OKP")
        ) {
            return Err(err(format!("key {kid:?}: kty must be RSA, EC or OKP")));
        }
        if let Some(member) = PRIVATE_MEMBERS.iter().find(|m| jwk.contains_key(**m)) {
            return Err(err(format!(
                "key {kid:?} has the private member {member:?}; list public keys only"
            )));
        }
        if !kids.insert(kid) {
            return Err(err(format!(
                "kid {kid:?} is listed twice or is the signing key's kid"
            )));
        }
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webhook::SigningKey;

    fn write(name: &str, body: &Value) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "forseti-webhook-jwks-{}-{name}.json",
            std::process::id()
        ));
        std::fs::write(&path, body.to_string()).unwrap();
        path
    }

    fn rsa(kid: &str) -> Value {
        json!({"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": "sXch", "e": "AQAB"})
    }

    #[test]
    fn unset_publishes_exactly_the_signing_key() {
        let key = SigningKey::ephemeral();
        assert_eq!(jwks_body(&key), json!({ "keys": [key.jwk] }));
    }

    #[test]
    fn verification_keys_follow_the_signing_key() {
        let mut key = SigningKey::ephemeral();
        let ec = json!({"kty": "EC", "kid": "next", "crv": "P-384", "x": "AA", "y": "AA"});
        let path = write("ok", &json!({ "keys": [rsa("old"), ec] }));
        key.verification_jwks = load_verification_jwks(&path, &key.kid).unwrap().into();
        assert_eq!(
            jwks_body(&key),
            json!({ "keys": [key.jwk, rsa("old"), ec] })
        );
    }

    #[test]
    fn refused_files() {
        let signing = SigningKey::ephemeral();
        let mut private = rsa("leak");
        private["d"] = json!("secret");
        let cases = [
            ("not-a-set", json!([rsa("a")]), "expected"),
            (
                "no-kid",
                json!({"keys": [{"kty": "RSA", "n": "x", "e": "AQAB"}]}),
                "needs a kid",
            ),
            (
                "oct",
                json!({"keys": [{"kty": "oct", "kid": "s", "k": "AA"}]}),
                "kty must be",
            ),
            (
                "private",
                json!({ "keys": [private] }),
                "private member \"d\"",
            ),
            (
                "twice",
                json!({ "keys": [rsa("a"), rsa("a")] }),
                "listed twice",
            ),
            (
                "same-kid",
                json!({ "keys": [rsa(&signing.kid)] }),
                "listed twice",
            ),
        ];
        for (name, body, want) in cases {
            let err = load_verification_jwks(&write(name, &body), &signing.kid).unwrap_err();
            assert!(err.to_string().contains(want), "{name}: {err}");
        }
        let missing = std::env::temp_dir().join("forseti-webhook-jwks-missing.json");
        assert!(load_verification_jwks(&missing, &signing.kid).is_err());
    }
}
