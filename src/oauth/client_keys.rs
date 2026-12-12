//! The rules for a JWK Set a client registers inline as `jwks`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

use crate::oidc_rp::discovery::Jwk;
use crate::oidc_rp::id_token::decoding_key;

pub(crate) const MIN_RSA_BITS: usize = 2048;
/// A registered `jwks` may be as large as a fetched one.
pub(crate) const MAX_JWKS_BYTES: usize = 64 * 1024;
/// Members of a private or symmetric JWK (RFC 7518 section 6).
const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// A set of at most 64 KiB holding public RS256 or ES256 signing keys only, no two of one type
/// sharing a `kid` or both without one.
pub(crate) fn check_set(set: &Value) -> Result<(), &'static str> {
    if set.to_string().len() > MAX_JWKS_BYTES {
        return Err("jwks is larger than 64 KiB");
    }
    let keys = set
        .get("keys")
        .and_then(Value::as_array)
        .filter(|k| !k.is_empty())
        .ok_or("jwks must be a JSON Web Key Set with at least one key")?;
    let mut seen = std::collections::HashSet::new();
    for key in keys {
        check_jwk(key)?;
        // `select_key` finds two candidates for such a pair and refuses every assertion.
        let pair = (key["kty"].as_str(), key.get("kid").and_then(Value::as_str));
        if !seen.insert(pair) {
            return Err("jwks holds two keys of one type with the same kid, or without a kid");
        }
    }
    Ok(())
}

pub(crate) fn check_jwk(jwk: &Value) -> Result<(), &'static str> {
    let obj = jwk.as_object().ok_or("jwks keys must be JSON objects")?;
    if obj.get("kty").and_then(Value::as_str) == Some("oct")
        || PRIVATE_MEMBERS.iter().any(|m| obj.contains_key(*m))
    {
        return Err(
            "jwks must hold public keys only: it holds a private or symmetric key, which was not \
             stored",
        );
    }
    let parsed: Jwk =
        serde_json::from_value(jwk.clone()).map_err(|_| "jwks holds a malformed key")?;
    if parsed.use_.as_deref().is_some_and(|u| u != "sig") {
        return Err("jwks keys must have use sig or no use");
    }
    let alg = match (parsed.kty.as_str(), parsed.crv.as_deref()) {
        ("RSA", _) => "RS256",
        ("EC", Some("P-256")) => "ES256",
        _ => return Err("jwks keys must be RSA or EC P-256 keys"),
    };
    if parsed.alg.as_deref().is_some_and(|a| a != alg) {
        return Err("a jwks key's alg must be RS256 for an RSA key and ES256 for an EC key");
    }
    let usable = if alg == "RS256" {
        rsa_bits(&parsed) >= MIN_RSA_BITS
    } else {
        [&parsed.x, &parsed.y].iter().all(|c| {
            c.as_deref()
                .and_then(|c| URL_SAFE_NO_PAD.decode(c).ok())
                .is_some_and(|c| c.len() == 32)
        })
    };
    if !usable || decoding_key(&parsed).is_err() {
        return Err("jwks keys must be RSA keys of at least 2048 bits or complete EC P-256 keys");
    }
    Ok(())
}

/// Bits of an RSA key's modulus, leading zero bits aside; 0 without a readable `n`.
pub(crate) fn rsa_bits(jwk: &Jwk) -> usize {
    let Some(n) = jwk
        .n
        .as_deref()
        .and_then(|n| URL_SAFE_NO_PAD.decode(n).ok())
    else {
        return 0;
    };
    let n = &n[n.iter().take_while(|b| **b == 0).count()..];
    n.first()
        .map_or(0, |top| n.len() * 8 - top.leading_zeros() as usize)
}
