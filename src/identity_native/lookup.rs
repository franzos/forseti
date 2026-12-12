//! Lookup (backup) codes: generation, normalisation, and the hashes stored in the credential
//! config.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

use super::codes::MacKey;
use super::random_bytes;

pub(super) const COUNT: usize = 10;
const CODE_LEN: usize = 24;
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// Marks a stored value as a hash; values without it are MACs under the `cookie_secret` keys.
const HASH_PREFIX: &str = "sha256:";

/// `identity_credentials.config` for kind `lookup_secret`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct LookupConfig {
    pub(super) codes: Vec<LookupCode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct LookupCode {
    /// `sha256:` and the hex hash, or the hex MAC of a set stored before hashing.
    pub(super) mac: String,
    pub(super) used_at: Option<String>,
}

/// [`COUNT`] fresh codes in display form, `xxxx-xxxx-xxxx-xxxx-xxxx-xxxx` (120 bits each).
pub(super) fn generate() -> Vec<String> {
    (0..COUNT)
        .map(|_| {
            let raw: [u8; CODE_LEN] = random_bytes();
            // 256 is a multiple of 32, so masking keeps the alphabet uniform.
            let chars: Vec<char> = raw
                .iter()
                .map(|b| char::from(ALPHABET[usize::from(b & 31)]))
                .collect();
            chars
                .chunks(4)
                .map(|c| c.iter().collect::<String>())
                .collect::<Vec<_>>()
                .join("-")
        })
        .collect()
}

/// Lowercase with spaces and dashes removed, so `ABCD EFGH-ijkl` and `abcd-efgh-ijkl` are the same code.
pub(super) fn normalize(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

/// `sha256:` and the hex SHA-256 of the identity id, a NUL byte and the normalised code.
fn hash(identity_id: &str, normalized: &str) -> String {
    // Identity ids are UUIDs and never hold a NUL, so the input splits one way only.
    let digest = Sha256::new()
        .chain_update(identity_id)
        .chain_update(b"\0")
        .chain_update(normalized)
        .finalize();
    format!("{HASH_PREFIX}{}", hex::encode(digest))
}

/// The stored config for freshly generated `codes`, none used.
pub(super) fn config_for(identity_id: &str, codes: &[String]) -> LookupConfig {
    LookupConfig {
        codes: codes
            .iter()
            .map(|code| LookupCode {
                mac: hash(identity_id, &normalize(code)),
                used_at: None,
            })
            .collect(),
    }
}

/// A config in the MAC format sets were stored in before hashing.
#[cfg(test)]
pub(super) fn mac_config_for(key: &MacKey, identity_id: &str, codes: &[String]) -> LookupConfig {
    LookupConfig {
        codes: codes
            .iter()
            .map(|code| LookupCode {
                mac: key.hex(&[identity_id, &normalize(code)]),
                used_at: None,
            })
            .collect(),
    }
}

/// Index of the unused code `input` matches. Every row is compared in constant time against both
/// the hash and every key's MAC candidate, and the comparison its format calls for is kept.
pub(super) fn match_unused(
    key: &MacKey,
    identity_id: &str,
    input: &str,
    config: &LookupConfig,
) -> Option<usize> {
    let normalized = normalize(input);
    let hashed = hash(identity_id, &normalized);
    let candidates = key.all_hex(&[identity_id, &normalized]);
    let mut matched = Choice::from(0);
    let mut index = 0u64;
    for (i, code) in config.codes.iter().enumerate() {
        let stored = code.mac.as_bytes();
        let hash_equal = stored.ct_eq(hashed.as_bytes());
        let mut mac_equal = Choice::from(0);
        for candidate in &candidates {
            mac_equal |= stored.ct_eq(candidate.as_bytes());
        }
        let is_hash = Choice::from(u8::from(code.mac.starts_with(HASH_PREFIX)));
        let equal = Choice::conditional_select(&mac_equal, &hash_equal, is_hash);
        let hit = equal & Choice::from(u8::from(code.used_at.is_none()));
        index.conditional_assign(&(i as u64), hit);
        matched |= hit;
    }
    bool::from(matched).then(|| usize::try_from(index).expect("index came from a usize"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> MacKey {
        MacKey::new([3; 32])
    }

    const NEW_A: &str = "abcd-efgh-ijkl-mnop-qrst-uvwx";
    const NEW_B: &str = "2345-67ab-cdef-ghij-klmn-opqr";

    fn new_codes() -> Vec<String> {
        vec![NEW_A.to_string(), NEW_B.to_string()]
    }

    fn old_codes() -> Vec<String> {
        vec!["abcd-efgh-ijkl".to_string(), "mnop-qrst-uvwx".to_string()]
    }

    #[test]
    fn generates_ten_formatted_codes() {
        let codes = generate();
        assert_eq!(codes.len(), COUNT);
        for code in &codes {
            assert_eq!(code.len(), 29, "{code}");
            let parts: Vec<&str> = code.split('-').collect();
            assert_eq!(parts.len(), 6);
            assert!(parts.iter().all(|p| p.len() == 4));
            assert_eq!(normalize(code).len(), 24);
            assert!(normalize(code).bytes().all(|b| ALPHABET.contains(&b)));
        }
        let mut unique = codes.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), COUNT);
    }

    #[test]
    fn normalisation() {
        assert_eq!(normalize("ABCD-efgh-IJKL"), "abcdefghijkl");
        assert_eq!(normalize(" abcd efgh\tijkl "), "abcdefghijkl");
        assert_eq!(normalize("abcdefghijkl"), "abcdefghijkl");
        assert_eq!(normalize("ab--cd"), "abcd");
    }

    #[test]
    fn matches_normalised_input_and_skips_used() {
        let k = key();
        let mut config = config_for("id-1", &new_codes());
        assert_eq!(
            match_unused(&k, "id-1", "2345 67AB CDEF GHIJ KLMN OPQR", &config),
            Some(1)
        );
        assert_eq!(
            match_unused(&k, "id-1", "abcdefghijklmnopqrstuvwx", &config),
            Some(0)
        );
        assert_eq!(match_unused(&k, "id-2", NEW_A, &config), None);
        assert_eq!(
            match_unused(&k, "id-1", "abcd-efgh-ijkl-mnop-qrst-uvwy", &config),
            None
        );
        assert_eq!(match_unused(&k, "id-1", "abcd-efgh-ijkl", &config), None);
        config.codes[0].used_at = Some("2026-11-13T00:00:00Z".into());
        assert_eq!(match_unused(&k, "id-1", NEW_A, &config), None);
        assert_eq!(match_unused(&k, "id-1", NEW_B, &config), Some(1));
    }

    #[test]
    fn hashed_codes_verify_after_the_secret_changes() {
        use crate::secrets::Secrets;
        let label = b"forseti::identity::lookup-mac::v1";
        let config = config_for("id-1", &new_codes());
        let before = MacKey::from_secrets(&Secrets::single(&[0x41; 32]), label);
        let after = MacKey::from_secrets(&Secrets::single(&[0x42; 32]), label);
        assert_eq!(match_unused(&before, "id-1", NEW_B, &config), Some(1));
        assert_eq!(match_unused(&after, "id-1", NEW_B, &config), Some(1));
        assert_eq!(match_unused(&after, "id-2", NEW_B, &config), None);
    }

    #[test]
    fn mac_sets_verify_and_are_used_up() {
        let k = key();
        let mut config = mac_config_for(&k, "id-1", &old_codes());
        assert!(config.codes.iter().all(|c| !c.mac.starts_with(HASH_PREFIX)));
        assert_eq!(match_unused(&k, "id-1", "MNOP QRST UVWX", &config), Some(1));
        assert_eq!(match_unused(&k, "id-1", "abcdefghijkl", &config), Some(0));
        assert_eq!(match_unused(&k, "id-2", "abcd-efgh-ijkl", &config), None);
        config.codes[0].used_at = Some("2026-11-13T00:00:00Z".into());
        assert_eq!(match_unused(&k, "id-1", "abcd-efgh-ijkl", &config), None);
        assert_eq!(match_unused(&k, "id-1", "mnop-qrst-uvwx", &config), Some(1));
    }

    #[test]
    fn each_input_matches_only_its_own_format() {
        let k = key();
        let mut config = mac_config_for(&k, "id-1", &old_codes());
        config.codes.extend(config_for("id-1", &new_codes()).codes);
        assert_eq!(match_unused(&k, "id-1", "mnop-qrst-uvwx", &config), Some(1));
        assert_eq!(match_unused(&k, "id-1", NEW_A, &config), Some(2));
        assert_eq!(match_unused(&k, "id-1", NEW_B, &config), Some(3));
        assert_eq!(match_unused(&k, "id-2", NEW_B, &config), None);
    }

    #[test]
    fn mac_sets_verify_under_a_listed_secret_and_fail_after_removal() {
        use crate::secrets::Secrets;
        let label = b"forseti::identity::lookup-mac::v1";
        let (old, new) = ([0x41; 32], [0x42; 32]);
        let codes = old_codes();
        let config = mac_config_for(
            &MacKey::from_secrets(&Secrets::single(&old), label),
            "id-1",
            &codes,
        );
        let rotated = MacKey::from_secrets(&Secrets::new(vec![new.into(), old.into()]), label);
        assert_eq!(
            match_unused(&rotated, "id-1", "mnop-qrst-uvwx", &config),
            Some(1)
        );
        assert_eq!(
            match_unused(&rotated, "id-1", "abcd-efgh-ijkl", &config),
            Some(0)
        );
        assert_eq!(
            match_unused(&rotated, "id-2", "abcd-efgh-ijkl", &config),
            None
        );
        let dropped = MacKey::from_secrets(&Secrets::single(&new), label);
        assert_eq!(
            match_unused(&dropped, "id-1", "abcd-efgh-ijkl", &config),
            None
        );
        assert_eq!(
            match_unused(&dropped, "id-1", "mnop-qrst-uvwx", &config),
            None
        );
    }

    #[test]
    fn config_serialises_to_the_stored_shape() {
        use sha2::{Digest, Sha256};
        let config = config_for("id-1", &[NEW_A.to_string()]);
        let json = serde_json::to_value(&config).unwrap();
        assert_eq!(json["codes"][0]["used_at"], serde_json::Value::Null);
        let expected = hex::encode(Sha256::digest(b"id-1\0abcdefghijklmnopqrstuvwx"));
        assert_eq!(json["codes"][0]["mac"], format!("sha256:{expected}"));
    }
}
