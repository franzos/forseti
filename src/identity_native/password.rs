//! Password policy, NFC normalisation before Argon2id, and the optional HaveIBeenPwned range check.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use aws_lc_rs::digest;
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use unicode_normalization::{IsNormalized, UnicodeNormalization, is_nfc_quick};

use crate::argon2_pool::{self, HashError};

/// Lowest accepted `[identity].password_min_length`.
pub(crate) const MIN_LENGTH_FLOOR: usize = 8;
/// Longest accepted password, in characters.
pub(crate) const MAX_LENGTH: usize = 256;

const HIBP_BASE_URL: &str = "https://api.pwnedpasswords.com";
const HIBP_TIMEOUT: Duration = Duration::from_secs(2);
// A padded range answer is about 40 KiB.
const HIBP_BODY_LIMIT: usize = 512 * 1024;

/// `identity_credentials.config` for kind `password`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct PasswordConfig {
    /// Argon2id PHC string.
    pub(super) hashed_password: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PolicyError {
    TooShort {
        min_length: usize,
        actual_length: usize,
    },
    TooLong {
        max_length: usize,
        actual_length: usize,
    },
    TooSimilar,
    Breached,
}

impl PolicyError {
    /// The Kratos message id, its context, and the English text, for a flow node message.
    pub(super) fn message(&self) -> (u64, Value, String) {
        let reason = |reason: &str| {
            (
                4_000_005,
                json!({ "reason": reason }),
                format!("The password can not be used because {reason}."),
            )
        };
        match self {
            Self::TooShort {
                min_length,
                actual_length,
            } => (
                4_000_032,
                json!({ "min_length": min_length, "actual_length": actual_length }),
                format!(
                    "The password must be at least {min_length} characters long, but got {actual_length}."
                ),
            ),
            Self::TooLong { max_length, .. } => {
                reason(&format!("it is longer than {max_length} characters"))
            }
            Self::TooSimilar => reason("it is too similar to the identifier"),
            Self::Breached => {
                reason("it has been found in data breaches and must no longer be used")
            }
        }
    }
}

/// NFC form of `password` (NIST SP 800-63B-4 3.1.1.2), borrowed when it already is.
pub(super) fn normalise(password: &str) -> Cow<'_, str> {
    if is_nfc_quick(password.chars()) == IsNormalized::Yes {
        Cow::Borrowed(password)
    } else {
        Cow::Owned(password.nfc().collect())
    }
}

/// Length and identifier-similarity rules; the breach check is [`BreachCheck::is_breached`].
pub(super) fn check_policy(
    password: &str,
    email: &str,
    min_length: usize,
) -> Result<(), PolicyError> {
    let password = normalise(password);
    let password = password.as_ref();
    let actual_length = password.chars().count();
    if actual_length < min_length {
        return Err(PolicyError::TooShort {
            min_length,
            actual_length,
        });
    }
    if actual_length > MAX_LENGTH {
        return Err(PolicyError::TooLong {
            max_length: MAX_LENGTH,
            actual_length,
        });
    }
    if too_similar(email, password) {
        return Err(PolicyError::TooSimilar);
    }
    Ok(())
}

/// Kratos's rule: Levenshtein distance under 5, or a common substring over half the password.
fn too_similar(identifier: &str, password: &str) -> bool {
    let id: Vec<char> = identifier.to_lowercase().chars().collect();
    let pw: Vec<char> = password.to_lowercase().chars().collect();
    if id.is_empty() || pw.is_empty() || id.len() > MAX_LENGTH || pw.len() > MAX_LENGTH {
        return false;
    }
    levenshtein(&id, &pw) < 5 || longest_common_substring(&id, &pw) * 2 > pw.len()
}

fn levenshtein(a: &[char], b: &[char]) -> usize {
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let substitute = prev[j] + usize::from(ca != cb);
            cur[j + 1] = substitute.min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

fn longest_common_substring(a: &[char], b: &[char]) -> usize {
    let mut prev = vec![0usize; b.len() + 1];
    let mut cur = vec![0usize; b.len() + 1];
    let mut best = 0;
    for ca in a {
        for (j, cb) in b.iter().enumerate() {
            cur[j + 1] = if ca == cb { prev[j] + 1 } else { 0 };
            best = best.max(cur[j + 1]);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    best
}

fn over_length(password: &str) -> bool {
    password.chars().count() > MAX_LENGTH
}

/// Argon2id PHC string for the NFC form of `password`.
pub(super) async fn hash(permits: &Arc<Semaphore>, password: String) -> Result<String, HashError> {
    let password = normalise(&password).into_owned();
    if over_length(&password) {
        return Err(HashError::Failed(anyhow::anyhow!(
            "password is longer than {MAX_LENGTH} characters"
        )));
    }
    argon2_pool::hash(permits, password).await
}

/// Whether the NFC form of `password` matches `phc`. An over-length password costs one dummy
/// verify and answers `false`, as [`argon2_pool::verify`] does for an unusable `phc`.
pub(super) async fn verify(
    permits: &Arc<Semaphore>,
    password: String,
    phc: Option<String>,
) -> Result<bool, HashError> {
    let password = normalise(&password).into_owned();
    if over_length(&password) {
        return argon2_pool::verify(permits, String::new(), None).await;
    }
    argon2_pool::verify(permits, password, phc).await
}

/// HaveIBeenPwned range API (k-anonymity): only the first five hex characters of the SHA-1 leave the process.
pub(super) struct BreachCheck {
    client: &'static reqwest::Client,
    base_url: String,
}

impl BreachCheck {
    pub(super) fn new() -> Self {
        Self {
            client: crate::outbound::client(false),
            base_url: HIBP_BASE_URL.to_string(),
        }
    }

    /// A check against a local stand-in for the range API.
    #[cfg(test)]
    pub(super) fn at(base_url: String) -> Self {
        Self {
            client: crate::outbound::client(true),
            base_url,
        }
    }

    /// `true` only when the API lists the password; any failure answers `false`.
    pub(super) async fn is_breached(&self, password: &str) -> bool {
        let sha1 = hex::encode_upper(digest::digest(
            &digest::SHA1_FOR_LEGACY_USE_ONLY,
            normalise(password).as_bytes(),
        ));
        let (prefix, suffix) = sha1.split_at(5);
        match self.range(prefix).await {
            Ok(body) => listed(&body, suffix),
            Err(e) => {
                tracing::warn!(error = %e, "password breach check failed; accepting the password");
                false
            }
        }
    }

    /// The range body. Errors never carry the request URL: it holds the hash prefix.
    async fn range(&self, prefix: &str) -> Result<String> {
        let resp = self
            .client
            .get(format!("{}/range/{prefix}", self.base_url))
            .header("Add-Padding", "true")
            .timeout(HIBP_TIMEOUT)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(reqwest::Error::without_url)?;
        let body = crate::outbound::read_capped(resp, HIBP_BODY_LIMIT)
            .await
            .map_err(|e| match e {
                crate::outbound::FetchError::TooLarge => anyhow::anyhow!("range body too large"),
                _ => anyhow::anyhow!("range body read failed"),
            })?;
        Ok(String::from_utf8(body)?)
    }
}

/// Whether `suffix` appears with a non-zero count; padding entries carry a count of 0.
fn listed(body: &str, suffix: &str) -> bool {
    body.lines().any(|line| {
        line.trim().split_once(':').is_some_and(|(s, count)| {
            s.eq_ignore_ascii_case(suffix) && count.trim().parse::<u64>().is_ok_and(|c| c > 0)
        })
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn length_rules() {
        assert_eq!(
            check_policy("short1!", "ann@example.com", 8),
            Err(PolicyError::TooShort {
                min_length: 8,
                actual_length: 7
            })
        );
        assert!(check_policy("correct horse", "ann@example.com", 8).is_ok());
        assert_eq!(
            check_policy("correct horse", "ann@example.com", 14),
            Err(PolicyError::TooShort {
                min_length: 14,
                actual_length: 13
            })
        );
        let max = "x".repeat(MAX_LENGTH);
        assert!(check_policy(&max, "ann@example.com", 8).is_ok());
        assert_eq!(
            check_policy(&format!("{max}y"), "ann@example.com", 8),
            Err(PolicyError::TooLong {
                max_length: MAX_LENGTH,
                actual_length: MAX_LENGTH + 1
            })
        );
        // Characters, not bytes.
        assert!(check_policy("ääääääää", "ann@example.com", 8).is_ok());
    }

    #[test]
    fn policy_length_counts_nfc_characters() {
        let decomposed = "e\u{301}".repeat(8);
        assert_eq!(decomposed.chars().count(), 16);
        assert!(check_policy(&decomposed, "ann@example.com", 8).is_ok());
        assert_eq!(
            check_policy(&decomposed, "ann@example.com", 9),
            Err(PolicyError::TooShort {
                min_length: 9,
                actual_length: 8
            })
        );
        let long = "e\u{301}".repeat(MAX_LENGTH);
        assert!(check_policy(&long, "ann@example.com", 8).is_ok());
    }

    #[test]
    fn similarity_to_email() {
        let email = "Ann.Smith@example.com";
        for similar in [
            "ann.smith@example.com",
            "ann.smith@example.co",
            "Ann.Smith@Example.com1",
            "ann.smith@exam",
            "xxann.smith@exyy",
        ] {
            assert_eq!(
                check_policy(similar, email, 8),
                Err(PolicyError::TooSimilar),
                "{similar}"
            );
        }
        for fine in [
            "correct horse battery staple",
            "ann-likes-tea-a-lot",
            "Tr0ub4dor&3xtra",
        ] {
            assert!(check_policy(fine, email, 8).is_ok(), "{fine}");
        }
    }

    #[test]
    fn edit_distance_and_substring() {
        let c = |s: &str| s.chars().collect::<Vec<_>>();
        assert_eq!(levenshtein(&c("kitten"), &c("sitting")), 3);
        assert_eq!(levenshtein(&c(""), &c("abc")), 3);
        assert_eq!(longest_common_substring(&c("xabcdy"), &c("zabcdw")), 4);
        assert_eq!(longest_common_substring(&c("abc"), &c("xyz")), 0);
    }

    #[test]
    fn messages_use_catalogued_ids() {
        let (id, ctx, text) = PolicyError::TooShort {
            min_length: 8,
            actual_length: 3,
        }
        .message();
        assert_eq!(id, 4_000_032);
        assert_eq!(ctx, json!({ "min_length": 8, "actual_length": 3 }));
        assert_eq!(
            text,
            "The password must be at least 8 characters long, but got 3."
        );
        for err in [
            PolicyError::TooLong {
                max_length: 256,
                actual_length: 300,
            },
            PolicyError::TooSimilar,
            PolicyError::Breached,
        ] {
            let (id, ctx, text) = err.message();
            assert_eq!(id, 4_000_005);
            let reason = ctx["reason"].as_str().unwrap();
            assert_eq!(
                text,
                format!("The password can not be used because {reason}.")
            );
        }
    }

    fn permits(n: usize) -> Arc<Semaphore> {
        Arc::new(Semaphore::new(n))
    }

    #[tokio::test]
    async fn nfc_composed_and_decomposed_hash_and_verify_alike() {
        let permits = permits(1);
        let composed = "caf\u{e9} cr\u{e8}me br\u{fb}l\u{e9}e";
        let decomposed = "cafe\u{301} cre\u{300}me bru\u{302}le\u{301}e";
        assert_ne!(composed, decomposed);
        for (stored, typed) in [(composed, decomposed), (decomposed, composed)] {
            let phc = hash(&permits, stored.into()).await.unwrap();
            assert!(
                verify(&permits, typed.into(), Some(phc.clone()))
                    .await
                    .unwrap()
            );
            assert!(verify(&permits, stored.into(), Some(phc)).await.unwrap());
        }
        let over = "e\u{301}".repeat(MAX_LENGTH);
        let phc = hash(&permits, over.clone()).await.unwrap();
        assert!(verify(&permits, over, Some(phc)).await.unwrap());
    }

    #[tokio::test]
    async fn over_length_input_is_refused_by_hash_and_never_verifies() {
        let permits = permits(1);
        let max = "x".repeat(MAX_LENGTH);
        let phc = hash(&permits, max.clone()).await.unwrap();
        assert!(
            verify(&permits, max.clone(), Some(phc.clone()))
                .await
                .unwrap()
        );
        let long = format!("{max}x");
        assert!(matches!(
            hash(&permits, long.clone()).await,
            Err(HashError::Failed(_))
        ));
        let long_phc = argon2_pool::hash_blocking(long.as_bytes()).unwrap();
        assert!(!verify(&permits, long, Some(long_phc)).await.unwrap());
    }

    #[test]
    fn range_body_parsing() {
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n\
                    00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n\
                    011053FD0102E94D6AE2F8B83D76FAF94F6:3\r\n";
        assert!(listed(body, "011053FD0102E94D6AE2F8B83D76FAF94F6"));
        assert!(listed(body, "0018a45c4d1def81644b54ab7f969b88d65"));
        assert!(
            !listed(body, "00D4F6E8FA6EECAD2A3AA415EEC418D38EC"),
            "padding entry"
        );
        assert!(!listed(body, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"));
    }

    type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

    async fn stub(body: &'static str, status: u16, delay: Duration) -> (BreachCheck, Seen) {
        let seen: Seen = Arc::default();
        let seen_in = seen.clone();
        let app = axum::Router::new().route(
            "/range/{prefix}",
            axum::routing::get(
                move |axum::extract::Path(prefix): axum::extract::Path<String>,
                      headers: axum::http::HeaderMap| {
                    let seen = seen_in.clone();
                    async move {
                        let padding = headers
                            .get("add-padding")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        seen.lock().unwrap().push((prefix, padding));
                        tokio::time::sleep(delay).await;
                        (axum::http::StatusCode::from_u16(status).unwrap(), body)
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let check = BreachCheck {
            client: crate::outbound::client(true),
            base_url: format!("http://{addr}"),
        };
        (check, seen)
    }

    // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
    const PASSWORD_SUFFIX_LINE: &str =
        "1E4C9B93F3F0682250B6CF8331B7EE68FD8:10434004\r\n0000000000000000000000000000000000A:0\r\n";

    #[tokio::test]
    async fn breached_password_is_reported_with_prefix_and_padding() {
        let (check, seen) = stub(PASSWORD_SUFFIX_LINE, 200, Duration::ZERO).await;
        assert!(check.is_breached("password").await);
        assert!(!check.is_breached("correct horse battery staple").await);
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0], ("5BAA6".to_string(), Some("true".to_string())));
    }

    #[tokio::test]
    async fn breach_check_hashes_the_nfc_form() {
        let (check, seen) = stub("", 200, Duration::ZERO).await;
        check.is_breached("caf\u{e9}").await;
        check.is_breached("cafe\u{301}").await;
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].0, seen[1].0);
    }

    #[tokio::test]
    async fn failure_messages_leave_out_the_hash_prefix() {
        let (check, _) = stub(PASSWORD_SUFFIX_LINE, 503, Duration::ZERO).await;
        let unreachable = BreachCheck {
            client: crate::outbound::client(true),
            base_url: "http://127.0.0.1:9".to_string(),
        };
        for check in [check, unreachable] {
            let e = check.range("5BAA6").await.unwrap_err();
            let text = format!("{e:#} {e:?}");
            assert!(!text.contains("5BAA6"), "{text}");
            assert!(!text.contains("/range/"), "{text}");
        }
    }

    #[tokio::test]
    async fn failures_fail_open() {
        let (check, _) = stub(PASSWORD_SUFFIX_LINE, 503, Duration::ZERO).await;
        assert!(!check.is_breached("password").await);
        let (check, _) = stub(PASSWORD_SUFFIX_LINE, 200, Duration::from_secs(3)).await;
        assert!(!check.is_breached("password").await);
        let unreachable = BreachCheck {
            client: crate::outbound::client(true),
            base_url: "http://127.0.0.1:9".to_string(),
        };
        assert!(!unreachable.is_breached("password").await);
    }
}
