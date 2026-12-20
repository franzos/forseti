//! Entry points the `fuzz/` crate drives. Everything else stays crate-private.

pub use crate::client_ip::forwarded_client_ip;
pub use crate::csrf::{token_is_valid, url_origin};
pub use crate::format::{humanise_timestamp, humanise_user_agent};
pub use crate::locale::{default_locale, from_accept_language, from_query_or_cookie};
pub use crate::secrets::Secrets;
pub use crate::signed_cookie::SignedCookie;
pub use crate::web::{safe_external_uri, safe_return_to_for_origin};

#[cfg(feature = "identity-native")]
const HOOK_BODY_MAX_LEN: usize = 4096;

#[cfg(feature = "identity-native")]
pub fn hook_body(source: &str) {
    // jrsonnet panics on a blank source; `read` refuses those before evaluation.
    if source.trim().is_empty() || source.len() > HOOK_BODY_MAX_LEN {
        return;
    }
    let _ = crate::identity_native::hooks::body::check(source, serde_json::json!({}));
}
