//! Forseti-owned mail transport for org-invite + claim-email mail, and on the native build for the
//! self-service mail (Kratos's courier handles it on the Ory build). Forseti sends directly because Kratos v26 has no usable one-off
//! `POST /admin/courier/messages` (returns 405). Provider selection + credentials come from
//! polymail's `ProviderConfig`, flattened under `[email]`; see `config::EmailConfig`.

use anyhow::Result;
use polymail::{Address, Body, Email};

use crate::config::{EmailConfig, SelfConfig};

/// Whether an `[email]` section is present and enabled.
pub fn is_enabled(cfg: Option<&EmailConfig>) -> bool {
    cfg.is_some_and(|c| c.enabled)
}

/// Send a plaintext mail. When mail is off (see [`is_enabled`]), logs the
/// recipient and subject and returns Ok without sending.
pub async fn send_text(
    cfg: Option<&EmailConfig>,
    self_cfg: &SelfConfig,
    recipient: &str,
    subject: &str,
    body: &str,
) -> Result<()> {
    send(
        cfg,
        self_cfg,
        recipient,
        subject,
        Body::Text(body.to_string()),
    )
    .await
}

/// [`send_text`] with an HTML alternative to the text part.
#[cfg(feature = "identity-native")]
pub async fn send_multipart(
    cfg: Option<&EmailConfig>,
    self_cfg: &SelfConfig,
    recipient: &str,
    subject: &str,
    text: &str,
    html: &str,
) -> Result<()> {
    let body = Body::Both {
        html: html.to_string(),
        text: text.to_string(),
    };
    send(cfg, self_cfg, recipient, subject, body).await
}

async fn send(
    cfg: Option<&EmailConfig>,
    self_cfg: &SelfConfig,
    recipient: &str,
    subject: &str,
    body: Body,
) -> Result<()> {
    let Some(cfg) = cfg.filter(|c| is_enabled(Some(c))) else {
        tracing::info!(
            recipient = recipient,
            subject = subject,
            "email disabled; mail not sent"
        );
        return Ok(());
    };

    let from_address = cfg.from_address.clone().unwrap_or_else(|| {
        let host = url::Url::parse(&self_cfg.url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_string()))
            .unwrap_or_else(|| "localhost".to_string());
        format!("noreply@{host}")
    });

    let from = match cfg.from_name.as_deref().filter(|n| !n.is_empty()) {
        Some(name) => Address::with_name(from_address, name),
        None => Address::new(from_address),
    };

    let email = Email::builder(from, subject, body)
        .to(recipient)
        .build()
        .map_err(|e| anyhow::anyhow!("compose mail failed: {e}"))?;

    let mailer = cfg
        .provider
        .clone()
        .build()
        .map_err(|e| anyhow::anyhow!("email provider build failed: {e}"))?;

    mailer
        .send(&email)
        .await
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("email send failed: {e}"))
}

/// Pragmatic addr-spec check for user-submitted addresses. Requires exactly
/// one `@`, a non-empty local part, a dotted domain with non-empty labels, no
/// whitespace or control characters, and none of the RFC 5322 specials that
/// let an address carry a display name, a comment, a quoted local part or a
/// second recipient. Stricter than RFC 5321; the real bounce check is delivery.
pub fn is_valid_email(addr: &str) -> bool {
    let Some((local, domain)) = addr.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    if addr.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';' | ':' | '"' | '\\'
            )
    }) {
        return false;
    }
    let mut labels = domain.split('.').peekable();
    let has_dot = domain.contains('.');
    has_dot && labels.all(|l| !l.is_empty())
}

/// Replace every control character (CR/LF included) with a space before an
/// owner-controlled value is interpolated into a mail subject or body, so it
/// can't inject extra header or body lines.
pub(crate) fn sanitize_line(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{is_valid_email, sanitize_line};

    #[test]
    fn sanitize_line_replaces_control_chars() {
        assert_eq!(sanitize_line("Acme\r\nBcc: x\t\u{0}y"), "Acme  Bcc: x  y");
        assert_eq!(sanitize_line("Acme Engineering"), "Acme Engineering");
    }

    #[test]
    fn accepts_ordinary_addresses() {
        assert!(is_valid_email("user@example.com"));
        assert!(is_valid_email("a.b+tag@sub.example.co.uk"));
    }

    #[test]
    fn rejects_malformed_addresses() {
        for bad in [
            "",
            "no-at-sign",
            "@example.com",
            "user@",
            "user@localhost",
            "user@@example.com",
            "user@exa mple.com",
            "user @example.com",
            "user@example..com",
            "\"x\"@example.com",
            "a,b@example.com",
            "a:b@example.com",
        ] {
            assert!(!is_valid_email(bad), "should reject {bad:?}");
        }
    }
}
