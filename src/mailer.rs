//! Forseti-owned mail transport for org-invite + claim-email mail, and on the native build for the
//! self-service mail (Kratos's courier handles it on the Ory build). Forseti sends directly because Kratos v26 has no usable one-off
//! `POST /admin/courier/messages` (returns 405). Provider selection + credentials come from
//! polymail's `ProviderConfig`, flattened under `[email]`; see `config::EmailConfig`.

use anyhow::Result;
use polymail::{Address, Body, Email, Mailer, ProviderConfig, SendError};

use crate::config::AppConfig;

/// The `[email]` provider, built once and shared by every send; an SMTP provider keeps a
/// connection pool across sends.
pub struct Transport {
    /// `None` when `[email]` is absent or disabled.
    mailer: Option<Box<dyn Mailer>>,
    from_name: Option<String>,
    from_address: String,
}

impl Transport {
    /// Builds the provider when mail is on; fails on a provider `build()` rejects.
    pub fn new(cfg: &AppConfig) -> Result<Self> {
        Self::build_with(cfg, ProviderConfig::build)
    }

    fn build_with(
        cfg: &AppConfig,
        build: impl FnOnce(ProviderConfig) -> Result<Box<dyn Mailer>, SendError>,
    ) -> Result<Self> {
        let email = cfg.email.as_ref().filter(|c| c.enabled);
        let mailer = email
            .map(|c| build(c.provider.clone()))
            .transpose()
            .map_err(|e| anyhow::anyhow!("email provider build failed: {e}"))?;
        let from_address = email
            .and_then(|c| c.from_address.clone())
            .unwrap_or_else(|| {
                let host = url::Url::parse(&cfg.self_.url)
                    .ok()
                    .and_then(|u| u.host_str().map(|h| h.to_string()))
                    .unwrap_or_else(|| "localhost".to_string());
                format!("noreply@{host}")
            });
        Ok(Self {
            mailer,
            from_name: email
                .and_then(|c| c.from_name.clone())
                .filter(|n| !n.is_empty()),
            from_address,
        })
    }

    /// Whether a provider is configured; `false` means every send logs and skips.
    pub fn is_enabled(&self) -> bool {
        self.mailer.is_some()
    }

    /// Send a plaintext mail. When mail is off, logs the recipient and subject
    /// and returns Ok without sending.
    pub async fn send_text(&self, recipient: &str, subject: &str, body: &str) -> Result<()> {
        self.send(recipient, subject, Body::Text(body.to_string()))
            .await
    }

    /// [`Transport::send_text`] with an HTML alternative to the text part.
    #[cfg(feature = "identity-native")]
    pub async fn send_multipart(
        &self,
        recipient: &str,
        subject: &str,
        text: &str,
        html: &str,
    ) -> Result<()> {
        let body = Body::Both {
            html: html.to_string(),
            text: text.to_string(),
        };
        self.send(recipient, subject, body).await
    }

    async fn send(&self, recipient: &str, subject: &str, body: Body) -> Result<()> {
        let Some(mailer) = &self.mailer else {
            tracing::info!(
                recipient = recipient,
                subject = subject,
                "email disabled; mail not sent"
            );
            return Ok(());
        };

        let from = match &self.from_name {
            Some(name) => Address::with_name(self.from_address.clone(), name),
            None => Address::new(self.from_address.clone()),
        };

        let email = Email::builder(from, subject, body)
            .to(recipient)
            .build()
            .map_err(|e| anyhow::anyhow!("compose mail failed: {e}"))?;

        mailer
            .send(&email)
            .await
            .map(|_| ())
            .map_err(|e| anyhow::anyhow!("email send failed: {e}"))
    }
}

/// Pragmatic addr-spec check for user-submitted addresses. Requires exactly
/// one `@`, a non-empty local part, a dotted domain with non-empty labels, no
/// whitespace or control characters, and none of the RFC 5322 specials that
/// let an address carry a display name, a comment, a quoted local part or a
/// second recipient. Stricter than RFC 5321; the real bounce check is delivery.
pub fn is_valid_email(addr: &str) -> bool {
    // RFC 5321 path limit; a longer address cannot be mailed.
    if addr.len() > 254 {
        return false;
    }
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
    use std::cell::Cell;

    use super::{Transport, is_valid_email, sanitize_line};
    use crate::config::AppConfig;

    fn counted(cfg: &AppConfig, builds: &Cell<u32>) -> Transport {
        Transport::build_with(cfg, |p| {
            builds.set(builds.get() + 1);
            p.build()
        })
        .unwrap()
    }

    #[tokio::test]
    async fn sends_reuse_the_transport_built_once() {
        let mut cfg = AppConfig::test_fixture();
        cfg.email = Some(
            serde_json::from_str(
                r#"{"from_address":"noreply@forseti.test","provider":"smtp","host":"127.0.0.1","port":1,"tls":"none"}"#,
            )
            .unwrap(),
        );
        let builds = Cell::new(0);
        let transport = counted(&cfg, &builds);
        assert!(transport.is_enabled());
        for _ in 0..2 {
            let err = transport.send_text("a@x.test", "s", "b").await.unwrap_err();
            assert!(format!("{err:#}").contains("email send failed"), "{err:#}");
        }
        assert_eq!(builds.get(), 1);
    }

    #[tokio::test]
    async fn disabled_mail_builds_nothing_and_skips_sends() {
        let mut cfg = AppConfig::test_fixture();
        cfg.email = Some(
            serde_json::from_str(r#"{"enabled":false,"provider":"sendgrid","api_key":""}"#)
                .unwrap(),
        );
        for email in [None, cfg.email.take()] {
            cfg.email = email;
            let builds = Cell::new(0);
            let transport = counted(&cfg, &builds);
            assert!(!transport.is_enabled());
            transport.send_text("a@x.test", "s", "b").await.unwrap();
            assert_eq!(builds.get(), 0);
        }
    }

    #[tokio::test]
    async fn a_provider_build_error_fails_construction() {
        let mut cfg = AppConfig::test_fixture();
        cfg.email = Some(
            serde_json::from_str(
                r#"{"from_address":"noreply@forseti.test","provider":"smtp","host":"127.0.0.1","tls":"none","user":"u","pass":"p"}"#,
            )
            .unwrap(),
        );
        let err = Transport::new(&cfg)
            .err()
            .expect("credentials over plaintext");
        assert!(format!("{err:#}").contains("email provider build failed"));
    }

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

    #[test]
    fn rejects_an_address_over_254_bytes() {
        let max = format!("{}@example.com", "a".repeat(254 - 12));
        assert_eq!(max.len(), 254);
        assert!(is_valid_email(&max));
        assert!(!is_valid_email(&format!("a{max}")));
        let multibyte = format!("{}@example.com", "ä".repeat(122));
        assert_eq!((multibyte.len(), multibyte.chars().count()), (256, 134));
        assert!(!is_valid_email(&multibyte));
    }
}
