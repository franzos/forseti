//! The identity schema and audit template Kratos reads, as shipped with this
//! release. The OIDC mappers are pinned in `modify.rs`.

use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use crate::io::fingerprint;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinnedFile {
    IdentitySchema,
    AuditTemplate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinnedStatus {
    Current,
    /// A body an earlier release shipped; `lacks` completes "it lacks ...".
    Superseded {
        lacks: &'static str,
    },
    Custom,
}

const LACKS_SESSION_ID: &str = "the `kratos_session_id` field, so after a password change Forseti can't end the app sessions and grants of the user's other browsers, nor their Kratos sessions where no `revoke_active_sessions` hook does";
const LACKS_LANGUAGE: &str =
    "the `preferred_language` trait, so Kratos rejects the language a user picks";

/// Fingerprints of earlier shipped bodies, and what each one lacks.
const SUPERSEDED_SCHEMAS: &[(&str, &str)] = &[
    ("9188d9e3", LACKS_LANGUAGE),
    (
        "fce753b5",
        "the languages fr, es, it, pt, ru, th, ar and zh in `preferred_language`, so Kratos rejects them",
    ),
];
const SUPERSEDED_AUDIT_TEMPLATES: &[(&str, &str)] = &[
    ("6b93af6d", LACKS_SESSION_ID),
    ("1ef57ee2", LACKS_SESSION_ID),
];

impl PinnedFile {
    /// The name `init` writes it under.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::IdentitySchema => "identity.schema.json",
            Self::AuditTemplate => "audit_event.jsonnet",
        }
    }

    pub(crate) fn body(self) -> &'static str {
        match self {
            Self::IdentitySchema => include_str!("../assets/identity.schema.json"),
            Self::AuditTemplate => include_str!("../assets/audit_event.jsonnet"),
        }
    }

    pub(crate) fn classify(self, body: &str) -> PinnedStatus {
        let fp = fingerprint(body);
        if fp == fingerprint(self.body()) {
            return PinnedStatus::Current;
        }
        let superseded = match self {
            Self::IdentitySchema => SUPERSEDED_SCHEMAS,
            Self::AuditTemplate => SUPERSEDED_AUDIT_TEMPLATES,
        };
        superseded
            .iter()
            .find(|(old, _)| *old == fp)
            .map_or(PinnedStatus::Custom, |&(_, lacks)| {
                PinnedStatus::Superseded { lacks }
            })
    }

    /// What Forseti needs and a customized body lacks; completes "it lacks ...".
    pub(crate) fn custom_lacks(self, body: &str) -> Option<&'static str> {
        match self {
            Self::IdentitySchema => forbids_preferred_language(body).then_some(LACKS_LANGUAGE),
            Self::AuditTemplate => (!sends_session_id(body)).then_some(LACKS_SESSION_ID),
        }
    }
}

fn forbids_preferred_language(schema: &str) -> bool {
    let Ok(schema) = serde_json::from_str::<Value>(schema) else {
        return false;
    };
    let traits = &schema["properties"]["traits"];
    traits["additionalProperties"] == Value::Bool(false)
        && traits["properties"].get("preferred_language").is_none()
}

/// Whether an audit template names the acting session outside comments.
pub(crate) fn sends_session_id(template: &str) -> bool {
    without_comments(template).contains("kratos_session_id")
}

fn without_comments(jsonnet: &str) -> String {
    let mut out = String::with_capacity(jsonnet.len());
    let mut quote = None;
    let mut rest = jsonnet;
    while let Some(c) = rest.chars().next() {
        let comment = match quote {
            None if rest.starts_with("/*") => {
                Some(rest[2..].find("*/").map_or(rest.len(), |end| end + 4))
            }
            None if c == '#' || rest.starts_with("//") => {
                Some(rest.find('\n').unwrap_or(rest.len()))
            }
            _ => None,
        };
        if let Some(len) = comment {
            rest = &rest[len..];
            continue;
        }
        let mut len = c.len_utf8();
        match quote {
            Some(_) if c == '\\' => len += rest[len..].chars().next().map_or(0, char::len_utf8),
            Some(open) if c == open => quote = None,
            None if c == '"' || c == '\'' => quote = Some(c),
            _ => {}
        }
        out.push_str(&rest[..len]);
        rest = &rest[len..];
    }
    out
}

/// The body inside a `base64://` URL, in the padded standard alphabet Kratos reads.
pub(crate) fn decode_base64_url(url: &str) -> anyhow::Result<String> {
    let encoded = url
        .strip_prefix("base64://")
        .context("not a base64:// URL")?;
    let bytes = STANDARD.decode(encoded).context("invalid base64")?;
    String::from_utf8(bytes).context("the decoded body is not UTF-8")
}

#[cfg(test)]
mod tests {
    use super::PinnedFile::{AuditTemplate, IdentitySchema};
    use super::*;

    const OLD_BODIES: [(PinnedFile, &str, &str); 4] = [
        (
            IdentitySchema,
            include_str!("../tests/fixtures/identity.schema-0.1.0.json"),
            "the `preferred_language` trait",
        ),
        (
            IdentitySchema,
            include_str!("../tests/fixtures/identity.schema-0.1.9.json"),
            "fr, es, it, pt, ru, th, ar and zh",
        ),
        (
            AuditTemplate,
            include_str!("../tests/fixtures/audit_event-0.1.0.jsonnet"),
            "`kratos_session_id`",
        ),
        (
            AuditTemplate,
            include_str!("../tests/fixtures/audit_event-0.1.6.jsonnet"),
            "`kratos_session_id`",
        ),
    ];

    fn assert_superseded(file: PinnedFile, body: &str, expected: &str) {
        match file.classify(body) {
            PinnedStatus::Superseded { lacks } => assert!(lacks.contains(expected), "{lacks}"),
            other => panic!("{file:?}: {other:?}"),
        }
    }

    #[test]
    fn assets_match_the_playground_files() {
        for (file, path) in [
            (IdentitySchema, "infra/kratos/identity.schema.json"),
            (AuditTemplate, "infra/kratos/audit_event.jsonnet"),
        ] {
            let playground = std::fs::read(crate::repo_file(path)).expect("playground file exists");
            assert!(
                file.body().as_bytes() == playground,
                "{path} differs from forseti-config/assets"
            );
        }
    }

    #[test]
    fn shipped_bodies_are_current_only_as_their_own_file() {
        assert_eq!(
            IdentitySchema.classify(IdentitySchema.body()),
            PinnedStatus::Current
        );
        assert_eq!(
            AuditTemplate.classify(AuditTemplate.body()),
            PinnedStatus::Current
        );
        assert_eq!(
            IdentitySchema.classify(AuditTemplate.body()),
            PinnedStatus::Custom
        );
        assert_eq!(
            AuditTemplate.classify(IdentitySchema.body()),
            PinnedStatus::Custom
        );
    }

    #[test]
    fn old_bodies_are_superseded_and_name_what_they_lack() {
        for (file, body, expected) in OLD_BODIES {
            assert_superseded(file, body, expected);
        }
    }

    #[test]
    fn edited_bodies_are_custom() {
        for file in [IdentitySchema, AuditTemplate] {
            assert_eq!(
                file.classify(&format!("{}\n", file.body())),
                PinnedStatus::Custom
            );
            assert_eq!(file.classify(""), PinnedStatus::Custom);
        }
    }

    #[test]
    fn a_customized_template_needs_the_session_id_outside_comments() {
        let lacks = |body: &str| AuditTemplate.custom_lacks(body).is_some();
        for sends in [
            "function(ctx) { kratos_session_id: ctx.session.id }",
            "{ url: 'https://x/#a', kratos_session_id: 1 }",
            "{ a: 'it\\'s // fine', 'kratos_session_id': 1 }",
            "/* it's */ { kratos_session_id: 1 } // note",
        ] {
            assert!(!lacks(sends), "{sends}");
        }
        for silent in [
            "function(ctx) {}",
            "{ a: 1, // kratos_session_id",
            "{ a: 1, # kratos_session_id",
            "{ /* a: 1,\n kratos_session_id: 2 */ }",
            "{ /*/ kratos_session_id */ }",
            "{ /* kratos_session_id",
        ] {
            assert!(lacks(silent), "{silent}");
        }
        assert!(lacks(
            "// kratos_session_id\nfunction(ctx) {\n  # kratos_session_id\n}"
        ));
    }

    #[test]
    fn a_customized_schema_needs_preferred_language_only_when_it_forbids_others() {
        let lacks = |traits: &str| {
            IdentitySchema
                .custom_lacks(&format!(r#"{{"properties": {{"traits": {traits}}}}}"#))
                .is_some()
        };
        assert!(lacks(r#"{"additionalProperties": false}"#));
        assert!(!lacks(r#"{"properties": {"email": {}}}"#));
        assert!(!lacks(
            r#"{"properties": {"preferred_language": {}}, "additionalProperties": false}"#
        ));
    }

    #[test]
    fn base64_urls_classify_like_files() {
        let url = |body: &str| format!("base64://{}", STANDARD.encode(body));
        for file in [IdentitySchema, AuditTemplate] {
            let body = decode_base64_url(&url(file.body())).unwrap();
            assert_eq!(file.classify(&body), PinnedStatus::Current);
        }
        for (file, body, expected) in OLD_BODIES {
            assert_superseded(file, &decode_base64_url(&url(body)).unwrap(), expected);
        }
    }

    #[test]
    fn unreadable_base64_urls_are_errors() {
        for url in [
            "file:///etc/config/kratos/audit_event.jsonnet",
            "base64://not base64",
            "base64:///w==",
        ] {
            assert!(decode_base64_url(url).is_err(), "{url}");
        }
    }
}
