//! The Kratos-shaped `ctx` a hook body is evaluated against, or that is sent as the body.

use serde_json::{Map, Value, json};

use crate::backend::identity::FlowKind;
use crate::config::HookWhen;
use crate::identity_native::RequestMeta;
use crate::identity_native::flows::FlowRow;
use crate::identity_native::session::{self, SessionRow};
use crate::identity_native::store::{self, IdentityRow};

/// A `before` hook's ctx: the flow and the request, no identity or session.
pub(in crate::identity_native) fn before(flow: &FlowRow, req: &RequestMeta) -> Value {
    let mut headers = Map::new();
    for (name, value) in &req.headers {
        if let Value::Array(values) = headers
            .entry(canonical_header(name))
            .or_insert_with(|| Value::Array(Vec::new()))
        {
            values.push(json!(value));
        }
    }
    json!({
        "flow": {
            "id": flow.id,
            "type": "browser",
            "issued_at": flow.issued_at,
            "expires_at": flow.expires_at,
            "request_url": without_code(&flow.request_url),
        },
        "request_headers": headers,
        "request_method": req.method,
        "request_url": without_code(&req.url),
    })
}

/// An `after` hook's ctx; `session` where the flow has one.
pub(in crate::identity_native) fn after(
    flow: &FlowRow,
    req: &RequestMeta,
    identity: &IdentityRow,
    session: Option<&SessionRow>,
) -> anyhow::Result<Value> {
    let mut ctx = before(flow, req);
    ctx["identity"] = identity_json(identity);
    if let Some(s) = session {
        let methods = session::parse_methods(&s.methods)?
            .into_iter()
            .map(|m| {
                let mut entry = json!({
                    "method": m.method,
                    "aal": m.aal,
                    "completed_at": m.completed_at,
                });
                if let Some(provider) = m.provider {
                    entry["provider"] = json!(provider);
                }
                entry
            })
            .collect::<Vec<_>>();
        ctx["session"] = json!({
            "id": s.id,
            "authenticator_assurance_level": s.aal,
            "authentication_methods": methods,
        });
    }
    Ok(ctx)
}

/// Registration ctx before the identity is stored: its id is the nil UUID, as in Kratos.
pub(in crate::identity_native) fn unsaved_registration(
    flow: &FlowRow,
    req: &RequestMeta,
    identity: &IdentityRow,
) -> Value {
    let mut ctx = before(flow, req);
    ctx["identity"] = identity_json(identity);
    ctx["identity"]["id"] = json!(uuid::Uuid::nil().to_string());
    ctx
}

/// Never carries `metadata_admin` or credentials.
fn identity_json(row: &IdentityRow) -> Value {
    let verified = row.email_verified_at.is_some();
    let mut address = json!({
        "value": row.email,
        "verified": verified,
        "via": "email",
        "status": if verified { "completed" } else { "pending" },
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    });
    if let Some(at) = &row.email_verified_at {
        address["verified_at"] = json!(at);
    }
    let metadata_public = row
        .metadata_public
        .as_deref()
        .and_then(|m| serde_json::from_str::<Value>(m).ok())
        .unwrap_or(Value::Null);
    json!({
        "id": row.id,
        "state": if store::is_active(row) { "active" } else { "inactive" },
        "state_changed_at": row.state_changed_at,
        "traits": store::traits(row),
        "verifiable_addresses": [address],
        "metadata_public": metadata_public,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    })
}

/// Go's `CanonicalMIMEHeaderKey`, the form Kratos's `request_headers` keys take.
fn canonical_header(name: &str) -> String {
    let mut upper = true;
    name.chars()
        .map(|c| {
            let out = if upper {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            };
            upper = c == '-';
            out
        })
        .collect()
}

/// `url` without its `code` query parameters: a one-time code doesn't leave in a hook body.
fn without_code(url: &str) -> String {
    let (head, fragment) = match url.split_once('#') {
        Some((head, fragment)) => (head, Some(fragment)),
        None => (url, None),
    };
    let Some((base, query)) = head.split_once('?') else {
        return url.to_string();
    };
    let kept = query
        .split('&')
        .filter(|pair| {
            !url::form_urlencoded::parse(pair.as_bytes())
                .next()
                .is_some_and(|(key, _)| key == "code")
        })
        .collect::<Vec<_>>()
        .join("&");
    let mut out = base.to_string();
    if !kept.is_empty() {
        out.push('?');
        out.push_str(&kept);
    }
    if let Some(fragment) = fragment {
        out.push('#');
        out.push_str(fragment);
    }
    out
}

/// Boot-check ctx for `flow` and `when`; as in Kratos, only login and settings carry a session.
pub(super) fn sample(flow: FlowKind, when: HookWhen) -> Value {
    const AT: &str = "2026-01-01T00:00:00.000000+00:00";
    const LATER: &str = "2026-01-01T01:00:00.000000+00:00";
    const ID: &str = "00000000-0000-4000-8000-000000000001";
    let flow_row = FlowRow {
        id: "00000000-0000-4000-8000-000000000002".into(),
        kind: flow.path_segment().into(),
        state: "choose_method".into(),
        binding: None,
        identity_id: None,
        session_id: None,
        requested_aal: None,
        refresh: 0,
        return_to: None,
        request_url: format!(
            "https://id.example.com/self-service/{}/browser",
            flow.path_segment()
        ),
        context: "{}".into(),
        version: 0,
        issued_at: AT.into(),
        expires_at: LATER.into(),
    };
    let req = RequestMeta {
        locale: crate::locale::default_locale(),
        method: "POST".into(),
        url: format!(
            "https://id.example.com/self-service/{}?flow={}",
            flow.path_segment(),
            flow_row.id
        ),
        headers: vec![
            ("accept-language".into(), "en".into()),
            ("user-agent".into(), "Mozilla/5.0".into()),
        ],
        hooks_until: RequestMeta::hook_deadline(),
    };
    if when == HookWhen::Before {
        return before(&flow_row, &req);
    }
    let identity = IdentityRow {
        id: ID.into(),
        email: "user@example.com".into(),
        email_norm: "user@example.com".into(),
        email_verified_at: Some(AT.into()),
        first_name: Some("Ada".into()),
        last_name: Some("Lovelace".into()),
        preferred_language: Some("en".into()),
        state: "active".into(),
        state_changed_at: AT.into(),
        created_at: AT.into(),
        updated_at: AT.into(),
        metadata_public: None,
        metadata_admin: None,
        first_verified_at: Some(AT.into()),
    };
    let session = SessionRow {
        id: "00000000-0000-4000-8000-000000000003".into(),
        identity_id: ID.into(),
        token_hash: String::new(),
        aal: "aal1".into(),
        methods: format!(r#"[{{"method":"password","aal":"aal1","completed_at":"{AT}"}}]"#),
        issued_at: AT.into(),
        authenticated_at: AT.into(),
        expires_at: LATER.into(),
        revoked_at: None,
        ip_address: None,
        user_agent: None,
    };
    let session = matches!(flow, FlowKind::Login | FlowKind::Settings).then_some(&session);
    after(&flow_row, &req, &identity, session).expect("the sample session's methods parse")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn after_ctx_snapshot() {
        let row_methods = r#"[{"method":"password","aal":"aal1","completed_at":"t1"},{"method":"oidc","provider":"github","aal":"aal1","completed_at":"t2"}]"#;
        let session = SessionRow {
            id: "s".into(),
            identity_id: "i".into(),
            token_hash: "secret-hash".into(),
            aal: "aal2".into(),
            methods: row_methods.into(),
            issued_at: "t1".into(),
            authenticated_at: "t1".into(),
            expires_at: "t3".into(),
            revoked_at: None,
            ip_address: Some("192.0.2.1".into()),
            user_agent: Some("UA".into()),
        };
        let identity = IdentityRow {
            id: "i".into(),
            email: "a@example.com".into(),
            email_norm: "a@example.com".into(),
            email_verified_at: None,
            first_name: Some("A".into()),
            last_name: None,
            preferred_language: None,
            state: "inactive".into(),
            state_changed_at: "t0".into(),
            created_at: "t0".into(),
            updated_at: "t1".into(),
            metadata_public: Some(r#"{"plan":"pro"}"#.into()),
            metadata_admin: Some(r#"{"secret":"x"}"#.into()),
            first_verified_at: None,
        };
        let flow = FlowRow {
            request_url:
                "http://localhost:3000/self-service/verification?flow=f&code=12345678&x=%63ode"
                    .into(),
            ..flow_fixture()
        };
        let req = RequestMeta {
            url: "http://localhost:3000/self-service/verification?code=12345678#top".into(),
            headers: vec![
                ("accept-language".into(), "de".into()),
                ("sec-ch-ua".into(), "\"x\"".into()),
                ("accept-language".into(), "fr;q=0.5".into()),
            ],
            ..RequestMeta::fixture()
        };
        let ctx = after(&flow, &req, &identity, Some(&session)).unwrap();
        assert_eq!(
            serde_json::to_string_pretty(&ctx).unwrap(),
            r#"{
  "flow": {
    "id": "f",
    "type": "browser",
    "issued_at": "t0",
    "expires_at": "t9",
    "request_url": "http://localhost:3000/self-service/verification?flow=f&x=%63ode"
  },
  "request_headers": {
    "Accept-Language": [
      "de",
      "fr;q=0.5"
    ],
    "Sec-Ch-Ua": [
      "\"x\""
    ]
  },
  "request_method": "GET",
  "request_url": "http://localhost:3000/self-service/verification#top",
  "identity": {
    "id": "i",
    "state": "inactive",
    "state_changed_at": "t0",
    "traits": {
      "email": "a@example.com",
      "name": {
        "first": "A"
      }
    },
    "verifiable_addresses": [
      {
        "value": "a@example.com",
        "verified": false,
        "via": "email",
        "status": "pending",
        "created_at": "t0",
        "updated_at": "t1"
      }
    ],
    "metadata_public": {
      "plan": "pro"
    },
    "created_at": "t0",
    "updated_at": "t1"
  },
  "session": {
    "id": "s",
    "authenticator_assurance_level": "aal2",
    "authentication_methods": [
      {
        "method": "password",
        "aal": "aal1",
        "completed_at": "t1"
      },
      {
        "method": "oidc",
        "aal": "aal1",
        "completed_at": "t2",
        "provider": "github"
      }
    ]
  }
}"#
        );
    }

    #[test]
    fn before_ctx_has_no_identity_or_session() {
        let ctx = sample(FlowKind::Registration, HookWhen::Before);
        let keys: Vec<_> = ctx.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            keys,
            ["flow", "request_headers", "request_method", "request_url"]
        );
        assert_eq!(
            ctx["request_headers"],
            json!({ "Accept-Language": ["en"], "User-Agent": ["Mozilla/5.0"] })
        );
    }

    #[test]
    fn samples_carry_a_session_on_login_and_settings_only() {
        for flow in [
            FlowKind::Registration,
            FlowKind::Login,
            FlowKind::Settings,
            FlowKind::Recovery,
            FlowKind::Verification,
        ] {
            let ctx = sample(flow, HookWhen::After);
            assert_eq!(ctx["identity"]["id"], ID_OF_SAMPLE);
            assert_eq!(
                ctx.get("session").is_some(),
                matches!(flow, FlowKind::Login | FlowKind::Settings),
                "{flow:?}"
            );
        }
    }

    const ID_OF_SAMPLE: &str = "00000000-0000-4000-8000-000000000001";

    #[test]
    fn an_unsaved_registration_has_the_nil_id() {
        let identity = IdentityRow {
            id: "will-be-replaced".into(),
            ..identity_fixture()
        };
        let ctx = unsaved_registration(&flow_fixture(), &RequestMeta::fixture(), &identity);
        assert_eq!(
            ctx["identity"]["id"],
            "00000000-0000-0000-0000-000000000000"
        );
        assert_eq!(ctx["identity"]["traits"]["email"], "b@example.com");
        assert!(ctx.get("session").is_none());
    }

    #[test]
    fn only_code_parameters_are_stripped() {
        for (url, stripped) in [
            ("https://x/p", "https://x/p"),
            ("https://x/p?code=1", "https://x/p"),
            ("https://x/p?flow=f&code=1", "https://x/p?flow=f"),
            ("https://x/p?code=1&flow=f&code=2", "https://x/p?flow=f"),
            ("https://x/p?%63ode=1&a=%20b+c", "https://x/p?a=%20b+c"),
            (
                "https://x/p?codes=1&recode=2",
                "https://x/p?codes=1&recode=2",
            ),
            ("https://x/p?code#frag", "https://x/p#frag"),
            ("https://x/p#code=1", "https://x/p#code=1"),
        ] {
            assert_eq!(without_code(url), stripped, "{url}");
        }
    }

    #[test]
    fn header_names_take_gos_canonical_form() {
        assert_eq!(canonical_header("user-agent"), "User-Agent");
        assert_eq!(canonical_header("SEC-CH-UA-MOBILE"), "Sec-Ch-Ua-Mobile");
        assert_eq!(canonical_header("true-client-ip"), "True-Client-Ip");
    }

    fn flow_fixture() -> FlowRow {
        FlowRow {
            id: "f".into(),
            kind: "verification".into(),
            state: "sent_email".into(),
            binding: Some("b".into()),
            identity_id: None,
            session_id: None,
            requested_aal: None,
            refresh: 0,
            return_to: None,
            request_url: "http://localhost:3000/self-service/verification/browser".into(),
            context: "{}".into(),
            version: 1,
            issued_at: "t0".into(),
            expires_at: "t9".into(),
        }
    }

    fn identity_fixture() -> IdentityRow {
        IdentityRow {
            id: "i".into(),
            email: "b@example.com".into(),
            email_norm: "b@example.com".into(),
            email_verified_at: None,
            first_name: None,
            last_name: None,
            preferred_language: Some("de".into()),
            state: "active".into(),
            state_changed_at: "t0".into(),
            created_at: "t0".into(),
            updated_at: "t0".into(),
            metadata_public: None,
            metadata_admin: None,
            first_verified_at: None,
        }
    }
}
