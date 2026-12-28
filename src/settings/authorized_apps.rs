//! `/settings/authorized-apps` — list and revoke OAuth2 consent grants the
//! user has given to downstream apps. Forseti-owned (no Kratos settings flow);
//! reads the OAuth server's consent sessions and `app_authorizations`, and
//! revokes per client.

use askama::Template;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};

use crate::audit::{self, AuditCtx, AuditEvent, action, target_kind};
use crate::audit_metadata;
use crate::backend::OAuthBackend;
use crate::backend::oauth::{ConsentRequest, ConsentSession};
use crate::csrf::CsrfForm;
use crate::flash;
use crate::format::humanise_timestamp;
use crate::oauth::app_authorizations;
use crate::page_chrome::{PageChrome, ThemedChrome};
use crate::render::render;
use crate::render_error_boundary;
use crate::state::AppState;

/// Per-scope chip in the authorized-apps row. `description` is the human label
/// (from `oauth.scope_descriptions`); `name` is the raw scope ID.
pub(crate) struct ScopeChip {
    pub(crate) name: String,
    pub(crate) description: String,
}

pub(crate) struct AuthorizedAppView {
    pub(crate) client_id: String,
    pub(crate) client_name: String,
    pub(crate) client_uri: String,
    pub(crate) logo_uri: String,
    pub(crate) scopes: Vec<ScopeChip>,
    /// Raw names granted through the `claims` request parameter, both targets.
    pub(crate) claims: Vec<String>,
    pub(crate) granted_at: String,
    pub(crate) granted_at_pretty: String,
    pub(crate) verified: bool,
    /// The self-asserted name of a client titled by its host, shown under it.
    pub(crate) cimd_client_name: String,
}

#[derive(Template)]
#[template(path = "settings_authorized_apps.html")]
pub(crate) struct SettingsAuthorizedAppsTemplate {
    pub(crate) chrome: PageChrome,
    pub(crate) apps: Vec<AuthorizedAppView>,
    pub(crate) flash: String,
    pub(crate) referrer_banner: Option<crate::handoff::ReferrerBannerView>,
}

pub(crate) async fn settings_authorized_apps(
    State(state): State<AppState>,
    headers: HeaderMap,
    sess: crate::extractors::RequireSession,
    banner: crate::handoff::ReferrerBanner,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
    themed: ThemedChrome,
) -> Response {
    let subject = sess.identity_id.clone();
    if subject.is_empty() {
        return render_error_boundary(
            &state,
            &locale,
            &crate::i18n::lookup(&locale, "error-boundary-authorized-apps-title"),
            &crate::i18n::lookup(&locale, "error-boundary-authorized-apps-no-session-body"),
            "/login",
            crate::i18n::lookup(&locale, "error-boundary-cta-sign-in"),
        )
        .into_response();
    }

    let sessions = match authorizations(&state, &subject).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = ?e, "listing the authorized apps failed");
            return render_error_boundary(
                &state,
                &locale,
                &crate::i18n::lookup(&locale, "error-boundary-authorized-apps-title"),
                &crate::i18n::lookup(&locale, "error-boundary-authorized-apps-service-body"),
                "/settings",
                crate::i18n::lookup(&locale, "error-boundary-cta-back-to-settings"),
            )
            .into_response();
        }
    };

    let mut apps = collapse_sessions_to_apps(&state, &locale, sessions);
    let client_ids: Vec<String> = apps.iter().map(|a| a.client_id.clone()).collect();
    let rows = crate::oauth_client_metadata::get_many(&state.db, &client_ids).await;
    apply_metadata(&mut apps, rows);

    let (flash_msg, clear_flash) = state.take_flash(&headers, "/settings/authorized-apps");
    let body = render(&SettingsAuthorizedAppsTemplate {
        chrome: themed.chrome,
        apps,
        flash: flash_msg,
        referrer_banner: banner.0,
    });
    flash::attach_set_cookie(body, clear_flash)
}

/// The live consents, and a bare one for each recorded app without any, since a deletion tells
/// that app too.
async fn authorizations(state: &AppState, subject: &str) -> anyhow::Result<Vec<ConsentSession>> {
    let mut sessions = state
        .oauth
        .list_consent_sessions_by_subject(subject)
        .await?;
    let listed = sessions
        .iter()
        .filter_map(|s| {
            s.consent_request
                .as_ref()?
                .client
                .as_ref()?
                .client_id
                .clone()
        })
        .collect();
    let recorded =
        app_authorizations::unlisted_clients(&state.db, &state.oauth, subject, &listed).await?;
    sessions.extend(recorded.into_iter().map(|(client, at)| ConsentSession {
        consent_request: Some(ConsentRequest {
            client: Some(client),
            ..ConsentRequest::default()
        }),
        handled_at: Some(at),
        ..ConsentSession::default()
    }));
    Ok(sessions)
}

/// Overlay Forseti's metadata rows: the badge, and for a URL-shaped client_id
/// its host as the title with the document's name demoted under it. A
/// self-registered client's logo is dropped, since loading it would call the
/// client's server; a client without a row may be one. Trust comes from
/// this table, never Hydra's `metadata`, which an RFC 7592 PUT can rewrite.
fn apply_metadata(
    apps: &mut [AuthorizedAppView],
    rows: anyhow::Result<Vec<crate::oauth_client_metadata::Row>>,
) {
    let rows = rows.unwrap_or_else(|e| {
        tracing::error!(error = ?e, "authorized apps: client metadata lookup failed");
        Vec::new()
    });
    for app in apps {
        let row = rows.iter().find(|r| r.client_id == app.client_id);
        app.verified = row.is_some_and(|r| r.is_admin_vouched() || r.is_reviewed_cimd());
        let url_shaped = crate::oauth::cimd::client_id_is_cimd(Some(&app.client_id), true);
        if url_shaped || row.is_none_or(|r| r.is_self_registered()) {
            app.logo_uri.clear();
        }
        if !url_shaped {
            continue;
        }
        let Some(host) = crate::oauth::cimd::cimd_host(&app.client_id) else {
            continue;
        };
        let name = std::mem::replace(&mut app.client_name, host);
        // `client_name` falls back to the client_id when the document has none.
        if name != app.client_id {
            app.cimd_client_name = name;
        }
    }
}

/// Fold Hydra's per-session rows into one row per `client_id`, keeping the
/// newest `handled_at` and the union of granted scopes (what "Revoke access"
/// wipes anyway).
fn collapse_sessions_to_apps(
    state: &AppState,
    locale: &crate::locale::LanguageIdentifier,
    sessions: Vec<ConsentSession>,
) -> Vec<AuthorizedAppView> {
    use std::collections::BTreeMap;

    let mut by_client: BTreeMap<String, AuthorizedAppView> = BTreeMap::new();
    for s in sessions {
        let Some(req) = s.consent_request.as_ref() else {
            continue;
        };
        let Some(client) = req.client.as_ref() else {
            continue;
        };
        let Some(client_id) = client.client_id.clone() else {
            continue;
        };

        let client_name = client
            .client_name
            .clone()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| client_id.clone());
        // Both are client-authored (CIMD / dynamic registration) and land in
        // an href / img src, so the scheme gate runs at render time too.
        let allow_private = state.cfg.oauth.cimd.allow_private_targets;
        let client_uri = client
            .client_uri
            .as_deref()
            .and_then(|u| crate::web::safe_external_uri(u, allow_private))
            .unwrap_or_default();
        let logo_uri = client
            .logo_uri
            .as_deref()
            .and_then(|u| crate::web::safe_external_uri(u, allow_private))
            .unwrap_or_default();

        let granted_at = s.handled_at.clone().unwrap_or_default();
        let granted_scopes = s.grant_scope.clone().unwrap_or_default();

        let entry = by_client
            .entry(client_id.clone())
            .or_insert_with(|| AuthorizedAppView {
                client_id: client_id.clone(),
                client_name,
                client_uri,
                logo_uri,
                scopes: Vec::new(),
                claims: Vec::new(),
                granted_at: granted_at.clone(),
                granted_at_pretty: humanise_timestamp(locale, &granted_at),
                verified: false,
                cimd_client_name: String::new(),
            });
        if !granted_at.is_empty() && granted_at.as_str() > entry.granted_at.as_str() {
            entry.granted_at_pretty = humanise_timestamp(locale, &granted_at);
            entry.granted_at = granted_at;
        }
        for scope in granted_scopes {
            if !entry.scopes.iter().any(|c| c.name == scope) {
                let description = state
                    .cfg
                    .oauth
                    .scope_descriptions
                    .get(&scope)
                    .cloned()
                    .unwrap_or_else(|| scope.clone());
                entry.scopes.push(ScopeChip {
                    name: scope,
                    description,
                });
            }
        }
        for name in s
            .granted_claims
            .id_token
            .iter()
            .chain(&s.granted_claims.userinfo)
        {
            if !entry.claims.contains(name) {
                entry.claims.push(name.clone());
            }
        }
    }

    by_client.into_values().collect()
}

pub(crate) async fn settings_authorized_apps_revoke(
    State(state): State<AppState>,
    axum::extract::Path(client_id): axum::extract::Path<String>,
    sess: crate::extractors::RequireSession,
    actx: AuditCtx,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
    _: CsrfForm<crate::csrf::NoPayload>,
) -> Response {
    let actor_id = sess.identity_id;
    let actor_email = sess.email;

    let revoked = async {
        state
            .oauth
            .revoke_consent_sessions_for_client(&actor_id, &client_id)
            .await?;
        app_authorizations::forget(&state.db, &actor_id, &client_id).await
    };
    let (msg, ok) = match revoked.await {
        Ok(()) => (
            crate::i18n::lookup(&locale, "flash-app-access-revoked"),
            true,
        ),
        Err(e) => {
            tracing::error!(error = ?e, client_id, "revoking an authorized app failed");
            (
                crate::i18n::lookup(&locale, "flash-app-access-revoke-failed"),
                false,
            )
        }
    };
    if ok {
        let _ = audit::log(
            &state.db,
            AuditEvent::new(action::OAUTH_CONSENT_REVOKED)
                .actor_user(&actor_id, &actor_email)
                .target(target_kind::OAUTH_CLIENT, client_id.clone())
                .with_ctx(&actx)
                .metadata(audit_metadata!("reason" => "settings_self_serve")),
        )
        .await;
    }
    state.flash_redirect("/settings/authorized-apps", &msg)
}

#[cfg(test)]
mod tests {
    use crate::backend::oauth::{ConsentRequest, ConsentSession, OAuthClient};
    use crate::oauth::claims_request::ClaimNames;
    use crate::oauth_client_metadata::{Row, source, verification};
    use crate::state::AppState;

    const CHIP: &str = "font-label-sm text-label-sm bg-surface-container border border-outline-variant rounded-full px-2.5 py-0.5 text-on-surface-variant";

    fn session(handled_at: &str, scope: &[&str], claims: ClaimNames) -> ConsentSession {
        ConsentSession {
            consent_request: Some(ConsentRequest {
                client: Some(OAuthClient {
                    client_id: Some("app".to_string()),
                    ..OAuthClient::default()
                }),
                ..ConsentRequest::default()
            }),
            grant_scope: Some(scope.iter().map(|s| (*s).to_string()).collect()),
            handled_at: Some(handled_at.to_string()),
            granted_claims: claims,
            ..ConsentSession::default()
        }
    }

    /// The authorized-apps page for `sessions`, with every scope described as `desc <scope>`.
    async fn page(sessions: Vec<ConsentSession>) -> String {
        let mut cfg = crate::config::AppConfig::test_fixture();
        for s in ["openid", "email", "profile"] {
            cfg.oauth
                .scope_descriptions
                .insert(s.to_string(), format!("desc {s}"));
        }
        let secret = [0x42; 32];
        let db = crate::db::test_pool().await;
        let identity =
            crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(&secret));
        let state = AppState::for_test(cfg, db, identity, &secret);
        let locale = crate::locale::default_locale();
        render(super::collapse_sessions_to_apps(&state, &locale, sessions))
    }

    fn render(apps: Vec<super::AuthorizedAppView>) -> String {
        let chrome = crate::page_chrome::PageChrome::from_brand_with_admin(
            crate::config::AppConfig::test_fixture().brand,
            String::new(),
            "csrf".to_string(),
            false,
            crate::locale::default_locale(),
        );
        let page = super::SettingsAuthorizedAppsTemplate {
            chrome,
            apps,
            flash: String::new(),
            referrer_banner: None,
        };
        askama::Template::render(&page).unwrap()
    }

    fn scope_chips(scopes: &[&str]) -> Vec<String> {
        let mut lines = vec![
            r#"                    <ul class="flex flex-wrap gap-1.5 mt-1">"#.to_string(),
            " ".repeat(22),
        ];
        for s in scopes {
            lines.push(format!(r#"                        <li class="{CHIP}""#));
            lines.push(format!(
                r#"                            title="{s}">desc {s}</li>"#
            ));
            lines.push(" ".repeat(22));
        }
        lines
    }

    #[tokio::test]
    async fn the_page_shows_granted_claim_names_and_is_unchanged_without_them() {
        let plain = page(vec![session(
            "2026-12-01T00:00:00Z",
            &["openid", "email"],
            ClaimNames::default(),
        )])
        .await;
        let mut list = scope_chips(&["openid", "email"]);
        list.push("                    </ul>".to_string());
        assert!(plain.contains(&list.join("\n")), "{plain}");

        let with = page(vec![
            session(
                "2026-12-01T00:00:00Z",
                &["openid", "email"],
                ClaimNames {
                    id_token: vec!["name".to_string()],
                    userinfo: vec!["name".to_string(), "given_name".to_string()],
                },
            ),
            session(
                "2026-12-02T00:00:00Z",
                &["openid"],
                ClaimNames {
                    id_token: vec![],
                    userinfo: vec!["picture".to_string()],
                },
            ),
        ])
        .await;
        let mut list = scope_chips(&["openid", "email"]);
        for name in ["name", "given_name", "picture"] {
            list.push(format!(
                r#"                        <li class="{CHIP}">{name}</li>"#
            ));
        }
        list.push("                    </ul>".to_string());
        assert!(with.contains(&list.join("\n")), "{with}");
    }

    fn app(client_id: &str, client_name: &str) -> super::AuthorizedAppView {
        super::AuthorizedAppView {
            client_id: client_id.to_string(),
            client_name: client_name.to_string(),
            client_uri: String::new(),
            logo_uri: String::new(),
            scopes: Vec::new(),
            claims: Vec::new(),
            granted_at: String::new(),
            granted_at_pretty: String::new(),
            verified: false,
            cimd_client_name: String::new(),
        }
    }

    fn row(client_id: &str, src: &str, verified: bool) -> Row {
        Row {
            client_id: client_id.to_string(),
            verification: if verified {
                verification::VERIFIED
            } else {
                verification::UNVERIFIED
            }
            .to_string(),
            verified_by: None,
            verified_at: None,
            verification_revoked_by: None,
            verification_revoked_at: None,
            source: src.to_string(),
            dcr_iat_id: None,
            dcr_registered_at: None,
            created_at: String::new(),
            audience: None,
            resource_url: None,
            org_id: crate::orgs::DEFAULT_ORG_ID.to_string(),
            template_slug: None,
            cimd_doc_hash: None,
            claim_org: None,
            grants_outdated: None,
        }
    }

    /// `(client_name, cimd_client_name, verified)` of each app after the overlay.
    fn overlay(apps: Vec<super::AuthorizedAppView>, rows: &[Row]) -> Vec<(String, String, bool)> {
        let mut apps = apps;
        super::apply_metadata(&mut apps, Ok(rows.to_vec()));
        apps.into_iter()
            .map(|a| (a.client_name, a.cimd_client_name, a.verified))
            .collect()
    }

    #[test]
    fn a_cimd_row_is_titled_by_its_host_and_badged_only_when_reviewed() {
        let cimd = "https://mcp.example.com/oauth/client.json";
        let t = |name: &str, doc: &str, verified| (name.to_string(), doc.to_string(), verified);

        assert_eq!(
            overlay(
                vec![app(cimd, "Doc Name")],
                &[row(cimd, source::CIMD, false)]
            ),
            [t("mcp.example.com", "Doc Name", false)]
        );
        assert_eq!(
            overlay(
                vec![app(cimd, "Doc Name")],
                &[row(cimd, source::CIMD, true)]
            ),
            [t("mcp.example.com", "Doc Name", true)]
        );
        // No document name: Hydra's client_name fell back to the client_id.
        assert_eq!(
            overlay(vec![app(cimd, cimd)], &[row(cimd, source::CIMD, false)]),
            [t("mcp.example.com", "", false)]
        );
        // A client_id without a host keeps the regular rendering.
        assert_eq!(
            overlay(
                vec![app("urn:x", "Doc Name")],
                &[row("urn:x", source::CIMD, true)]
            ),
            [t("Doc Name", "", true)]
        );
    }

    #[test]
    fn non_cimd_and_rowless_apps_keep_their_name() {
        let t = |verified| ("App".to_string(), String::new(), verified);
        for (src, verified, want) in [
            (source::ADMIN, true, true),
            (source::ADMIN, false, false),
            (source::ORG, true, false),
            (source::DCR, true, false),
        ] {
            assert_eq!(
                overlay(vec![app("c", "App")], &[row("c", src, verified)]),
                [t(want)],
                "{src} verified={verified}"
            );
        }
        assert_eq!(overlay(vec![app("c", "App")], &[]), [t(false)]);
    }

    #[test]
    fn a_url_shaped_id_is_titled_by_its_host_without_its_row() {
        let url = "https://mcp.example.com/client.json";
        let want = || {
            [(
                "mcp.example.com".to_string(),
                "Your Bank".to_string(),
                false,
            )]
        };
        assert_eq!(overlay(vec![app(url, "Your Bank")], &[]), want());

        let mut apps = vec![app(url, "Your Bank")];
        super::apply_metadata(&mut apps, Err(anyhow::anyhow!("db down")));
        let a = apps.remove(0);
        assert_eq!([(a.client_name, a.cimd_client_name, a.verified)], want());
    }

    #[test]
    fn a_self_registered_clients_logo_is_not_loaded() {
        let logo = |client_id: &str, rows: anyhow::Result<Vec<Row>>| {
            let mut a = app(client_id, "App");
            a.logo_uri = "https://track.example/logo.png".to_string();
            let mut apps = vec![a];
            super::apply_metadata(&mut apps, rows);
            render(apps).contains("track.example")
        };
        let url = "https://mcp.example.com/client.json";
        for (client_id, src, shown) in [
            ("c", source::ADMIN, true),
            ("c", source::ORG, true),
            ("c", source::DCR, false),
            (url, source::CIMD, false),
            (url, source::ADMIN, false),
        ] {
            assert_eq!(
                logo(client_id, Ok(vec![row(client_id, src, true)])),
                shown,
                "{client_id} {src}"
            );
        }
        for client_id in ["c", url] {
            assert!(!logo(client_id, Ok(Vec::new())), "{client_id}");
            assert!(
                !logo(client_id, Err(anyhow::anyhow!("db down"))),
                "{client_id}"
            );
        }
    }

    #[test]
    fn the_page_shows_a_cimd_document_name_under_the_host() {
        let mut cimd = app("https://mcp.example.com/c.json", "mcp.example.com");
        cimd.cimd_client_name = "Doc Name".to_string();
        let html = render(vec![cimd, app("plain", "Plain App")]);
        assert!(html.contains("<bdi>mcp.example.com</bdi>"), "{html}");
        assert!(
            html.contains("Calls itself “Doc Name”. The name is self-reported and not verified."),
            "{html}"
        );
        assert!(!html.contains("consent-cimd-self-asserted-name"), "{html}");
        assert_eq!(html.matches("Calls itself").count(), 1, "{html}");
    }
}
