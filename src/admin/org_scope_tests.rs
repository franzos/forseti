//! Org-scoped admin through the router: an org owner's writes to an
//! operator-created client, and `?org=` on every link, form and redirect.

use axum::http::{StatusCode, header};

use crate::audit::action;
use crate::oauth_client_metadata::{self as ocm, source};
use crate::orgs::test_harness::{Actor, OrgHarness, TestResponse};
use crate::orgs::{self, Role};

const ORG_ID: &str = "7f0c2a54-org-id";
const SLUG: &str = "acme";
const CLIENT: &str = "client-1";
const OPERATOR: &str = "op@example.com";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n0123456789";

/// Pages an org owner can't open, linked without a scope.
const OPERATOR_PAGES: &[&str] = &[
    "/admin/status",
    "/admin/configuration",
    "/admin/license",
    "/admin/identities",
    "/admin/sessions",
    "/admin/trusted-issuers",
    "/admin/saml",
    "/admin/hosts",
    "/admin/posix",
];

struct Fixture {
    h: OrgHarness,
    owner: Actor,
    operator: Actor,
}

impl Fixture {
    /// An org with an owner, and `CLIENT` in it, verified, with this `source`.
    async fn new(client_source: &'static str) -> Self {
        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.admin.allowed_emails = vec![OPERATOR.to_string()];
        let h = OrgHarness::with_config(cfg).await;
        orgs::create_org(h.db(), ORG_ID, SLUG, "Acme", None)
            .await
            .unwrap();
        let mut owner = Actor::new("ident-owner", "owner@acme.test");
        owner.aal2 = true;
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, ORG_ID, Role::Owner)
            .await
            .unwrap();
        let mut operator = Actor::new("ident-op", OPERATOR);
        operator.aal2 = true;
        #[cfg(feature = "oauth-native")]
        create_client(&h, CLIENT).await;
        ocm::insert_form_created(
            h.db(),
            CLIENT,
            OPERATOR,
            ORG_ID,
            None,
            client_source,
            chrono::Utc::now(),
        )
        .await
        .unwrap();
        Self { h, owner, operator }
    }

    async fn row(&self) -> ocm::Row {
        ocm::get(self.h.db(), CLIENT).await.unwrap().unwrap()
    }

    async fn assert_mark_dropped(&self) {
        let row = self.row().await;
        assert!(!row.is_admin_vouched());
        assert_eq!(row.source, source::ADMIN);
        assert_eq!(
            row.verification_revoked_by.as_deref(),
            Some(self.owner.email.as_str())
        );
        let audit = self.h.audit(action::ADMIN_CLIENT_UNVERIFIED).await;
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].target_id.as_deref(), Some(CLIENT));
        assert_eq!(
            audit[0].actor_email.as_deref(),
            Some(self.owner.email.as_str())
        );
    }
}

#[cfg(feature = "oauth-native")]
async fn create_client(h: &OrgHarness, id: &str) {
    use crate::backend::OAuthBackend as _;
    h.state
        .oauth
        .create_client(crate::backend::oauth::OAuthClient {
            client_id: Some(id.to_string()),
            client_name: Some(format!("App {id}")),
            grant_types: Some(vec!["authorization_code".into()]),
            response_types: Some(vec!["code".into()]),
            scope: Some("openid email".into()),
            redirect_uris: Some(vec!["https://app.acme.test/cb".into()]),
            token_endpoint_auth_method: Some("client_secret_post".into()),
            ..Default::default()
        })
        .await
        .unwrap();
}

fn client_form<'a>(extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut form = vec![
        ("name", "Renamed"),
        ("grant_types", "authorization_code"),
        ("response_types", "code"),
        ("scope", "openid email"),
        ("redirect_uris", "https://app.acme.test/other"),
        ("post_logout_redirect_uris", ""),
        ("token_endpoint_auth_method", "client_secret_post"),
        ("client_type", "web_app"),
    ];
    form.retain(|(k, _)| !extra.iter().any(|(e, _)| e == k));
    form.extend_from_slice(extra);
    form
}

fn has_scope(url: &str) -> bool {
    url::Url::parse("http://forseti.test")
        .unwrap()
        .join(url)
        .unwrap()
        .query_pairs()
        .any(|(k, v)| k == "org" && v == SLUG)
}

/// Links and form targets into `/admin`, with GET forms standing in as their
/// action plus the hidden `org` input, since a browser drops the action's query.
fn admin_targets(html: &str) -> Vec<String> {
    let html = html.replace("&#38;", "&").replace("&amp;", "&");
    let get_form =
        regex::Regex::new(r#"(?s)<form\s+method="GET"\s+action="([^"]*)".*?</form>"#).unwrap();
    let hidden_org =
        regex::Regex::new(r#"<input type="hidden" name="org" value="([^"]*)">"#).unwrap();
    let mut targets: Vec<String> = get_form
        .captures_iter(&html)
        .map(|c| match hidden_org.captures(&c[0]) {
            Some(org) => format!("{}?org={}", &c[1], &org[1]),
            None => c[1].to_string(),
        })
        .collect();
    let rest = get_form.replace_all(&html, "");
    let link = regex::Regex::new(r#"(?:href|action)="(/admin[^"]*)""#).unwrap();
    targets.extend(link.captures_iter(&rest).map(|c| c[1].to_string()));
    targets
}

fn is_operator_page(url: &str) -> bool {
    OPERATOR_PAGES.iter().any(|p| url.starts_with(p))
}

fn assert_page_keeps_scope(uri: &str, page: &TestResponse) {
    assert_eq!(page.status, StatusCode::OK, "{uri}: {}", page.body);
    let targets = admin_targets(&page.body);
    let (operator, scoped): (Vec<_>, Vec<_>) =
        targets.into_iter().partition(|t| is_operator_page(t));
    assert!(!scoped.is_empty(), "{uri} has no scoped link");
    for t in &scoped {
        assert!(has_scope(t), "{uri}: {t} drops the scope");
    }
    for t in &operator {
        assert!(!t.contains("org="), "{uri}: {t} is not scoped");
    }
}

fn assert_lands_in_scope(what: &str, resp: &TestResponse) {
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{what}: {}", resp.body);
    let to = resp.location().unwrap();
    assert!(has_scope(to), "{what} lands on {to}");
}

async fn seed_rows(h: &OrgHarness) -> i64 {
    h.sql(
        "INSERT INTO webhook_outbox (id, event_id, client_id, url, payload, state, attempts, \
         next_attempt_at, created_at) VALUES ('wh-1', 'ev-1', 'client-1', \
         'https://rp.example.com/hook', 'x.y.z', 'DEAD', 12, '2026-01-01T00:00:00.000000+00:00', \
         '2026-01-01T00:00:00.000000+00:00')",
    )
    .await;
    h.sql(
        "INSERT INTO audit_events (id, created_at, actor_kind, actor_id, actor_email, action, \
         target_kind, target_id, org_id) VALUES \
         ('au-1', '2026-01-01T00:00:00.000000+00:00', 'admin', 'ident-owner', 'owner@acme.test', \
          'oauth.client.updated', 'oauth_client', 'client-1', '7f0c2a54-org-id'), \
         ('au-2', '2026-01-01T00:00:00.000000+00:00', 'admin', 'ident-owner', 'owner@acme.test', \
          'admin.webhook.requeued', 'webhook_outbox', 'wh-1', '7f0c2a54-org-id')",
    )
    .await;
    let resource = "https://mcp.acme.test/mcp";
    crate::resource_registry::insert(
        h.db(),
        crate::resource_registry::NewResource {
            resource: resource.into(),
            display_name: "Acme MCP".into(),
            org_id: ORG_ID.into(),
            created_by: OPERATOR.into(),
        },
    )
    .await
    .unwrap();
    crate::resource_registry::find_by_resource(h.db(), resource)
        .await
        .unwrap()
        .unwrap()
        .id
}

fn pages(resource_id: i64) -> Vec<String> {
    let mut pages: Vec<String> = [
        "/admin/clients/new",
        "/admin/clients/new?type=mcp",
        "/admin/clients/new?template=gitlab",
        "/admin/clients/client-1/delete",
        "/admin/clients/client-1/rotate-secret",
        "/admin/clients/client-1/unverify",
        "/admin/audit",
        "/admin/audit?page=2&severity=info&email=owner",
        "/admin/audit/au-1",
        "/admin/audit/au-2",
        "/admin/webhooks",
        "/admin/webhooks/wh-1",
        "/admin/resources",
        "/admin/resources/new",
    ]
    .map(String::from)
    .to_vec();
    pages.push(format!("/admin/resources/{resource_id}/delete"));
    if cfg!(feature = "oauth-native") {
        pages.extend(
            [
                "/admin/clients",
                "/admin/clients?page_token=0",
                "/admin/clients?page_token=0&q=App",
                "/admin/clients?page_token=0&q=App%23&type=web_app&verification=verified",
                "/admin/clients?page_token=0&verification=unverified",
                "/admin/clients/client-1",
            ]
            .map(String::from),
        );
    }
    pages
}

#[tokio::test]
async fn org_scoped_pages_keep_the_scope_on_every_link() {
    let f = Fixture::new(source::ADMIN).await;
    let resource_id = seed_rows(&f.h).await;
    #[cfg(feature = "oauth-native")]
    for i in 0..25 {
        create_client(&f.h, &format!("filler-{i:02}")).await;
    }
    let mut pages = pages(resource_id);
    pages.push("/admin/clients/missing".into());
    pages.push("/admin/audit/missing".into());
    pages.push("/admin/webhooks/missing".into());
    pages.push("/admin/resources/999999/delete".into());
    for page in pages {
        let sep = if page.contains('?') { '&' } else { '?' };
        let uri = format!("{page}{sep}org={SLUG}");
        assert_page_keeps_scope(&uri, &f.h.get(&uri, &f.owner).await);
    }
    let uri = "/admin/clients?org=acme";
    let refused =
        f.h.post_form(uri, &f.owner, &client_form(&[("scope", "openid orgs")]))
            .await;
    assert!(refused.body.contains("not available to organization"));
    assert_page_keeps_scope(uri, &refused);
}

#[tokio::test]
async fn operator_pages_carry_no_org() {
    let f = Fixture::new(source::ADMIN).await;
    let resource_id = seed_rows(&f.h).await;
    for uri in pages(resource_id) {
        let page = f.h.get(&uri, &f.operator).await;
        assert_eq!(page.status, StatusCode::OK, "{uri}: {}", page.body);
        assert!(!page.body.contains("org="), "{uri}");
        assert!(!page.body.contains(r#"name="org""#), "{uri}");
    }
    let page = f.h.get("/admin/clients/new", &f.operator).await;
    assert!(page.body.contains(r#"href="/admin/clients/new?type=mcp""#));
    assert!(page.body.contains(r#"href="/admin/audit""#));
}

#[tokio::test]
async fn an_org_owners_logo_change_drops_the_operators_mark() {
    for field in [("logo", PNG), ("remove", b"1".as_slice())] {
        let f = Fixture::new(source::ADMIN).await;
        let uri = "/admin/clients/client-1/logo";
        f.h.post_multipart(uri, &f.operator, &[field]).await;
        assert!(f.row().await.is_admin_vouched(), "{}", field.0);
        let resp =
            f.h.post_multipart(&format!("{uri}?org=acme"), &f.owner, &[field])
                .await;
        assert_lands_in_scope(field.0, &resp);
        f.assert_mark_dropped().await;
        let cookie = resp.headers[header::SET_COOKIE].to_str().unwrap();
        let path = "Path=/admin/clients/client-1";
        assert!(cookie.split("; ").any(|a| a == path), "{cookie}");
    }
}

#[tokio::test]
async fn an_org_owner_cannot_verify_an_operators_client() {
    let f = Fixture::new(source::ADMIN).await;
    let unverify = "/admin/clients/client-1/unverify?org=acme";
    let verify = "/admin/clients/client-1/verify?org=acme";
    let resp = f.h.post_form(unverify, &f.owner, &[]).await;
    assert_lands_in_scope("unverify", &resp);
    let resp = f.h.post_form(verify, &f.owner, &[]).await;
    assert!(resp.body.contains("Only a Forseti operator"));
    assert_page_keeps_scope(verify, &resp);
    assert!(!f.row().await.is_verified());

    f.h.post_form("/admin/clients/client-1/verify", &f.operator, &[])
        .await;
    assert!(f.row().await.is_admin_vouched());
}

#[tokio::test]
async fn a_url_shaped_client_without_a_row_cannot_be_verified() {
    let f = Fixture::new(source::ORG).await;
    let resp =
        f.h.post_form(
            "/admin/clients/https%3A%2F%2Fapp.test%2Fc.json/verify",
            &f.operator,
            &[],
        )
        .await;
    assert!(resp.body.contains("Delete the client"), "{}", resp.body);
    let row = ocm::get(f.h.db(), "https://app.test/c.json").await.unwrap();
    assert!(row.is_none());
}

#[tokio::test]
async fn an_org_owner_verifies_their_orgs_own_client() {
    let f = Fixture::new(source::ORG).await;
    for (path, verified) in [("unverify", false), ("verify", true)] {
        let uri = format!("/admin/clients/client-1/{path}?org=acme");
        let resp = f.h.post_form(&uri, &f.owner, &[]).await;
        assert_lands_in_scope(path, &resp);
        assert_eq!(f.row().await.is_org_vouched(), verified);
    }
}

#[cfg(feature = "oauth-native")]
mod native {
    use super::*;
    use crate::backend::OAuthBackend as _;

    const EDIT: &str = "/admin/clients/client-1?org=acme";

    #[tokio::test]
    async fn an_org_owners_edit_drops_the_operators_mark() {
        let f = Fixture::new(source::ADMIN).await;
        let resp =
            f.h.post_form("/admin/clients/client-1", &f.operator, &client_form(&[]))
                .await;
        assert_eq!(resp.location(), Some("/admin/clients/client-1"));
        assert!(f.row().await.is_admin_vouched());

        let resp =
            f.h.post_form(EDIT, &f.owner, &client_form(&[("name", "Theirs")]))
                .await;
        assert_eq!(resp.location(), Some(EDIT), "{}", resp.body);
        f.assert_mark_dropped().await;
        let client = f.h.state.oauth.get_client(CLIENT).await.unwrap();
        assert_eq!(client.client_name.as_deref(), Some("Theirs"));
    }

    #[tokio::test]
    async fn a_refused_edit_keeps_the_operators_mark() {
        let f = Fixture::new(source::ADMIN).await;
        let resp =
            f.h.post_form(
                EDIT,
                &f.owner,
                &client_form(&[("grant_types", "client_credentials")]),
            )
            .await;
        assert!(resp.body.contains("grant type is not available"));
        assert_page_keeps_scope(EDIT, &resp);
        assert!(f.row().await.is_admin_vouched());
    }

    /// In the Default org the scoped actor is an operator.
    #[tokio::test]
    async fn an_edit_in_the_default_org_keeps_the_mark() {
        let f = Fixture::new(source::ADMIN).await;
        f.h.sql("UPDATE oauth_client_metadata SET org_id = 'default'")
            .await;
        orgs::db::add_member_race_safe(
            f.h.db(),
            &f.operator.identity_id,
            orgs::DEFAULT_ORG_ID,
            Role::Owner,
        )
        .await
        .unwrap();
        let uri = "/admin/clients/client-1?org=default";
        let resp = f.h.post_form(uri, &f.operator, &client_form(&[])).await;
        assert_eq!(resp.location(), Some(uri), "{}", resp.body);
        assert!(f.row().await.is_admin_vouched());
    }

    #[tokio::test]
    async fn an_org_owner_cannot_change_the_audience_of_an_operators_client() {
        let audience = [("audience", "https://mcp.acme.test/mcp")];
        for (client_source, allowed) in [(source::ADMIN, false), (source::ORG, true)] {
            let f = Fixture::new(client_source).await;
            seed_rows(&f.h).await;
            let resp = f.h.post_form(EDIT, &f.owner, &client_form(&audience)).await;
            let stored = f.h.state.oauth.get_client(CLIENT).await.unwrap().audience;
            let changed = stored.is_some_and(|a| !a.is_empty());
            assert_eq!(changed, allowed, "{client_source}: {}", resp.body);
            assert_eq!(
                resp.body.contains("Only a Forseti operator"),
                !allowed,
                "{client_source}"
            );
            assert!(f.row().await.is_verified(), "{client_source}");
        }
    }

    #[tokio::test]
    async fn an_org_owner_saves_a_client_that_holds_another_orgs_audience() {
        use crate::backend::OAuthBackend as _;
        for client_source in [source::ADMIN, source::ORG] {
            let f = Fixture::new(client_source).await;
            let oauth = &f.h.state.oauth;
            let foreign = "https://mcp.other.test/mcp";
            let mut client = oauth.get_client(CLIENT).await.unwrap();
            client.audience = Some(vec![foreign.into()]);
            oauth.update_client(CLIENT, client).await.unwrap();
            let form = client_form(&[("audience", foreign)]);
            let resp = f.h.post_form(EDIT, &f.owner, &form).await;
            assert_lands_in_scope(client_source, &resp);
            let stored = oauth.get_client(CLIENT).await.unwrap();
            assert_eq!(stored.client_name.as_deref(), Some("Renamed"));
            assert_eq!(stored.audience, Some(vec![foreign.to_string()]));
        }
    }

    #[tokio::test]
    async fn rotating_the_secret_keeps_the_operators_mark() {
        let f = Fixture::new(source::ADMIN).await;
        let uri = "/admin/clients/client-1/rotate-secret?org=acme";
        let resp = f.h.post_form(uri, &f.owner, &[("confirm", "yes")]).await;
        assert_lands_in_scope("rotate", &resp);
        assert_page_keeps_scope("reveal", &f.h.follow(&resp, &f.owner).await);
        assert!(f.row().await.is_admin_vouched());
    }

    #[tokio::test]
    async fn rotating_the_secret_of_a_device_client_drops_the_operators_mark() {
        use crate::backend::OAuthBackend as _;
        let f = Fixture::new(source::ADMIN).await;
        let oauth = &f.h.state.oauth;
        let mut client = oauth.get_client(CLIENT).await.unwrap();
        client
            .grant_types
            .get_or_insert_default()
            .push("urn:ietf:params:oauth:grant-type:device_code".into());
        oauth.update_client(CLIENT, client).await.unwrap();
        let uri = "/admin/clients/client-1/rotate-secret?org=acme";
        let resp = f.h.post_form(uri, &f.owner, &[("confirm", "yes")]).await;
        assert_lands_in_scope("rotate", &resp);
        f.assert_mark_dropped().await;
    }

    #[tokio::test]
    async fn a_logo_upload_in_the_scope_shows_its_message() {
        let f = Fixture::new(source::ORG).await;
        let uri = "/admin/clients/client-1/logo?org=acme";
        let resp = f.h.post_multipart(uri, &f.owner, &[("logo", PNG)]).await;
        let page = f.h.follow(&resp, &f.owner).await;
        assert!(page.body.contains("Client logo updated."), "{}", page.body);
    }

    #[tokio::test]
    async fn org_scoped_writes_land_in_the_scope() {
        let f = Fixture::new(source::ORG).await;
        let resource_id = seed_rows(&f.h).await;
        for path in ["type=nope", "template=nope"] {
            let uri = format!("/admin/clients/new?{path}&org=acme");
            assert_lands_in_scope(&uri, &f.h.get(&uri, &f.owner).await);
        }
        let created =
            f.h.post_form("/admin/clients?org=acme", &f.owner, &client_form(&[]))
                .await;
        assert_lands_in_scope("create", &created);
        assert_page_keeps_scope("reveal", &f.h.follow(&created, &f.owner).await);

        let toggle = format!("/admin/resources/{resource_id}/toggle");
        let delete = format!("/admin/resources/{resource_id}/delete");
        let confirm: &[(&str, &str)] = &[("confirm", "yes")];
        for (path, fields) in [
            ("/admin/webhooks/wh-1/requeue", confirm),
            ("/admin/webhooks/wh-1/discard", confirm),
            (toggle.as_str(), &[]),
            (delete.as_str(), &[]),
            (delete.as_str(), confirm),
            ("/admin/clients/client-1/rotate-secret", &[]),
            ("/admin/clients/client-1/delete", &[]),
            ("/admin/clients/client-1/delete", confirm),
        ] {
            let uri = format!("{path}?org=acme");
            assert_lands_in_scope(&uri, &f.h.post_form(&uri, &f.owner, fields).await);
        }
        assert!(ocm::get(f.h.db(), CLIENT).await.unwrap().is_none());
    }
}
