//! Org-scoped admin through the router: an org owner's writes to an
//! operator-created client, and `?org=` on every link, form and redirect.

use axum::http::{StatusCode, header};

use crate::audit::{self, AuditCtx, AuditEvent, action, target_kind};
use crate::audit_metadata;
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

const IP_HASH: &str = "ip-hash-of-the-caller";
const AGENT: &str = "CallerBrowser/1.0";
const REQUEST_ID: &str = "C0000264:9C40-request";

/// Logs `event` as a request would and returns the row's id.
async fn log(h: &OrgHarness, event: AuditEvent) -> String {
    let ctx = AuditCtx {
        ip_hash: Some(IP_HASH.into()),
        user_agent: Some(AGENT.into()),
        request_id: Some(REQUEST_ID.into()),
    };
    let known = audit_ids(h).await;
    audit::log(h.db(), event.with_ctx(&ctx)).await.unwrap();
    let mut new = audit_ids(h).await;
    new.retain(|id| !known.contains(id));
    new.remove(0)
}

async fn audit_ids(h: &OrgHarness) -> Vec<String> {
    let all = audit::AuditFilter {
        limit: 200,
        ..Default::default()
    };
    let (rows, _) = audit::query(h.db(), all).await.unwrap();
    rows.into_iter().map(|r| r.id).collect()
}

fn listed(page: &TestResponse, id: &str) -> bool {
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    page.body.contains(&format!("/admin/audit/{id}"))
}

fn assert_shows(page: &TestResponse, texts: &[&str], shown: bool) {
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    for text in texts {
        assert_eq!(page.body.contains(text), shown, "{text}: {}", page.body);
    }
}

#[tokio::test]
async fn an_owner_reads_their_orgs_audit_rows_without_operator_data() {
    let f = Fixture::new(source::ADMIN).await;
    let logo = "/admin/clients/client-1/logo";
    f.h.post_multipart(logo, &f.operator, &[("logo", PNG)])
        .await;
    let by_route = f.h.audit(action::ADMIN_CLIENT_LOGO_UPLOADED).await[0]
        .id
        .clone();
    let by_operator = log(
        &f.h,
        AuditEvent::new(action::ADMIN_RESOURCE_CREATED)
            .actor_admin("ident-op", OPERATOR)
            .target(target_kind::RESOURCE, "https://mcp.acme.test/mcp")
            .metadata(audit_metadata!("org_id" => ORG_ID, "display_name" => "Acme MCP")),
    )
    .await;
    let by_owner = log(
        &f.h,
        AuditEvent::new(action::ORG_LOGO_UPLOADED)
            .actor_user("ident-owner", "owner@acme.test")
            .target(target_kind::ORG, ORG_ID),
    )
    .await;

    let list = f.h.get("/admin/audit?org=acme", &f.owner).await;
    for id in [&by_route, &by_operator, &by_owner] {
        assert!(listed(&list, id), "{}", list.body);
    }
    assert_shows(&list, &[OPERATOR, "ident-op"], false);
    let owner_cell = [r#"title="owner@acme.test""#];
    assert_shows(&list, &owner_cell, true);
    assert_shows(&list, &["/admin/identities/ident"], false);
    let request = [IP_HASH, AGENT, REQUEST_ID];
    for id in [&by_route, &by_operator] {
        let page =
            f.h.get(&format!("/admin/audit/{id}?org=acme"), &f.owner)
                .await;
        assert_shows(&page, &[OPERATOR, "ident-op"], false);
        assert_shows(&page, &request, false);
    }
    let page =
        f.h.get(&format!("/admin/audit/{by_owner}?org=acme"), &f.owner)
            .await;
    assert_shows(&page, &["ident-owner"], true);
    assert_shows(&page, &["/admin/identities/ident"], false);
    assert_shows(&page, &request, false);

    let list = f.h.get("/admin/audit", &f.operator).await;
    assert_shows(
        &list,
        &[
            "/admin/identities/ident-op",
            "/admin/identities/ident-owner",
        ],
        true,
    );
    let page =
        f.h.get(&format!("/admin/audit/{by_operator}"), &f.operator)
            .await;
    assert_shows(&page, &["/admin/identities/ident-op"], true);
    assert_shows(&page, &request, true);
}

#[tokio::test]
async fn webhook_and_resource_changes_carry_the_org() {
    let f = Fixture::new(source::ORG).await;
    let resource_id = seed_rows(&f.h).await;
    let toggle = format!("/admin/resources/{resource_id}/toggle");
    f.h.post_form(&toggle, &f.operator, &[]).await;
    let confirm = [("confirm", "yes")];
    f.h.post_form("/admin/webhooks/wh-1/requeue?org=acme", &f.owner, &confirm)
        .await;
    f.h.sql("UPDATE webhook_outbox SET state = 'DEAD'").await;
    f.h.post_form("/admin/webhooks/wh-1/discard?org=acme", &f.owner, &confirm)
        .await;
    for act in [
        action::ADMIN_RESOURCE_TOGGLED,
        action::ADMIN_WEBHOOK_REQUEUED,
        action::ADMIN_WEBHOOK_DISCARDED,
    ] {
        let mut rows = f.h.audit(act).await;
        rows.retain(|r| r.id != "au-2");
        assert_eq!(rows.len(), 1, "{act}");
        assert_eq!(rows[0].org_id.as_deref(), Some(ORG_ID), "{act}");
    }
}

#[tokio::test]
async fn saml_untagged_and_foreign_rows_stay_out_of_an_org_scope() {
    let f = Fixture::new(source::ADMIN).await;
    for event in [
        AuditEvent::new(action::SAML_LOGIN_FAILED)
            .metadata(audit_metadata!("org_id" => ORG_ID, "email" => "someone@else.test")),
        AuditEvent::new(action::ADMIN_CLIENT_DELETED).target(target_kind::OAUTH_CLIENT, "client-2"),
        AuditEvent::new(action::ORG_RENAMED).target(target_kind::ORG, "another-org"),
    ] {
        let id = log(&f.h, event).await;
        let list = f.h.get("/admin/audit?org=acme", &f.owner).await;
        assert!(!listed(&list, &id));
        let page =
            f.h.get(&format!("/admin/audit/{id}?org=acme"), &f.owner)
                .await;
        assert_shows(&page, &["That audit event doesn"], true);
        assert!(listed(&f.h.get("/admin/audit", &f.operator).await, &id));
    }
}

#[tokio::test]
async fn a_former_member_leaves_no_address_in_an_org_scope() {
    let f = Fixture::new(source::ADMIN).await;
    let (who, email) = ("ident-guest", "guest@else.test");
    orgs::db::add_member_race_safe(f.h.db(), who, ORG_ID, Role::Member)
        .await
        .unwrap();
    let id = log(
        &f.h,
        AuditEvent::new(action::ORG_INVITE_ACCEPTED)
            .actor_user(who, "Guest@else.test")
            .target(target_kind::ORG, ORG_ID)
            .metadata(audit_metadata!("email" => email, "role" => "member")),
    )
    .await;
    let detail = format!("/admin/audit/{id}?org=acme");
    assert_shows(&f.h.get(&detail, &f.owner).await, &[who, email], true);

    let removed = orgs::remove_member(f.h.db(), ORG_ID, who, &[])
        .await
        .unwrap();
    assert!(matches!(removed, orgs::MemberWrite::Done));
    let page = f.h.get(&detail, &f.owner).await;
    assert_shows(&page, &[who, email, "Guest@else.test"], false);
    assert_shows(&page, &["role", "member"], true);
    let global = f.h.get(&format!("/admin/audit/{id}"), &f.operator).await;
    assert_shows(&global, &[who, email, "Guest@else.test"], true);
}

#[tokio::test]
async fn the_audit_email_filter_is_off_in_an_org_scope() {
    let f = Fixture::new(source::ADMIN).await;
    let id = log(
        &f.h,
        AuditEvent::new(action::ORG_RENAMED)
            .actor_admin("ident-op", OPERATOR)
            .target(target_kind::ORG, ORG_ID),
    )
    .await;
    for email in ["op@example.com", "nobody"] {
        let uri = format!("/admin/audit?org=acme&email={email}");
        let page = f.h.get(&uri, &f.owner).await;
        assert!(listed(&page, &id), "{email}");
        assert_shows(&page, &[r#"name="email""#, email], false);
        let page = f.h.get(&format!("{uri}&page=2"), &f.owner).await;
        assert_shows(&page, &["email="], false);
    }
    for (email, found) in [("op@example.com", true), ("nobody", false)] {
        let uri = format!("/admin/audit?email={email}");
        let page = f.h.get(&uri, &f.operator).await;
        assert_eq!(listed(&page, &id), found, "{email}");
        assert_shows(&page, &[r#"name="email""#], true);
    }
}

const LIFESPAN: &str = "authorization_code_grant_access_token_lifespan";

#[tokio::test]
async fn an_org_owner_cannot_create_a_client_with_a_token_lifetime() {
    let f = Fixture::new(source::ORG).await;
    let lifespan = format!("{LIFESPAN}=8760h");
    let form = client_form(&[("token_lifespans", &lifespan)]);
    let uri = "/admin/clients?org=acme";
    let resp = f.h.post_form(uri, &f.owner, &form).await;
    assert!(resp.body.contains("token lifetimes"), "{}", resp.body);
    assert!(f.h.audit(action::ADMIN_CLIENT_CREATED).await.is_empty());
}

const CLAIM_ORG_SELECT: &str = r#"name="claim_org""#;

#[tokio::test]
async fn only_an_operator_sets_the_claim_org_and_only_on_an_operators_client() {
    for (client_source, uri, by_owner) in [
        (source::ADMIN, "/admin/clients/client-1?org=acme", true),
        (source::ORG, "/admin/clients/client-1?org=acme", true),
        (source::ADMIN, "/admin/clients?org=acme", true),
        (source::ORG, "/admin/clients/client-1", false),
    ] {
        for value in ["default", "*", ORG_ID] {
            let f = Fixture::new(client_source).await;
            let actor = if by_owner { &f.owner } else { &f.operator };
            let form = client_form(&[("claim_org", value)]);
            let resp = f.h.post_form(uri, actor, &form).await;
            let what = format!("{client_source} {uri} {value}: {}", resp.body);
            assert!(resp.location().is_none(), "{what}");
            assert!(resp.body.contains("Only a Forseti operator"), "{what}");
            assert_eq!(f.row().await.claim_org, None, "{what}");
            for act in [
                action::ADMIN_CLIENT_CREATED,
                action::ADMIN_CLIENT_UPDATED,
                action::ADMIN_CLIENT_UNVERIFIED,
                action::ADMIN_CLIENT_CLAIM_ORG_CHANGED,
            ] {
                assert!(f.h.audit(act).await.is_empty(), "{act} {what}");
            }
        }
    }
}

#[tokio::test]
async fn the_create_form_offers_the_claim_org_to_operators_only() {
    let f = Fixture::new(source::ADMIN).await;
    for uri in [
        "/admin/clients/new?type=web_app",
        "/admin/clients/new?template=gitlab",
    ] {
        let page = f.h.get(uri, &f.operator).await;
        assert_eq!(chosen_claim_org(&page.body), "default", "{uri}");
        for option in [ORG_ID, "*"] {
            let option = format!(r#"<option value="{option}""#);
            assert!(page.body.contains(&option), "{uri}: {}", page.body);
        }
        let page = f.h.get(&format!("{uri}&org=acme"), &f.owner).await;
        assert_eq!(page.status, StatusCode::OK, "{uri}");
        assert!(!page.body.contains(CLAIM_ORG_SELECT), "{uri}");
    }
}

/// The value of the claim org select's one selected option.
fn chosen_claim_org(html: &str) -> &str {
    let select = html
        .split_once(CLAIM_ORG_SELECT)
        .and_then(|(_, rest)| rest.split_once("</select>"))
        .expect("the claim org select")
        .0;
    let mut selected = select.split("<option value=\"").skip(1).filter(|o| {
        o.split_once('>')
            .is_some_and(|(tag, _)| tag.ends_with("selected"))
    });
    let chosen = selected.next().expect("a selected option");
    assert!(selected.next().is_none(), "{select}");
    chosen.split_once('"').unwrap().0
}

#[cfg(feature = "oauth-native")]
mod native {
    use super::*;
    use crate::backend::OAuthBackend as _;

    const EDIT: &str = "/admin/clients/client-1?org=acme";

    #[tokio::test]
    async fn an_org_owner_keeps_but_cannot_change_a_token_lifetime() {
        let f = Fixture::new(source::ORG).await;
        let oauth = &f.h.state.oauth;
        let mut client = oauth.get_client(CLIENT).await.unwrap();
        client.extra.insert(LIFESPAN.into(), "2h".into());
        let stored = oauth.update_client(CLIENT, client).await.unwrap().extra[LIFESPAN].clone();
        let unchanged = format!("{LIFESPAN}={}", stored.as_str().unwrap());
        let longer = format!("{LIFESPAN}=8760h");
        for (text, allowed) in [(longer.as_str(), false), ("", false), (&unchanged, true)] {
            let form = client_form(&[("token_lifespans", text)]);
            let resp = f.h.post_form(EDIT, &f.owner, &form).await;
            assert_eq!(
                resp.location().is_some(),
                allowed,
                "{text:?}: {}",
                resp.body
            );
            assert_eq!(resp.body.contains("token lifetimes"), !allowed, "{text:?}");
            let kept = oauth.get_client(CLIENT).await.unwrap();
            assert_eq!(kept.extra[LIFESPAN], stored, "{text:?}");
        }
    }

    async fn save_claim_org(f: &Fixture, value: &str) -> TestResponse {
        let form = client_form(&[("claim_org", value), ("scope", "openid groups")]);
        f.h.post_form("/admin/clients/client-1", &f.operator, &form)
            .await
    }

    #[tokio::test]
    async fn saving_the_claim_org_audits_the_old_and_the_new_value() {
        let f = Fixture::new(source::ADMIN).await;
        for (value, stored, audited) in [
            ("", None, 0),
            ("default", Some("default"), 1),
            ("default", Some("default"), 1),
            (ORG_ID, Some(ORG_ID), 2),
            ("*", Some("*"), 3),
            ("", Some("*"), 3),
        ] {
            let resp = save_claim_org(&f, value).await;
            assert!(resp.location().is_some(), "{value:?}: {}", resp.body);
            assert_eq!(f.row().await.claim_org.as_deref(), stored, "{value:?}");
            let audit = f.h.audit(action::ADMIN_CLIENT_CLAIM_ORG_CHANGED).await;
            assert_eq!(audit.len(), audited, "{value:?}");
        }
        assert_eq!(f.row().await.org_id, ORG_ID);
        let audit = f.h.audit(action::ADMIN_CLIENT_CLAIM_ORG_CHANGED).await;
        let mut changes: Vec<serde_json::Value> = audit
            .iter()
            .map(|r| serde_json::from_str(&r.metadata).unwrap())
            .collect();
        changes.sort_by_key(|c| c["claim_org"].to_string());
        assert_eq!(
            changes,
            [
                serde_json::json!({"previous": ORG_ID, "claim_org": "*"}),
                serde_json::json!({"previous": "default", "claim_org": ORG_ID}),
                serde_json::json!({"previous": null, "claim_org": "default"}),
            ]
        );
        assert!(audit.iter().all(|r| {
            r.target_id.as_deref() == Some(CLIENT)
                && r.actor_email.as_deref() == Some(OPERATOR)
                && r.org_id.is_none()
        }));
        let owners = f.h.get("/admin/audit?org=acme", &f.owner).await;
        assert_shows(&owners, &[action::ADMIN_CLIENT_UPDATED], true);
        assert_shows(&owners, &[action::ADMIN_CLIENT_CLAIM_ORG_CHANGED], false);
    }

    #[tokio::test]
    async fn an_unknown_claim_org_is_refused_and_a_deleted_one_stays_selected() {
        let f = Fixture::new(source::ADMIN).await;
        let resp = save_claim_org(&f, "no-such-org").await;
        assert!(resp.body.contains("doesn&#39;t exist"), "{}", resp.body);
        assert_eq!(f.row().await.claim_org, None);

        let gone = "gone-org-id";
        orgs::create_org(f.h.db(), gone, "gone", "Gone", None)
            .await
            .unwrap();
        save_claim_org(&f, gone).await;
        assert!(orgs::db::delete_org(f.h.db(), gone).await.unwrap());
        let page = f.h.get("/admin/clients/client-1", &f.operator).await;
        assert_eq!(chosen_claim_org(&page.body), gone);
        assert!(page.body.contains("Unknown organization"), "{}", page.body);
        let resp = save_claim_org(&f, gone).await;
        assert!(resp.location().is_some(), "{}", resp.body);
        assert_eq!(f.row().await.claim_org.as_deref(), Some(gone));
    }

    #[tokio::test]
    async fn an_unconfirmed_claim_org_is_marked_until_an_operator_saves_it() {
        const BADGE: &str = "Organization not confirmed";
        let f = Fixture::new(source::ADMIN).await;
        save_claim_org(&f, "").await;
        let show = "/admin/clients/client-1";
        let page = f.h.get(show, &f.operator).await;
        assert_eq!(chosen_claim_org(&page.body), "");
        assert_shows(
            &f.h.get("/admin/clients", &f.operator).await,
            &[BADGE],
            true,
        );

        let owners = f.h.get("/admin/clients?org=acme", &f.owner).await;
        assert_shows(&owners, &["client-1"], true);
        assert_shows(&owners, &[BADGE], false);
        let page = f.h.get("/admin/clients/client-1?org=acme", &f.owner).await;
        assert_shows(&page, &[CLAIM_ORG_SELECT, "groups and org claims"], false);

        save_claim_org(&f, "default").await;
        let page = f.h.get(show, &f.operator).await;
        assert_eq!(chosen_claim_org(&page.body), "default");
        assert_shows(
            &f.h.get("/admin/clients", &f.operator).await,
            &[BADGE],
            false,
        );
    }

    #[tokio::test]
    async fn a_created_client_stores_the_claim_org() {
        let f = Fixture::new(source::ADMIN).await;
        let form = client_form(&[("claim_org", ORG_ID)]);
        let resp = f.h.post_form("/admin/clients", &f.operator, &form).await;
        assert!(resp.location().is_some(), "{}", resp.body);
        let id = f.h.audit(action::ADMIN_CLIENT_CREATED).await[0]
            .target_id
            .clone()
            .unwrap();
        let row = ocm::get(f.h.db(), &id).await.unwrap().unwrap();
        assert_eq!(row.claim_org.as_deref(), Some(ORG_ID));
        assert_eq!(row.org_id, orgs::DEFAULT_ORG_ID);

        let form = client_form(&[("claim_org", "no-such-org")]);
        let resp = f.h.post_form("/admin/clients", &f.operator, &form).await;
        assert!(resp.body.contains("doesn&#39;t exist"), "{}", resp.body);
        assert_eq!(chosen_claim_org(&resp.body), "no-such-org");
        assert_eq!(f.h.audit(action::ADMIN_CLIENT_CREATED).await.len(), 1);
    }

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

    /// The operator works without a scope, so only the client's row can name the org.
    #[tokio::test]
    async fn an_operators_client_changes_reach_the_owners_audit() {
        let f = Fixture::new(source::ORG).await;
        let confirm = [("confirm", "yes")];
        let edit = client_form(&[]);
        for (path, fields) in [
            ("", edit.as_slice()),
            ("/rotate-secret", &confirm),
            ("/unverify", &confirm),
            ("/verify", &[]),
            ("/delete", &confirm),
        ] {
            let uri = format!("/admin/clients/client-1{path}");
            let resp = f.h.post_form(&uri, &f.operator, fields).await;
            assert_eq!(resp.status, StatusCode::SEE_OTHER, "{uri}: {}", resp.body);
        }
        let list = f.h.get("/admin/audit?org=acme", &f.owner).await;
        let actions = [
            action::ADMIN_CLIENT_UPDATED,
            action::ADMIN_CLIENT_SECRET_ROTATED,
            action::ADMIN_CLIENT_UNVERIFIED,
            action::ADMIN_CLIENT_VERIFIED,
            action::ADMIN_CLIENT_DELETED,
        ];
        assert_shows(&list, &actions, true);
        assert_shows(&list, &[OPERATOR, "ident-op"], false);
    }

    #[tokio::test]
    async fn an_owners_client_changes_reach_their_audit() {
        let f = Fixture::new(source::ADMIN).await;
        f.h.post_form("/admin/clients?org=acme", &f.owner, &client_form(&[]))
            .await;
        f.h.post_form(EDIT, &f.owner, &client_form(&[])).await;
        let list = f.h.get("/admin/audit?org=acme", &f.owner).await;
        let actions = [
            action::ADMIN_CLIENT_CREATED,
            action::ADMIN_CLIENT_UNVERIFIED,
            action::ADMIN_CLIENT_UPDATED,
        ];
        assert_shows(&list, &actions, true);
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

#[cfg(feature = "identity-native")]
#[tokio::test]
async fn an_identity_target_is_named_only_for_a_member() {
    use crate::backend::IdentityBackend as _;
    let f = Fixture::new(source::ADMIN).await;
    for (email, member) in [("in@acme.test", true), ("out@else.test", false)] {
        let created =
            f.h.state
                .identity
                .admin_create_identity_verified("default", email, "A", "B")
                .await
                .unwrap();
        let who = created.unwrap().id;
        if member {
            orgs::db::add_member_race_safe(f.h.db(), &who, ORG_ID, Role::Member)
                .await
                .unwrap();
        }
        let id = log(
            &f.h,
            AuditEvent::new(action::ORG_MEMBER_REMOVED)
                .actor_user("ident-owner", "owner@acme.test")
                .target(target_kind::IDENTITY, who.clone())
                .metadata(audit_metadata!("org_id" => ORG_ID)),
        )
        .await;
        let scoped =
            f.h.get(&format!("/admin/audit/{id}?org=acme"), &f.owner)
                .await;
        assert_shows(&scoped, &[email], member);
        assert_shows(&scoped, &[&who], true);
        assert_shows(&scoped, &["/admin/identities/"], false);
        let global = f.h.get(&format!("/admin/audit/{id}"), &f.operator).await;
        assert_shows(&global, &[email], true);
    }
}
