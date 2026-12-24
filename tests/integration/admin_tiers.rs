//! The admin tier boundary: which of `/admin/*` an org owner can reach.
//!
//! An org owner is not a Forseti operator. Kratos identities and sessions are
//! global - one identity spans every org - so the identity and session admin
//! surfaces are Tier-1 (`[admin].allowed_emails` + AAL2) and `?org=<slug>`
//! buys nothing there. These tests drive a *non-allowlisted* org owner at
//! AAL2, which is exactly the principal the org-scoped tier used to let
//! through. A named org needs the Orgs license; owning the Default org buys
//! nothing without the allowlist either.
//!
//! The fixture needs a second AAL2-capable identity, so it plants a TOTP
//! credential into Kratos the way `make seed-admin` does. The Tier-1 control
//! assertions additionally need `FORSETI_ADMIN_TEST_*` and skip without it.

use crate::common::*;

fn extract_form_csrf(body: &str) -> Option<String> {
    let re = regex::Regex::new(r#"name="_csrf"\s+value="([^"]+)""#).ok()?;
    re.captures(body).map(|c| c[1].to_string())
}

/// A non-allowlisted identity at AAL2 who owns an org - the exact principal
/// `RequireAdminScoped` admits for a named org.
struct OrgOwner {
    user: RegisteredUser,
    csrf: String,
}

impl OrgOwner {
    async fn build(prefix: &str) -> Self {
        let user = register_test_user(prefix).await;
        // The floor membership row is written by the orgs middleware on the
        // first request, so make one before promoting the role.
        let _ = user.client.get(PORTAL).send().await;
        set_org_member_role("default", &user.identity_id, "owner");
        Self::step_up(user).await
    }

    /// Owner of a named org; the caller seeds the org and holds the license.
    async fn build_in(prefix: &str, org_id: &str) -> Self {
        let user = register_test_user(prefix).await;
        let _ = user.client.get(PORTAL).send().await;
        seed_org_membership(org_id, &user.identity_id, "owner");
        Self::step_up(user).await
    }

    async fn step_up(user: RegisteredUser) -> Self {
        plant_totp(&user.identity_id, TEST_TOTP_SECRET);
        totp_step_up(&user.client, &totp_code_for(TEST_TOTP_SECRET)).await;

        let body = user
            .client
            .get(format!("{PORTAL}/settings"))
            .send()
            .await
            .expect("GET /settings as org owner")
            .text()
            .await
            .expect("settings body");
        let csrf = extract_form_csrf(&body).expect("_csrf on /settings");
        OrgOwner { user, csrf }
    }
}

/// Every identity and session admin route refuses a non-allowlisted org
/// owner, whether or not they thread `?org=`. The `recovery` POST is the
/// account-takeover vector from the security review: it minted a Kratos
/// recovery code for any co-member.
#[tokio::test]
async fn org_owner_is_refused_on_identity_and_session_admin() {
    assert!(portal_reachable().await);
    if !with_orgs_license(org_owner_is_refused_on_identity_and_session_admin_body).await {
        eprintln!("skipping: needs the admin fixture and tests/fixtures/license/active.blob");
    }
}

async fn org_owner_is_refused_on_identity_and_session_admin_body() {
    let org_id = uuid::Uuid::new_v4().to_string();
    let slug = format!("tier-{}", &org_id[..8]);
    seed_organization(&org_id, &slug, "Tier", "all");
    let owner = OrgOwner::build_in("tier-owner", &org_id).await;
    let victim = register_test_user("tier-victim").await;
    let _ = victim.client.get(PORTAL).send().await;

    // Control: this principal really is an AAL2 org owner the scoped tier
    // admits - they keep client self-service. Without this the 403s below
    // could just be a fixture that never reached owner+AAL2 at all.
    let res = owner
        .user
        .client
        .get(format!("{PORTAL}/admin/clients?org={slug}"))
        .send()
        .await
        .expect("GET /admin/clients?org=<slug>");
    assert_eq!(
        res.status().as_u16(),
        200,
        "fixture must be an AAL2 owner the org-scoped tier admits; got {}",
        res.status()
    );

    let vid = &victim.identity_id;
    let native_only = cfg!(feature = "oauth-native").then(|| "/admin/trusted-issuers".to_string());
    let gets: Vec<String> = [
        "/admin/identities".to_string(),
        format!("/admin/identities/{vid}"),
        format!("/admin/identities/{vid}/disable"),
        format!("/admin/identities/{vid}/delete"),
        format!("/admin/identity-picker?return_to=/admin/posix/new&org={slug}"),
        "/admin/sessions".to_string(),
        "/admin/sessions/00000000-0000-0000-0000-000000000000/revoke".to_string(),
    ]
    .into_iter()
    .chain(native_only.clone())
    .collect();
    for path in &gets {
        let sep = if path.contains('?') {
            String::new()
        } else {
            format!("?org={slug}")
        };
        let url = format!("{PORTAL}{path}{sep}");
        let res = owner
            .user
            .client
            .get(&url)
            .send()
            .await
            .unwrap_or_else(|e| panic!("GET {url}: {e}"));
        assert_eq!(
            res.status().as_u16(),
            403,
            "org owner must be refused on {url}; got {}",
            res.status()
        );
    }

    let posts: Vec<String> = [
        format!("/admin/identities/{vid}/recovery"),
        format!("/admin/identities/{vid}/disable"),
        format!("/admin/identities/{vid}/enable"),
        format!("/admin/identities/{vid}/delete"),
    ]
    .into_iter()
    .chain(native_only)
    .collect();
    for path in &posts {
        let url = format!("{PORTAL}{path}?org={slug}");
        let res = owner
            .user
            .client
            .post(&url)
            .form(&[("_csrf", owner.csrf.as_str()), ("confirm", "yes")])
            .send()
            .await
            .unwrap_or_else(|e| panic!("POST {url}: {e}"));
        let status = res.status().as_u16();
        let body = res.text().await.unwrap_or_default();
        assert_eq!(
            status, 403,
            "org owner must be refused on POST {url}; got {status}"
        );
        // Distinguish the admin gate's 403 from the CSRF layer's, so a token
        // that silently stopped working can't make this test pass hollow.
        assert!(
            !body.contains("CSRF check failed"),
            "POST {url} was refused by CSRF, not by the admin gate"
        );
    }

    // The victim's account is untouched: still able to load their dashboard.
    let res = victim
        .client
        .get(PORTAL)
        .send()
        .await
        .expect("victim GET /");
    assert!(
        res.status().is_success(),
        "victim's session must survive; got {}",
        res.status()
    );

    delete_org_membership(&org_id, &owner.user.identity_id);
    delete_organization(&org_id);
    owner.user.cleanup().await;
    victim.cleanup().await;
}

/// Org owners keep client self-service, but not on operator terms: a client
/// they create can't skip the consent screen, can't borrow another tenant's
/// audience, and is stamped `source=org` so the consent path stops reading
/// its registered audience as operator policy.
#[tokio::test]
async fn org_owner_client_cannot_skip_consent_or_borrow_audience() {
    assert!(portal_reachable().await);
    if !with_orgs_license(org_owner_client_cannot_skip_consent_or_borrow_audience_body).await {
        eprintln!("skipping: needs the admin fixture and tests/fixtures/license/active.blob");
    }
}

async fn org_owner_client_cannot_skip_consent_or_borrow_audience_body() {
    let org_id = uuid::Uuid::new_v4().to_string();
    let slug = format!("tier-{}", &org_id[..8]);
    seed_organization(&org_id, &slug, "Tier", "all");
    let owner = OrgOwner::build_in("tier-client", &org_id).await;
    let base = [
        ("_csrf", owner.csrf.as_str()),
        ("name", "org-scoped-client"),
        ("grant_types", "authorization_code"),
        ("response_types", "code"),
        ("scope", "openid email"),
        ("redirect_uris", "http://127.0.0.1:5556/callback"),
        ("post_logout_redirect_uris", ""),
        ("token_endpoint_auth_method", "client_secret_post"),
        ("client_type", "web_app"),
    ];

    // Asking for silent consent is not an error, it just doesn't happen.
    let mut form = base.to_vec();
    form.push(("skip_consent", "on"));
    let res = owner
        .user
        .client
        .post(format!("{PORTAL}/admin/clients?org={slug}"))
        .form(&form)
        .send()
        .await
        .expect("POST /admin/clients?org=<slug>");
    assert_eq!(
        res.status().as_u16(),
        200,
        "create should land on the show page"
    );
    let show_url = res.url().clone();
    let client_id = show_url
        .path()
        .strip_prefix("/admin/clients/")
        .map(str::to_string)
        .expect("client_id in show URL path");

    assert_eq!(
        oauth_client_field(&client_id, "skip_consent").await,
        Some(serde_json::Value::Bool(false)),
        "an org owner must not be able to mint a silent-consent client"
    );
    assert_eq!(
        client_metadata_source(&client_id).as_deref(),
        Some("org"),
        "an org-owner-created client must be stamped source=org"
    );
    oauth_delete_client(&client_id).await;

    // An audience the org hasn't registered is refused, and nothing is created.
    let before = oauth_client_count_by_name("org-scoped-audience").await;
    let mut form = base.to_vec();
    form[1] = ("name", "org-scoped-audience");
    form.push(("audience", "https://someone-elses.example/mcp"));
    let res = owner
        .user
        .client
        .post(format!("{PORTAL}/admin/clients?org={slug}"))
        .form(&form)
        .send()
        .await
        .expect("POST /admin/clients with a foreign audience");
    let body = res.text().await.unwrap_or_default();
    assert!(
        body.contains("is not an enabled resource of your organization"),
        "a foreign audience must be refused on the form; body was: {}",
        body.chars().take(400).collect::<String>()
    );
    assert_eq!(
        oauth_client_count_by_name("org-scoped-audience").await,
        before,
        "a refused create must not leave a Hydra client behind"
    );

    delete_org_membership(&org_id, &owner.user.identity_id);
    delete_organization(&org_id);
    owner.user.cleanup().await;
}

/// Finding C15 (round-3 review): the org-scoped client form left `scope`,
/// `grant_types` and `response_types` open, so an owner could build a client
/// asking for `orgs`, or one that skips the user entirely.
#[tokio::test]
async fn org_owner_client_is_held_to_the_code_flow_and_described_scopes() {
    assert!(portal_reachable().await);
    if !with_orgs_license(org_client_protocol_body).await {
        eprintln!("skipping: needs the admin fixture and tests/fixtures/license/active.blob");
    }
}

async fn org_client_protocol_body() {
    let org_id = uuid::Uuid::new_v4().to_string();
    let slug = format!("c15-{}", &org_id[..8]);
    seed_organization(&org_id, &slug, "C15", "all");
    let owner = OrgOwner::build_in("tier-c15", &org_id).await;
    let url = format!("{PORTAL}/admin/clients?org={slug}");

    let refused = [
        (
            "scope",
            "openid orgs",
            "scope is not available to organization clients",
        ),
        (
            "scope",
            "openid groups",
            "scope is not available to organization clients",
        ),
        (
            "grant_types",
            "client_credentials",
            "grant type is not available",
        ),
        ("response_types", "token", "response type is not available"),
    ];
    for (field, value, needle) in refused {
        let name = format!("c15-{field}-{}", value.replace(' ', "-"));
        let mut form = vec![
            ("_csrf", owner.csrf.as_str()),
            ("name", name.as_str()),
            ("grant_types", "authorization_code"),
            ("response_types", "code"),
            ("scope", "openid email"),
            ("redirect_uris", "http://127.0.0.1:5556/callback"),
            ("post_logout_redirect_uris", ""),
            ("token_endpoint_auth_method", "client_secret_post"),
            ("client_type", "web_app"),
        ];
        form.retain(|(k, _)| *k != field);
        form.push((field, value));
        let res = owner
            .user
            .client
            .post(&url)
            .form(&form)
            .send()
            .await
            .expect("POST org-scoped client");
        let body = res.text().await.unwrap_or_default();
        assert!(
            body.contains(needle),
            "{field}={value} must be refused on the form; body was: {}",
            body.chars().take(400).collect::<String>()
        );
        assert_eq!(
            oauth_client_count_by_name(&name).await,
            0,
            "{field}={value}: a refused create must not leave a Hydra client behind"
        );
    }

    delete_org_membership(&org_id, &owner.user.identity_id);
    delete_organization(&org_id);
    owner.user.cleanup().await;
}

fn unescape(html: &str) -> String {
    html.replace("&#38;", "&").replace("&amp;", "&")
}

/// GETs the first link on `page` that starts with `prefix`.
async fn click(client: &reqwest::Client, page: &str, prefix: &str) -> (reqwest::Url, String) {
    let re = regex::Regex::new(r#"href="([^"]+)""#).expect("href regex");
    let href = re
        .captures_iter(page)
        .map(|c| unescape(&c[1]))
        .find(|h| h.starts_with(prefix))
        .unwrap_or_else(|| panic!("no link to {prefix}"));
    read(client.get(format!("{PORTAL}{href}")), &href).await
}

async fn read(req: reqwest::RequestBuilder, what: &str) -> (reqwest::Url, String) {
    let res = req.send().await.unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(res.status().as_u16(), 200, "{what}");
    let url = res.url().clone();
    (url, res.text().await.expect("page body"))
}

/// The action and hidden inputs of the form on `page` that sends `method` to `path`.
fn form(page: &str, method: &str, path: &str) -> (String, Vec<(String, String)>) {
    let form_re =
        regex::Regex::new(r#"(?s)<form\s+method="([A-Z]+)"(.*?)</form>"#).expect("form regex");
    let action_re = regex::Regex::new(r#"action="([^"]*)""#).expect("action regex");
    let hidden_re = regex::Regex::new(r#"<input type="hidden" name="([^"]*)" value="([^"]*)">"#)
        .expect("hidden regex");
    form_re
        .captures_iter(page)
        .filter(|c| &c[1] == method)
        .find_map(|c| {
            let action = unescape(&action_re.captures(&c[2])?[1]);
            (action.split('?').next() == Some(path)).then(|| {
                let hidden = hidden_re
                    .captures_iter(&c[2])
                    .map(|h| (h[1].to_string(), unescape(&h[2])))
                    .collect();
                (action, hidden)
            })
        })
        .unwrap_or_else(|| panic!("no {method} form to {path}"))
}

/// POSTs that form with its hidden inputs and `fields`.
async fn submit(
    client: &reqwest::Client,
    page: &str,
    path: &str,
    fields: &[(&str, &str)],
) -> (reqwest::Url, String) {
    let (action, mut inputs) = form(page, "POST", path);
    inputs.extend(fields.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    read(client.post(format!("{PORTAL}{action}")).form(&inputs), path).await
}

/// An org owner gets from the client list to a new client, a search and a saved
/// edit by links and forms alone, and the edit takes an operator's mark off.
#[tokio::test]
async fn org_owner_reaches_a_saved_edit_by_following_links() {
    assert!(portal_reachable().await);
    if !with_orgs_license(org_owner_click_path_body).await {
        eprintln!("skipping: needs the admin fixture and tests/fixtures/license/active.blob");
    }
}

async fn org_owner_click_path_body() {
    let org_id = uuid::Uuid::new_v4().to_string();
    let slug = format!("click-{}", &org_id[..8]);
    seed_organization(&org_id, &slug, "Click", "all");
    let owner = OrgOwner::build_in("tier-click", &org_id).await;
    let browser = &owner.user.client;
    let in_scope = |url: &reqwest::Url| {
        assert!(
            url.query_pairs().any(|(k, v)| k == "org" && v == slug),
            "{url} lost the scope"
        );
    };
    let name = format!("click-client-{}", &org_id[..8]);
    let renamed = format!("{name}-renamed");
    let fields = |name| {
        [
            ("name", name),
            ("grant_types", "authorization_code"),
            ("response_types", "code"),
            ("scope", "openid email"),
            ("redirect_uris", "http://127.0.0.1:5556/callback"),
            ("post_logout_redirect_uris", ""),
            ("token_endpoint_auth_method", "client_secret_post"),
        ]
    };

    let list = format!("{PORTAL}/admin/clients?org={slug}");
    let (_, page) = read(browser.get(&list), "client list").await;
    let (_, page) = click(browser, &page, "/admin/clients/new").await;
    let (_, page) = click(browser, &page, "/admin/clients/new?type=web_app").await;
    let (url, page) = submit(browser, &page, "/admin/clients", &fields(&name)).await;
    in_scope(&url);
    let client_id = url
        .path()
        .strip_prefix("/admin/clients/")
        .expect("client_id in show URL path")
        .to_string();
    let show = format!("/admin/clients/{client_id}");

    let (url, page) = click(browser, &page, "/admin/clients?").await;
    in_scope(&url);
    let (action, mut query) = form(&page, "GET", "/admin/clients");
    query.push(("q".to_string(), name.clone()));
    let search =
        reqwest::Url::parse_with_params(&format!("{PORTAL}{action}"), &query).expect("search URL");
    let (url, page) = read(browser.get(search), "client search").await;
    in_scope(&url);
    let (url, page) = click(browser, &page, &show).await;
    in_scope(&url);

    mark_client_verified(&client_id);
    let (url, page) = submit(browser, &page, &show, &fields(&renamed)).await;
    in_scope(&url);
    assert_eq!(url.path(), show);
    assert_eq!(
        oauth_client_field(&client_id, "client_name").await,
        Some(serde_json::Value::String(renamed)),
        "the edit must be saved"
    );
    let state = || {
        read_client_metadata_row(&client_id).map(|(verification, source, _)| (verification, source))
    };
    let unverified = Some(("unverified".to_string(), "admin".to_string()));
    assert_eq!(state(), unverified, "an org owner's edit drops the mark");

    let (_, body) = submit(browser, &page, &format!("{show}/verify"), &[]).await;
    assert!(body.contains("Only a Forseti operator"), "{body}");
    assert_eq!(state(), unverified, "an org owner can't verify it again");

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    delete_org_membership(&org_id, &owner.user.identity_id);
    delete_organization(&org_id);
    owner.user.cleanup().await;
}

/// Finding C3 (round-3 review): the Default org holds the operator's own
/// clients, and a non-allowlisted identity that owned it got the org-scoped
/// client admin over all of them.
#[tokio::test]
async fn a_default_org_owner_needs_the_allowlist() {
    assert!(portal_reachable().await);

    let owner = OrgOwner::build("tier-default").await;
    let res = owner
        .user
        .client
        .get(format!("{PORTAL}/admin/clients?org=default"))
        .send()
        .await
        .expect("GET /admin/clients?org=default");
    assert_eq!(
        res.status().as_u16(),
        403,
        "a non-allowlisted Default owner must be refused; got {}",
        res.status()
    );

    delete_org_membership("default", &owner.user.identity_id);
    owner.user.cleanup().await;
}

/// A rowless client verified from an org scope used to be lazily stamped
/// `source=admin`, which consent reads as operator-written.
#[tokio::test]
async fn verifying_a_rowless_client_from_an_org_scope_stamps_source_org() {
    assert!(portal_reachable().await);
    let Some(admin) = try_admin_signed_in_client().await else {
        eprintln!("FORSETI_ADMIN_TEST_* not set; skipping");
        return;
    };
    let creds = admin_test_credentials().expect("admin creds");
    let admin_id = identity_id_by_email(&creds.email)
        .await
        .expect("seeded admin identity");
    set_org_member_role("default", &admin_id, "owner");

    let (client_id, _secret, _redirect) = oauth_create_test_client(&["openid"]).await;
    assert_eq!(
        client_metadata_source(&client_id),
        None,
        "precondition: rowless"
    );

    let show = format!("{PORTAL}/admin/clients/{client_id}?org=default");
    let body = admin
        .get(&show)
        .send()
        .await
        .expect("GET client show")
        .text()
        .await
        .expect("show body");
    let csrf = extract_form_csrf(&body).expect("_csrf on client show");
    let res = admin
        .post(format!(
            "{PORTAL}/admin/clients/{client_id}/verify?org=default"
        ))
        .form(&[("_csrf", csrf.as_str()), ("confirm", "yes")])
        .send()
        .await
        .expect("POST verify");
    assert!(res.status().is_success(), "verify: {}", res.status());
    assert_eq!(
        client_metadata_source(&client_id).as_deref(),
        Some("org"),
        "a lazy row written from an org scope must not claim operator provenance"
    );

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
}

/// The consent badge credits a CIMD review to "your administrator", so an
/// org scope (even the Default org's) may not verify or unverify a CIMD row.
#[tokio::test]
async fn verifying_a_cimd_client_from_an_org_scope_is_refused() {
    assert!(portal_reachable().await);
    let admin = try_admin_signed_in_client()
        .await
        .expect("FORSETI_ADMIN_TEST_* must be set");
    let creds = admin_test_credentials().expect("admin creds");
    let admin_id = identity_id_by_email(&creds.email)
        .await
        .expect("seeded admin identity");
    set_org_member_role("default", &admin_id, "owner");

    let (client_id, _secret, _redirect) = oauth_create_test_client(&["openid"]).await;
    set_client_metadata_owner(&client_id, "cimd", "default");
    let state = || {
        read_client_metadata_row(&client_id).map(|(verification, source, _)| (verification, source))
    };
    let unverified = Some(("unverified".to_string(), "cimd".to_string()));

    let post = |path: &str| {
        let admin = admin.clone();
        let client_id = client_id.clone();
        let path = path.to_string();
        async move {
            let body = admin
                .get(format!("{PORTAL}/admin/clients/{client_id}?org=default"))
                .send()
                .await
                .expect("GET client show")
                .text()
                .await
                .expect("show body");
            let csrf = extract_form_csrf(&body).expect("_csrf on client show");
            admin
                .post(format!("{PORTAL}/admin/clients/{client_id}/{path}"))
                .form(&[("_csrf", csrf.as_str()), ("confirm", "yes")])
                .send()
                .await
                .expect("POST verification")
                .text()
                .await
                .expect("verification body")
        }
    };

    let body = post("verify?org=default").await;
    assert!(body.contains("Only a Forseti operator"), "{body}");
    assert_eq!(state(), unverified, "an org-scope verify must not land");

    mark_cimd_client_verified(&client_id);
    let body = post("unverify?org=default").await;
    assert!(body.contains("Only a Forseti operator"), "{body}");
    assert_eq!(
        state(),
        Some(("verified".to_string(), "cimd".to_string())),
        "an org-scope unverify must not land"
    );

    post("unverify").await;
    assert_eq!(state(), unverified, "the operator scope unverifies");

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
}

/// The Forseti operator keeps the capability the org owner just lost.
#[tokio::test]
async fn forseti_admin_client_may_still_skip_consent() {
    assert!(portal_reachable().await);
    let Some(admin) = try_admin_signed_in_client().await else {
        eprintln!("FORSETI_ADMIN_TEST_* not set; skipping admin client control test");
        return;
    };

    let body = admin
        .get(format!("{PORTAL}/admin/clients/new"))
        .send()
        .await
        .expect("GET /admin/clients/new")
        .text()
        .await
        .expect("new client form");
    let csrf = extract_form_csrf(&body).expect("csrf in new client form");

    let res = admin
        .post(format!("{PORTAL}/admin/clients"))
        .form(&[
            ("_csrf", csrf.as_str()),
            ("name", "operator-skip-consent"),
            ("grant_types", "authorization_code"),
            ("response_types", "code"),
            ("scope", "openid email"),
            ("redirect_uris", "http://127.0.0.1:5557/callback"),
            ("post_logout_redirect_uris", ""),
            ("token_endpoint_auth_method", "client_secret_post"),
            ("skip_consent", "on"),
        ])
        .send()
        .await
        .expect("POST /admin/clients as operator");
    let client_id = res
        .url()
        .path()
        .strip_prefix("/admin/clients/")
        .map(str::to_string)
        .expect("client_id in show URL path");

    assert_eq!(
        oauth_client_field(&client_id, "skip_consent").await,
        Some(serde_json::Value::Bool(true)),
        "a Forseti operator must keep skip_consent"
    );
    assert_eq!(
        client_metadata_source(&client_id).as_deref(),
        Some("admin"),
        "an operator-created client stays source=admin"
    );
    oauth_delete_client(&client_id).await;
}

/// The Tier-1 operator still reaches both surfaces - the fix narrows who may
/// enter, not what the operator can do.
#[tokio::test]
async fn forseti_admin_still_reaches_identity_and_session_admin() {
    assert!(portal_reachable().await);
    let Some(admin) = try_admin_signed_in_client().await else {
        eprintln!("FORSETI_ADMIN_TEST_* not set; skipping admin tier control test");
        return;
    };

    for path in [
        "/admin/identities",
        "/admin/sessions",
        "/admin/identities?org=default",
    ] {
        let res = admin
            .get(format!("{PORTAL}{path}"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("GET {path}: {e}"));
        assert_eq!(
            res.status().as_u16(),
            200,
            "Tier-1 admin must still reach {path}; got {}",
            res.status()
        );
    }
}

/// A one-shot reveal token is the bearer credential for a client secret or a
/// recovery code, so the row holds a hash of it. Driven through client
/// creation, whose redirect carries the raw token; the show page then still
/// redeems it, proving the take path hashes too.
#[tokio::test]
async fn reveal_token_is_hashed_at_rest() {
    assert!(portal_reachable().await);
    let Some((browser, manual)) = try_admin_paired_clients().await else {
        eprintln!("FORSETI_ADMIN_TEST_* not set; skipping reveal hashing test");
        return;
    };

    let body = browser
        .get(format!("{PORTAL}/admin/clients/new"))
        .send()
        .await
        .expect("GET /admin/clients/new")
        .text()
        .await
        .expect("new client form");
    let csrf = extract_form_csrf(&body).expect("csrf in new client form");

    // Manual redirects: the show page consumes the reveal, so the raw token
    // has to be read off the Location header before anything follows it.
    let res = manual
        .post(format!("{PORTAL}/admin/clients"))
        .form(&[
            ("_csrf", csrf.as_str()),
            ("name", "reveal-hashing"),
            ("grant_types", "authorization_code"),
            ("response_types", "code"),
            ("scope", "openid email"),
            ("redirect_uris", "http://127.0.0.1:5558/callback"),
            ("post_logout_redirect_uris", ""),
            ("token_endpoint_auth_method", "client_secret_post"),
        ])
        .send()
        .await
        .expect("POST /admin/clients");
    let location = res
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let raw = extract_query_param(&location, "reveal").expect("?reveal= on the create redirect");
    let client_id = location
        .trim_start_matches("/admin/clients/")
        .split('?')
        .next()
        .unwrap_or_default()
        .to_string();

    assert_eq!(
        count_reveals_with_token(&raw),
        0,
        "the raw reveal token must not be stored"
    );
    assert_eq!(
        count_reveals_with_token(&sha256_hex(&raw)),
        1,
        "the stored reveal token must be its SHA-256"
    );

    // Following the redirect still redeems it. The row going away is the
    // proof: only a take that hashed the raw token could have matched it.
    let res = browser
        .get(format!("{PORTAL}{location}"))
        .send()
        .await
        .expect("GET the show page with ?reveal=");
    assert!(res.status().is_success(), "show page: {}", res.status());
    assert_eq!(
        count_reveals_with_token(&sha256_hex(&raw)),
        0,
        "redeeming the reveal must consume the row"
    );

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
}

/// An address `[admin].allowed_emails` carries in both `config.toml` and
/// `config.ci.toml` but which is deliberately *never* registered or seeded.
/// The fixture registers it itself and deletes it again.
///
/// It must not be the operator `seed-admin` plants, or this test destroys the
/// admin every other admin-gated test depends on — which is exactly what
/// happened when it used `admin@example.com`, CI's seeded operator. Locally
/// that address is unclaimed, so the damage only ever showed on CI.
const UNREGISTERED_ALLOWLISTED_EMAIL: &str = "unclaimed-admin@example.com";

/// Finding 1 (round-2 review): registering as an allowlisted address that
/// nobody has proven control of used to hand out Tier-1 admin. Kratos issues a
/// session at registration, so the attacker reached AAL2 with their own TOTP
/// and then minted a recovery link for the real operator.
///
/// The gate now requires the allowlisted address to be `verified` on the
/// session identity, so the same sequence must 403 and must not reach the
/// Default-org owner floor.
#[tokio::test]
async fn unverified_allowlisted_email_is_not_an_admin() {
    assert!(portal_reachable().await);

    // Never touch the seeded operator, whatever the config says.
    if let Some(creds) = admin_test_credentials()
        && creds
            .email
            .eq_ignore_ascii_case(UNREGISTERED_ALLOWLISTED_EMAIL)
    {
        panic!(
            "{UNREGISTERED_ALLOWLISTED_EMAIL} is the seeded admin; this fixture \
             would delete it. Point FORSETI_ADMIN_TEST_EMAIL somewhere else."
        );
    }
    // A previous run may have left the identity behind; the fixture needs to
    // register it itself.
    if let Some(existing) = identity_id_by_email(UNREGISTERED_ALLOWLISTED_EMAIL).await {
        let _ = delete_test_identity(&existing).await;
    }

    let user = register_test_user_with_email_unverified(UNREGISTERED_ALLOWLISTED_EMAIL).await;
    // First authenticated request writes the Default floor row.
    let _ = user.client.get(PORTAL).send().await;

    // Step up to AAL2 with a TOTP the attacker enrolls themselves.
    plant_totp(&user.identity_id, TEST_TOTP_SECRET);
    totp_step_up(&user.client, &totp_code_for(TEST_TOTP_SECRET)).await;

    let res = user
        .client
        .get(format!("{PORTAL}/admin/status"))
        .send()
        .await
        .expect("GET /admin/status as unverified allowlisted identity");
    assert_eq!(
        res.status(),
        reqwest::StatusCode::FORBIDDEN,
        "an unverified allowlisted address must not pass the admin gate"
    );

    // The takeover primitive itself: minting a Kratos recovery link for the
    // real operator. It must be refused even with the allowlist match.
    let body = user
        .client
        .get(format!("{PORTAL}/settings"))
        .send()
        .await
        .expect("GET /settings")
        .text()
        .await
        .expect("settings body");
    let csrf = extract_form_csrf(&body).expect("_csrf on /settings");
    let res = user
        .client
        .post(format!(
            "{PORTAL}/admin/identities/{}/recovery",
            user.identity_id
        ))
        .form(&[("_csrf", csrf.as_str())])
        .send()
        .await
        .expect("POST /admin/identities/{id}/recovery");
    assert_eq!(
        res.status(),
        reqwest::StatusCode::FORBIDDEN,
        "recovery-link minting must stay behind the verified admin gate"
    );

    // The Default-org owner floor shares the root cause: member, not owner.
    assert_eq!(
        org_member_role("default", &user.identity_id).as_deref(),
        Some("member"),
        "an unverified allowlisted address must not reach the Default owner floor"
    );

    user.cleanup().await;
}

/// The control: a *verified* allowlisted operator still gets through, so the
/// fix didn't just close the door on everyone. Skips without
/// `FORSETI_ADMIN_TEST_*`.
#[tokio::test]
async fn verified_allowlisted_admin_still_passes_the_gate() {
    assert!(portal_reachable().await);
    let Some(admin) = try_admin_signed_in_client().await else {
        eprintln!("skipping: FORSETI_ADMIN_TEST_* not configured");
        return;
    };
    let res = admin
        .get(format!("{PORTAL}/admin/status"))
        .send()
        .await
        .expect("GET /admin/status as the seeded admin");
    assert!(
        res.status().is_success(),
        "the seeded (verified) admin must still reach /admin/status, got {}",
        res.status()
    );
}
