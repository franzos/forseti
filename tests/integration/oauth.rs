//! OAuth2 authorization-code flow end-to-end via the portal bridge.

use crate::common::*;

/// Hydra's non-standard `audience=` for an operator-created client. Stackpit's
/// web SSO passes a bare hostname (`auth.oauth.web_audience`), which is not a
/// URI, so canonicalisation can never match it — the client's own registered
/// `audience` is what authorises it, and consent trusts that record only
/// because `oauth_client_metadata.source = 'admin'` says an operator wrote it.
///
/// Drives the real `/oauth/consent` handler; accepting via Hydra's admin API
/// would bypass the resolver this pins.
#[tokio::test]
async fn registered_bare_hostname_audience_survives_consent() {
    assert!(portal_reachable().await);

    let audience = "stackpit-web";
    let user = register_test_user("oauth-aud").await;
    let (client_id, client_secret, redirect_uri) =
        oauth_create_test_client_with_audience(&["openid", "offline"], &[audience]).await;
    // What the admin-UI create path writes: source = 'admin', verified.
    mark_client_verified(&client_id);

    let auth_url = oauth_auth_url(
        &client_id,
        &redirect_uri,
        "openid offline",
        &format!("&audience={audience}"),
    );
    let (consent_challenge, csrf, _body) = drive_to_consent(&user.client, &auth_url).await;
    let code = consent_accept_chase_code(
        &user.manual_client,
        &csrf,
        &consent_challenge,
        &["openid", "offline"],
        false,
    )
    .await
    .expect("authorization code on callback URL");

    let tokens = exchange_code_for_tokens(&client_id, &client_secret, &redirect_uri, &code).await;
    let access_token = tokens["access_token"].as_str().expect("access_token");
    let introspected = oauth_introspect(access_token).await;
    assert_eq!(
        introspected["active"],
        serde_json::json!(true),
        "access token must be active; got {introspected}"
    );
    let aud: Vec<String> = introspected["aud"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    assert_eq!(
        aud,
        vec![audience.to_string()],
        "a bare-hostname audience registered on the client must survive consent; got {introspected}"
    );
    assert_eq!(
        oauth_client_audience(&client_id).await,
        vec![audience.to_string()],
        "granting an already-registered audience must not rewrite the client record"
    );

    oauth_delete_client(&client_id).await;
    user.cleanup().await;
}

#[tokio::test]
async fn auth_code_flow_with_reduced_scope_drops_email_from_token() {
    assert!(portal_reachable().await);

    // 1. User exists and is signed in.
    let user = register_test_user("oauth").await;

    // 2. Register a Hydra client that *requests* openid + offline + email.
    let (client_id, client_secret, redirect_uri) =
        oauth_create_test_client(&["openid", "offline", "email", "profile"]).await;

    // 3. Build the auth URL and follow the chain.
    let state = "explore-test-state-1234";
    let auth_url = format!(
        "{}/oauth2/auth?client_id={client_id}\
         &response_type=code\
         &scope=openid+offline+email+profile\
         &redirect_uri={redirect_uri}\
         &state={state}",
        oauth_public()
    );

    // The portal's `/oauth/consent` form is the place where the user picks
    // which scopes to grant. We follow redirects up to the consent page, then
    // do a manual POST that omits `email` from `grant_scope`.
    let res = user
        .client
        .get(&auth_url)
        .send()
        .await
        .expect("follow auth chain");
    // We should land on the consent page (or hit Hydra's auto-grant).
    let final_url = res.url().to_string();
    assert!(
        final_url.contains("/oauth/consent") || final_url.contains(&redirect_uri),
        "should be at consent or callback: {final_url}"
    );

    // If Hydra auto-granted (skip_consent or trusted), the test of "reduced
    // scope" is impossible. Make sure we *are* on the consent page.
    assert!(
        final_url.contains("/oauth/consent"),
        "test requires user-facing consent page; got {final_url}"
    );
    let body = res.text().await.expect("consent body");

    // 4. Inspect the consent UI for the checkbox bug (Deviation 4).
    assert!(
        body.contains("type=\"checkbox\""),
        "consent should render checkboxes, not hidden inputs"
    );
    assert!(
        body.contains("name=\"grant_scope\""),
        "checkboxes should be named grant_scope"
    );
    // `openid` is mandatory and should be disabled (and emitted as a hidden
    // duplicate so it always submits).
    let openid_idx = body
        .find("value=\"openid\"")
        .expect("openid scope listed in consent");
    let around = &body[openid_idx.saturating_sub(200)..openid_idx + 200];
    assert!(
        around.contains("disabled"),
        "openid checkbox should be disabled; surrounding:\n{around}"
    );

    // Extract the consent challenge + _csrf from the form.
    let consent_challenge =
        extract_input_value(&body, "consent_challenge").expect("consent_challenge hidden input");
    let csrf = extract_input_value(&body, "_csrf").expect("_csrf hidden input");

    // 5. POST consent acceptance with `email` REMOVED — `openid` (and
    // optionally `offline`, `profile`) only.
    // Submit consent on `manual_client` (shares cookie jar with
    // `user.client` but does NOT auto-follow redirects). The auth-code flow
    // ends with a 303 → `http://127.0.0.1:5555/callback?code=...`; we walk
    // each hop and read `code` from the final Location.
    let code = post_consent_chase_code(
        &user.manual_client,
        &csrf,
        &consent_challenge,
        &["openid", "offline", "profile"],
    )
    .await
    .expect("authorization code on callback URL");

    // 6. Exchange the code at Hydra's token endpoint.
    let token_client = browser_client();
    let res = token_client
        .post(format!("{}/oauth2/token", oauth_public()))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("code", code.as_str()),
        ])
        .send()
        .await
        .expect("token exchange");
    assert!(
        res.status().is_success(),
        "token exchange: {} body {}",
        res.status(),
        res.text().await.unwrap_or_default()
    );
    let token: serde_json::Value = res.json().await.expect("token body");
    let access_token = token["access_token"]
        .as_str()
        .expect("access_token in response")
        .to_string();
    let granted_scope = token["scope"].as_str().unwrap_or_default().to_string();
    assert!(
        !granted_scope.split_whitespace().any(|s| s == "email"),
        "token scope should NOT contain `email` (was dropped); got `{granted_scope}`"
    );

    // 7. Introspect to confirm.
    #[cfg(feature = "oauth-ory")]
    let v: serde_json::Value = {
        let res = token_client
            .post(format!("{HYDRA_ADMIN}/admin/oauth2/introspect"))
            .form(&[("token", access_token.as_str())])
            .send()
            .await
            .expect("introspect");
        assert!(res.status().is_success(), "introspect: {}", res.status());
        res.json().await.expect("introspect body")
    };
    #[cfg(feature = "oauth-native")]
    let v = oauth_introspect(&access_token).await;
    let introspected = v["scope"].as_str().unwrap_or_default();
    assert!(
        v["active"].as_bool().unwrap_or(false),
        "introspected token should be active"
    );
    assert!(
        !introspected.split_whitespace().any(|s| s == "email"),
        "introspect: scope should NOT contain `email`; got `{introspected}`"
    );

    oauth_delete_client(&client_id).await;
    user.cleanup().await;
}

/// POST `/oauth/consent` carrying the given `grant_scope` set, then walk the
/// chain manually until a hop pointing at the callback URI surfaces; return
/// the `code` query parameter from that URL. Returns `None` if the chain ends
/// somewhere unexpected (e.g. `/error`).
async fn post_consent_chase_code(
    client: &reqwest::Client,
    csrf: &str,
    consent_challenge: &str,
    grant_scopes: &[&str],
) -> Option<String> {
    // Build the form body manually so `grant_scope` can repeat.
    let mut body = vec![
        ("_csrf", csrf.to_string()),
        ("consent_challenge", consent_challenge.to_string()),
        ("decision", "accept".to_string()),
    ];
    for s in grant_scopes {
        body.push(("grant_scope", (*s).to_string()));
    }
    let body_str: String = body
        .iter()
        .map(|(k, v)| format!("{}={}", form_urlencode(k), form_urlencode(v)))
        .collect::<Vec<_>>()
        .join("&");

    // `client` has redirects disabled — every hop is observable. Walk
    // until we see a hop pointing at the unreachable callback
    // (`http://127.0.0.1:5555/callback?code=...`) and extract `code` from it.
    let mut resp = client
        .post(format!("{PORTAL}/oauth/consent"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body_str)
        .send()
        .await
        .ok()?;
    for _ in 0..20 {
        let next = next_hop(resp).await?;
        if next.path().contains("/callback") {
            return extract_query_param(next.as_str(), "code");
        }
        resp = client.get(next).send().await.ok()?;
    }
    None
}

/// `application/x-www-form-urlencoded` encoder, kept self-contained so the
/// test surface doesn't depend on an encoding crate.
fn form_urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn extract_input_value(html: &str, name: &str) -> Option<String> {
    // Match `name="<NAME>"` and return the `value="..."` that follows on the
    // SAME `<input>` element. Scan forward up to the next `>` so we don't
    // grab a `value="..."` from a different element.
    let needle = format!("name=\"{name}\"");
    let mut start = 0usize;
    while let Some(idx) = html[start..].find(&needle) {
        let abs = start + idx;
        let after = &html[abs + needle.len()..];
        // Limit to the current element by stopping at the next `>` (the
        // closing bracket of this `<input ...>`).
        let elem_end = after.find('>').unwrap_or(after.len());
        let elem = &after[..elem_end];
        if let Some(vi) = elem.find("value=\"") {
            let val = &elem[vi + "value=\"".len()..];
            if let Some(end) = val.find('"') {
                return Some(val[..end].to_string());
            }
        }
        start = abs + needle.len();
    }
    None
}

// --- groups claim tests ----------------------------------------------------

#[tokio::test]
async fn groups_only_emits_active_org_slugs() {
    assert!(portal_reachable().await);

    let user = register_test_user("grp-active").await;
    let (client_id, client_secret, redirect_uri) =
        oauth_create_test_client(&["openid", "groups"]).await;
    // Only an operator-written client may pin an org other than its own.
    set_client_metadata_owner(&client_id, "admin", "default");

    let org_id = uuid::Uuid::new_v4().to_string();
    let team_id = uuid::Uuid::new_v4().to_string();
    seed_organization(&org_id, "test-grp-active", "Test Grp Active", "all");
    seed_org_membership(&org_id, &user.identity_id, "member");
    seed_team(&team_id, &org_id, "Platform", "platform", None);
    add_team_member(&team_id, &user.identity_id);

    let auth_url = oauth_auth_url(
        &client_id,
        &redirect_uri,
        "openid groups",
        &format!("&organization_id={org_id}"),
    );
    let (consent_challenge, csrf, _body) = drive_to_consent(&user.client, &auth_url).await;
    let code = consent_accept_chase_code(
        &user.manual_client,
        &csrf,
        &consent_challenge,
        &["openid", "groups"],
        false,
    )
    .await
    .expect("code from groups consent");

    let tokens = exchange_code_for_tokens(&client_id, &client_secret, &redirect_uri, &code).await;
    let id_token = tokens["id_token"].as_str().expect("id_token present");
    let claims = decode_jwt_claims(id_token);
    let groups = claims["groups"].as_array().expect("groups claim is array");
    assert_eq!(
        groups,
        &[serde_json::json!("platform")],
        "groups should contain exactly the active org's team slug"
    );

    delete_team(&team_id);
    delete_org_membership(&org_id, &user.identity_id);
    delete_organization(&org_id);
    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    user.cleanup().await;
}

/// Finding C2 (round-3 review): an org-owned client got the subject's full
/// `orgs` membership set, and an `organization_id=` pin pulled another org's
/// team slugs into `groups`.
#[tokio::test]
async fn an_org_client_sees_only_its_own_org() {
    assert!(portal_reachable().await);

    let user = register_test_user("oauth-org-scope").await;
    let (client_id, client_secret, redirect_uri) =
        oauth_create_test_client(&["openid", "orgs", "groups"]).await;

    seed_org_membership("default", &user.identity_id, "member");
    delete_team_by_slug("default", "c2-secret");
    let default_team = uuid::Uuid::new_v4().to_string();
    seed_team(&default_team, "default", "C2", "c2-secret", None);
    add_team_member(&default_team, &user.identity_id);

    let org_b = uuid::Uuid::new_v4().to_string();
    seed_organization(&org_b, &format!("c2-{}", &org_b[..8]), "C2 B", "all");
    seed_org_membership(&org_b, &user.identity_id, "member");
    set_client_metadata_owner(&client_id, "org", &org_b);

    let auth_url = oauth_auth_url(
        &client_id,
        &redirect_uri,
        "openid orgs groups",
        "&organization_id=default",
    );
    let (consent_challenge, csrf, _) = drive_to_consent(&user.client, &auth_url).await;
    let code = consent_accept_chase_code(
        &user.manual_client,
        &csrf,
        &consent_challenge,
        &["openid", "orgs", "groups"],
        false,
    )
    .await
    .expect("code");
    let tokens = exchange_code_for_tokens(&client_id, &client_secret, &redirect_uri, &code).await;
    let claims = decode_jwt_claims(tokens["id_token"].as_str().expect("id_token"));

    let org_ids: Vec<&str> = claims["orgs"]
        .as_array()
        .expect("orgs claim")
        .iter()
        .filter_map(|o| o["id"].as_str())
        .collect();
    assert_eq!(
        org_ids,
        vec![org_b.as_str()],
        "orgs must hold only the client's org"
    );
    assert_eq!(
        claims["groups"],
        serde_json::json!([]),
        "a pin to another org must not leak that org's team slugs"
    );

    delete_team(&default_team);
    delete_org_membership(&org_b, &user.identity_id);
    delete_organization(&org_b);
    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    user.cleanup().await;
}

#[tokio::test]
async fn groups_excludes_other_orgs() {
    assert!(portal_reachable().await);

    let user = register_test_user("grp-exclude").await;
    let (client_id, client_secret, redirect_uri) =
        oauth_create_test_client(&["openid", "groups"]).await;

    // Pin a resolvable default-org membership at consent time. The auto-join
    // middleware seeds it lazily on authenticated portal requests; this makes
    // the assertion independent of that timing (INSERT OR IGNORE is idempotent).
    seed_org_membership("default", &user.identity_id, "member");

    // Seed a second org with a team the user belongs to.
    let org2_id = uuid::Uuid::new_v4().to_string();
    let team_id = uuid::Uuid::new_v4().to_string();
    seed_organization(&org2_id, "test-grp-other", "Test Grp Other", "all");
    seed_org_membership(&org2_id, &user.identity_id, "member");
    seed_team(&team_id, &org2_id, "Infra", "infra", None);
    add_team_member(&team_id, &user.identity_id);

    // Drive consent scoped to the default org; user has no teams there.
    let auth_url = oauth_auth_url(
        &client_id,
        &redirect_uri,
        "openid groups",
        "&organization_id=default",
    );
    let (consent_challenge, csrf, _body) = drive_to_consent(&user.client, &auth_url).await;
    let code = consent_accept_chase_code(
        &user.manual_client,
        &csrf,
        &consent_challenge,
        &["openid", "groups"],
        false,
    )
    .await
    .expect("code from groups exclude consent");

    let tokens = exchange_code_for_tokens(&client_id, &client_secret, &redirect_uri, &code).await;
    let id_token = tokens["id_token"].as_str().expect("id_token present");
    let claims = decode_jwt_claims(id_token);
    // The user has no team in the active (default) org, so groups must be
    // exactly empty. Asserting `== []` (not just "infra absent") pins both
    // the exclusion AND that an empty result reflects no active-org teams
    // rather than a broken implementation that always returns [].
    assert_eq!(
        claims["groups"],
        serde_json::json!([]),
        "active-org groups must be empty (and must exclude org2's 'infra'); got {}",
        claims["groups"]
    );

    delete_team(&team_id);
    delete_org_membership(&org2_id, &user.identity_id);
    delete_organization(&org2_id);
    oauth_delete_client(&client_id).await;
    user.cleanup().await;
}

#[tokio::test]
async fn groups_present_on_skip_consent() {
    assert!(portal_reachable().await);

    let user = register_test_user("grp-skip").await;
    let (client_id, client_secret, redirect_uri) =
        oauth_create_test_client(&["openid", "groups"]).await;
    // A client Forseti has no trust row for is not auto-grant eligible, so
    // stamp it the way the admin create path does. `oauth_create_test_client`
    // talks to Hydra directly and writes no Forseti row.
    mark_client_verified(&client_id);

    // Pin a resolvable default-org membership so active-org resolution sees the
    // user as a member regardless of auto-join timing (INSERT OR IGNORE).
    seed_org_membership("default", &user.identity_id, "member");

    // A previous run that panicked before its teardown leaves the slug behind,
    // and `org_teams(org_id, slug)` is unique.
    delete_team_by_slug("default", "ops");
    let team_id = uuid::Uuid::new_v4().to_string();
    seed_team(&team_id, "default", "Ops", "ops", None);
    add_team_member(&team_id, &user.identity_id);

    let auth_url = oauth_auth_url(
        &client_id,
        &redirect_uri,
        "openid groups",
        "&organization_id=default",
    );

    // First pass: explicit consent with remember=true so Hydra stores the grant.
    let (consent_challenge, csrf, _body) = drive_to_consent(&user.client, &auth_url).await;
    let _code = consent_accept_chase_code(
        &user.manual_client,
        &csrf,
        &consent_challenge,
        &["openid", "groups"],
        true,
    )
    .await
    .expect("first-pass code");

    // Second pass: Hydra sets skip=true on the challenge; portal auto-grants.
    // Use manual_client (redirects disabled) to walk 303s until the callback.
    let mut resp = user
        .manual_client
        .get(&auth_url)
        .send()
        .await
        .expect("second auth pass");
    let code = 'walk: {
        for _ in 0..20 {
            let Some(next) = next_hop(resp).await else {
                panic!("auto-grant chain did not reach callback");
            };
            if next.path().contains("/callback") {
                break 'walk extract_query_param(next.as_str(), "code").expect("code in callback");
            }
            resp = user
                .manual_client
                .get(next)
                .send()
                .await
                .expect("follow hop");
        }
        panic!("too many redirects in auto-grant chain");
    };

    let tokens = exchange_code_for_tokens(&client_id, &client_secret, &redirect_uri, &code).await;
    let id_token = tokens["id_token"].as_str().expect("id_token present");
    let claims = decode_jwt_claims(id_token);
    let groups = claims["groups"]
        .as_array()
        .expect("groups claim is array on skip");
    let contains_ops = groups.iter().any(|v| v.as_str() == Some("ops"));
    assert!(
        contains_ops,
        "groups must contain 'ops' even on skip-consent path; got {groups:?}"
    );

    delete_team(&team_id);
    oauth_delete_client(&client_id).await;
    user.cleanup().await;
}

#[tokio::test]
async fn groups_empty_array_when_no_teams() {
    assert!(portal_reachable().await);

    let user = register_test_user("grp-empty").await;
    let (client_id, client_secret, redirect_uri) =
        oauth_create_test_client(&["openid", "groups"]).await;

    // User is in the default org but has no team memberships.
    let auth_url = oauth_auth_url(
        &client_id,
        &redirect_uri,
        "openid groups",
        "&organization_id=default",
    );
    let (consent_challenge, csrf, _body) = drive_to_consent(&user.client, &auth_url).await;
    let code = consent_accept_chase_code(
        &user.manual_client,
        &csrf,
        &consent_challenge,
        &["openid", "groups"],
        false,
    )
    .await
    .expect("code from empty-groups consent");

    let tokens = exchange_code_for_tokens(&client_id, &client_secret, &redirect_uri, &code).await;
    let id_token = tokens["id_token"].as_str().expect("id_token present");
    let claims = decode_jwt_claims(id_token);
    assert_eq!(
        claims["groups"],
        serde_json::json!([]),
        "groups must be an empty array when user has no team memberships"
    );

    oauth_delete_client(&client_id).await;
    user.cleanup().await;
}

/// The consent grant must terminate the form-submission navigation on
/// Forseti's own origin instead of 303-ing into Hydra.
///
/// Chrome and Safari check `form-action` against every hop of a submission's
/// redirect chain. A 303 here put the client's `redirect_uri` — and whatever
/// the client bounces to next, which no metadata declares — inside that chain,
/// so the browser dropped the navigation while the server logged a clean flow.
/// The client origin must therefore also be gone from the consent page's CSP.
#[tokio::test]
async fn consent_grant_hands_off_with_a_document_not_a_redirect() {
    assert!(portal_reachable().await);

    let user = register_test_user("csp-handoff").await;
    let (client_id, _client_secret, redirect_uri) =
        oauth_create_test_client(&["openid", "email"]).await;
    let auth_url = oauth_auth_url(&client_id, &redirect_uri, "openid email", "");

    // Drive inline rather than via `drive_to_consent`: the CSP assertion needs
    // this response's headers, and a second GET would rotate the CSRF token.
    let res = user
        .client
        .get(&auth_url)
        .send()
        .await
        .expect("follow auth chain to consent");
    assert!(
        res.url().as_str().contains("/oauth/consent"),
        "expected the consent page; got {}",
        res.url()
    );
    let csp = res
        .headers()
        .get("content-security-policy")
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        csp.contains("form-action 'self'"),
        "form-action still enforced: {csp}"
    );
    assert!(
        !csp.contains("127.0.0.1:5555"),
        "client redirect origin must no longer widen form-action: {csp}"
    );

    let body = res.text().await.expect("consent body");
    let consent_challenge =
        extract_input_value(&body, "consent_challenge").expect("consent_challenge hidden input");
    let csrf = extract_input_value(&body, "_csrf").expect("_csrf hidden input");

    let form = [
        ("_csrf", csrf.as_str()),
        ("consent_challenge", consent_challenge.as_str()),
        ("decision", "accept"),
        ("grant_scope", "openid"),
        ("grant_scope", "email"),
    ];
    let body_str: String = form
        .iter()
        .map(|(k, v)| format!("{}={}", form_urlencode(k), form_urlencode(v)))
        .collect::<Vec<_>>()
        .join("&");

    let resp = user
        .manual_client
        .post(format!("{PORTAL}/oauth/consent"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body_str)
        .send()
        .await
        .expect("consent accept");

    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "a 3xx would put the client hop back inside the form submission"
    );
    let target = next_hop(resp).await.expect("interstitial names a target");
    assert!(
        target.as_str().contains("/oauth2/auth"),
        "handoff should continue at Hydra's authorize endpoint; got {target}"
    );

    oauth_delete_client(&client_id).await;
    user.cleanup().await;
}

// --- RP-driven re-authentication (prompt=login / max_age) ------------------

/// Where an `/oauth2/auth` chain ended up, as a string, without asserting
/// anything about it. `prompt=login` must land the user back on a Kratos login
/// screen rather than sailing through to consent.
async fn chase_auth_url(client: &reqwest::Client, auth_url: &str) -> String {
    client
        .get(auth_url)
        .send()
        .await
        .expect("follow auth chain")
        .url()
        .to_string()
}

/// True when the chain ended on the interactive consent FORM rather than
/// sailing past it. The URL alone can't tell them apart: an auto-grant renders
/// a continuation document from the same `/oauth/consent` path (see
/// `consent_grant_hands_off_with_a_document_not_a_redirect`), so the
/// discriminator is the form's hidden `consent_challenge` input.
async fn lands_on_the_consent_form(client: &reqwest::Client, auth_url: &str) -> bool {
    let body = client
        .get(auth_url)
        .send()
        .await
        .expect("follow auth chain")
        .text()
        .await
        .unwrap_or_default();
    body.contains(r#"name="consent_challenge""#)
}

/// Finding 2A (round-2 review): `oauth_login` read only `acr_values` and
/// accepted the login the instant any Kratos session existed. Hydra then
/// stamped `auth_time = now`, so an RP asking for re-authentication got a
/// "fresh" token without the user touching a credential.
#[tokio::test]
async fn prompt_login_forces_reauthentication() {
    assert!(portal_reachable().await);

    let user = register_test_user("oauth-prompt-login").await;
    let (client_id, _secret, redirect_uri) = oauth_create_test_client(&["openid"]).await;
    mark_client_verified(&client_id);

    // Control: without `prompt`, a live session SSOs straight through to the
    // portal's own consent page.
    let plain = oauth_auth_url(&client_id, &redirect_uri, "openid", "");
    let landed = chase_auth_url(&user.client, &plain).await;
    assert!(
        landed.contains("/oauth/consent"),
        "a normal authorize must still SSO through; landed on {landed}"
    );

    // With `prompt=login`, the same live session must be sent to authenticate.
    let prompted = oauth_auth_url(&client_id, &redirect_uri, "openid", "&prompt=login");
    let landed = chase_auth_url(&user.client, &prompted).await;
    assert!(
        landed.contains("/login"),
        "prompt=login must bounce to a login screen, not straight to consent; landed on {landed}"
    );
    assert!(
        !landed.contains("/oauth/consent"),
        "prompt=login must not reach consent without re-authentication; landed on {landed}"
    );

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    user.cleanup().await;
}

/// `max_age=0` can never be satisfied by an existing session, so it is the
/// deterministic form of "the session is older than the RP allows". A large
/// `max_age` must still SSO through.
#[tokio::test]
async fn max_age_bounces_a_session_older_than_the_window() {
    assert!(portal_reachable().await);

    let user = register_test_user("oauth-max-age").await;
    let (client_id, _secret, redirect_uri) = oauth_create_test_client(&["openid"]).await;
    mark_client_verified(&client_id);

    // A generous window: the session was authenticated seconds ago.
    let fresh = oauth_auth_url(&client_id, &redirect_uri, "openid", "&max_age=3600");
    let landed = chase_auth_url(&user.client, &fresh).await;
    assert!(
        landed.contains("/oauth/consent"),
        "a session inside max_age must SSO through; landed on {landed}"
    );

    // A window nothing can satisfy.
    let stale = oauth_auth_url(&client_id, &redirect_uri, "openid", "&max_age=0");
    let landed = chase_auth_url(&user.client, &stale).await;
    assert!(
        landed.contains("/login"),
        "max_age=0 must bounce to a login screen; landed on {landed}"
    );

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    user.cleanup().await;
}

/// The bounce has to terminate: once the user actually re-authenticates,
/// `prompt=login` must be satisfied and the flow must reach consent rather
/// than looping back to the login screen. The signed mark is what ends it.
#[tokio::test]
async fn prompt_login_completes_after_the_user_reauthenticates() {
    assert!(portal_reachable().await);

    let user = register_test_user("oauth-prompt-loop").await;
    // Re-authenticating means a fresh password login, which Kratos's
    // `require_verified_address` hook gates.
    mark_identity_verified(&user.identity_id).await;
    let (client_id, _secret, redirect_uri) = oauth_create_test_client(&["openid"]).await;
    mark_client_verified(&client_id);

    let prompted = oauth_auth_url(&client_id, &redirect_uri, "openid", "&prompt=login");
    let landed = chase_auth_url(&user.client, &prompted).await;
    assert!(
        landed.contains("/login"),
        "prompt=login must bounce first; landed on {landed}"
    );
    let flow_id = extract_flow_id_from_url(&landed).expect("a Kratos login flow on the bounce");

    // Submit the password against the flow Forseti bounced us to. Kratos
    // finishes by redirecting to the flow's `return_to`, which is
    // /oauth/login?login_challenge=... — the second pass through the gate.
    let flow = fetch_flow(&user.client, "login", &flow_id).await;
    let action = flow["ui"]["action"]
        .as_str()
        .expect("ui.action")
        .to_string();
    let csrf = flow_csrf_token(&flow).expect("csrf_token on the login flow");
    let res = user
        .client
        .post(&action)
        .form(&[
            ("identifier", user.email.as_str()),
            ("password", user.password.as_str()),
            ("method", "password"),
            ("csrf_token", csrf.as_str()),
        ])
        .send()
        .await
        .expect("submit the re-authentication password");
    let landed = res.url().to_string();
    assert!(
        landed.contains("/oauth/consent"),
        "after re-authenticating, prompt=login must be satisfied and the flow \
         must continue to consent instead of bouncing again; landed on {landed}"
    );

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    user.cleanup().await;
}

/// A sign-in page left open past the flow's lifespan: a reload starts a new flow on the same
/// OAuth request.
#[tokio::test]
async fn reloading_an_expired_login_page_keeps_the_oauth_request() {
    assert!(portal_reachable().await);

    let user = register_test_user("oauth-stale-login").await;
    mark_identity_verified(&user.identity_id).await;
    let (client_id, _secret, redirect_uri) = oauth_create_test_client(&["openid"]).await;
    mark_client_verified(&client_id);

    let anon = browser_client();
    let auth_url = oauth_auth_url(&client_id, &redirect_uri, "openid", "");
    let landed = chase_auth_url(&anon, &auth_url).await;
    let stale = extract_flow_id_from_url(&landed).expect("a login flow");
    expire_login_flow(&stale);

    let landed = chase_auth_url(&anon, &format!("{PORTAL}/login?flow={stale}")).await;
    let fresh = extract_flow_id_from_url(&landed).expect("a new login flow");
    assert_ne!(fresh, stale);
    let flow = fetch_flow(&anon, "login", &fresh).await;
    let action = flow["ui"]["action"].as_str().expect("ui.action");
    let csrf = flow_csrf_token(&flow).expect("csrf_token on the login flow");
    let res = anon
        .post(action)
        .form(&[
            ("identifier", user.email.as_str()),
            ("password", user.password.as_str()),
            ("method", "password"),
            ("csrf_token", csrf.as_str()),
        ])
        .send()
        .await
        .expect("submit the password");
    let landed = res.url().to_string();
    assert!(
        landed.contains("/oauth/consent"),
        "the sign-in must continue the OAuth request; landed on {landed}"
    );

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    user.cleanup().await;
}

/// `private_key_jwt` at Hydra's token endpoint; native OAuth covers it in its assertion tests.
#[cfg(feature = "oauth-ory")]
pub(crate) mod client_assertion {
    use super::*;
    use aws_lc_rs::encoding::AsDer as _;
    use aws_lc_rs::rsa::{KeyPair, KeySize};
    use aws_lc_rs::signature::KeyPair as _;
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use reqwest::StatusCode;
    use serde_json::Value;

    pub(super) const KID: &str = "integration-test-key";

    /// An RS256 key: the signing key and its public JWK.
    pub(crate) fn rsa_key() -> (jsonwebtoken::EncodingKey, Value) {
        let pair = KeyPair::generate(KeySize::Rsa2048).expect("generate RSA key");
        let der = pair.as_der().expect("PKCS#8 DER");
        let body = STANDARD.encode(der.as_ref());
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|l| std::str::from_utf8(l).expect("base64 is ASCII"))
            .collect();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            lines.join("\n")
        );
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).expect("RSA PEM");
        let public = pair.public_key();
        let jwk = serde_json::json!({
            "kty": "RSA",
            "kid": KID,
            "alg": "RS256",
            "use": "sig",
            "n": URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
            "e": URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
        });
        (key, jwk)
    }

    /// An RS256 client assertion with Hydra's token endpoint URL as `aud`.
    pub(crate) fn sign(key: &jsonwebtoken::EncodingKey, client_id: &str) -> String {
        let now = chrono::Utc::now().timestamp();
        let claims = serde_json::json!({
            "iss": client_id,
            "sub": client_id,
            "aud": format!("{}/oauth2/token", oauth_issuer()),
            "iat": now,
            "exp": now + 120,
            "jti": uuid::Uuid::new_v4().to_string(),
        });
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some(KID.to_string());
        jsonwebtoken::encode(&header, &claims, key).expect("sign client assertion")
    }

    /// A token request with `form`, authenticated by `assertion` when given.
    pub(crate) async fn token(
        form: &[(&str, &str)],
        assertion: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut form = form.to_vec();
        if let Some(assertion) = assertion {
            form.push((
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ));
            form.push(("client_assertion", assertion));
        }
        let res = browser_client()
            .post(format!("{}/oauth2/token", oauth_public()))
            .form(&form)
            .send()
            .await
            .expect("token transport");
        let status = res.status();
        (status, res.json().await.expect("token json"))
    }

    #[tokio::test]
    async fn a_registered_key_client_gets_a_token() {
        assert!(portal_reachable().await);

        let (key, jwk) = rsa_key();
        let res = browser_client()
            .post(format!("{HYDRA_ADMIN}/admin/clients"))
            .json(&serde_json::json!({
                "client_name": "integration-test-client",
                "grant_types": ["client_credentials"],
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks": { "keys": [jwk] },
            }))
            .send()
            .await
            .expect("hydra create client transport");
        assert!(res.status().is_success(), "create: {}", res.status());
        let client: Value = res.json().await.expect("hydra create client body");
        let client_id = client["client_id"].as_str().expect("client_id");

        let form = [("grant_type", "client_credentials")];
        let (status, answer) = token(&form, Some(&sign(&key, client_id))).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert!(answer["access_token"].is_string(), "{answer}");

        oauth_delete_client(client_id).await;
    }
}

/// `prompt` and `max_age` inside a signed `request` object, with the query carrying neither.
/// Native OAuth covers the same in its route tests.
#[cfg(feature = "oauth-ory")]
mod request_object {
    use super::client_assertion::{KID, rsa_key};
    use super::*;
    use serde_json::Value;

    /// A Hydra client that accepts RS256 request objects signed by `jwk`.
    async fn create_client(jwk: &Value) -> (String, String) {
        let redirect_uri = "http://127.0.0.1:5555/callback";
        let res = browser_client()
            .post(format!("{HYDRA_ADMIN}/admin/clients"))
            .json(&serde_json::json!({
                "client_name": "integration-test-client",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "scope": "openid",
                "redirect_uris": [redirect_uri],
                "token_endpoint_auth_method": "client_secret_post",
                "jwks": { "keys": [jwk] },
                "request_object_signing_alg": "RS256",
            }))
            .send()
            .await
            .expect("hydra create client transport");
        assert!(
            res.status().is_success(),
            "hydra create client: status {} body {}",
            res.status(),
            res.text().await.unwrap_or_default()
        );
        let v: Value = res.json().await.expect("hydra create client body");
        let id = v["client_id"].as_str().expect("client_id").to_string();
        (id, redirect_uri.to_string())
    }

    fn signed_object(key: &jsonwebtoken::EncodingKey, client_id: &str, extra: &Value) -> String {
        let mut claims = serde_json::json!({
            "iss": client_id,
            "aud": oauth_issuer(),
            "exp": chrono::Utc::now().timestamp() + 300,
            "client_id": client_id,
            "response_type": "code",
            "scope": "openid",
        });
        for (k, v) in extra.as_object().expect("claims object") {
            claims[k] = v.clone();
        }
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some(KID.to_string());
        jsonwebtoken::encode(&header, &claims, key).expect("sign request object")
    }

    /// Where a live session lands for an authorize carrying `object`, with the query unchanged.
    async fn land_with(
        user: &RegisteredUser,
        key: &jsonwebtoken::EncodingKey,
        client_id: &str,
        redirect_uri: &str,
        extra: &Value,
    ) -> String {
        let object = signed_object(key, client_id, extra);
        let url = oauth_auth_url(
            client_id,
            redirect_uri,
            "openid",
            &format!("&request={object}"),
        );
        chase_auth_url(&user.client, &url).await
    }

    #[tokio::test]
    async fn prompt_login_in_a_request_object_forces_reauthentication() {
        assert!(portal_reachable().await);

        let user = register_test_user("oauth-object-prompt").await;
        let (key, jwk) = rsa_key();
        let (client_id, redirect_uri) = create_client(&jwk).await;
        mark_client_verified(&client_id);

        let landed = land_with(
            &user,
            &key,
            &client_id,
            &redirect_uri,
            &serde_json::json!({}),
        )
        .await;
        assert!(
            landed.contains("/oauth/consent"),
            "an object without prompt must SSO through; landed on {landed}"
        );

        let landed = land_with(
            &user,
            &key,
            &client_id,
            &redirect_uri,
            &serde_json::json!({ "prompt": "login" }),
        )
        .await;
        assert!(
            landed.contains("/login") && !landed.contains("/oauth/consent"),
            "prompt=login in the object must bounce to a login screen; landed on {landed}"
        );

        oauth_delete_client(&client_id).await;
        delete_client_metadata(&client_id);
        user.cleanup().await;
    }

    // A string: Hydra v26 answers a JSON-number `max_age` in an object with a `strconv.ParseInt` error.
    #[tokio::test]
    async fn max_age_in_a_request_object_bounces_a_stale_session() {
        assert!(portal_reachable().await);

        let user = register_test_user("oauth-object-max-age").await;
        let (key, jwk) = rsa_key();
        let (client_id, redirect_uri) = create_client(&jwk).await;
        mark_client_verified(&client_id);

        let landed = land_with(
            &user,
            &key,
            &client_id,
            &redirect_uri,
            &serde_json::json!({ "max_age": "3600" }),
        )
        .await;
        assert!(
            landed.contains("/oauth/consent"),
            "a session inside the object's max_age must SSO through; landed on {landed}"
        );

        let landed = land_with(
            &user,
            &key,
            &client_id,
            &redirect_uri,
            &serde_json::json!({ "max_age": "0" }),
        )
        .await;
        assert!(
            landed.contains("/login") && !landed.contains("/oauth/consent"),
            "max_age=0 in the object must bounce to a login screen; landed on {landed}"
        );

        oauth_delete_client(&client_id).await;
        delete_client_metadata(&client_id);
        user.cleanup().await;
    }

    /// A foreign remembered login is not restarted when the request carries an object: the
    /// object's `prompt` would override a `prompt=login` added to the query.
    #[tokio::test]
    async fn foreign_remembered_login_with_a_request_object_is_login_required() {
        assert!(portal_reachable().await);

        let a = register_test_user("object-stale-live-a").await;
        let b = register_test_user("object-stale-live-b").await;
        let (key, jwk) = rsa_key();
        let (client_id, redirect_uri) = create_client(&jwk).await;
        mark_client_verified(&client_id);
        let object = signed_object(&key, &client_id, &serde_json::json!({}));
        let url = oauth_auth_url(
            &client_id,
            &redirect_uri,
            "openid",
            &format!("&request={object}"),
        );
        let (b_manual, _) = crate::sso_spec::plant_foreign_remembered_login(&a, &b, &url).await;

        crate::sso_spec::assert_rp_error(
            authorize_chase_callback(&b_manual, &url).await,
            "login_required",
        );

        oauth_delete_client(&client_id).await;
        delete_client_metadata(&client_id);
        a.cleanup().await;
        b.cleanup().await;
    }
}

// --- OP logout ends the Hydra sessions (C5) -------------------------------

async fn access_token_active(token: &str) -> bool {
    oauth_introspect(token).await["active"]
        .as_bool()
        .unwrap_or(false)
}

/// Finding C5 (round-3 review): `/logout` ended only the Kratos session, and
/// Hydra kept its remembered login session (the next authorize came back
/// `skip=true` for the old subject). The RP's grant is not revoked: logout
/// ends this browser's app sessions through back-channel logout instead
/// (`sso_spec::dashboard_logout_sends_backchannel_for_that_browser_only`).
#[tokio::test]
async fn logout_ends_the_hydra_login_and_consent_sessions() {
    assert!(portal_reachable().await);

    let user = register_test_user("oauth-op-logout").await;
    let (client_id, client_secret, redirect_uri) = oauth_create_test_client(&["openid"]).await;
    let auth_url = oauth_auth_url(&client_id, &redirect_uri, "openid", "");

    let (consent_challenge, csrf, _) = drive_to_consent(&user.client, &auth_url).await;
    let code = consent_accept_chase_code(
        &user.manual_client,
        &csrf,
        &consent_challenge,
        &["openid"],
        true,
    )
    .await
    .expect("authorization code");
    let tokens = exchange_code_for_tokens(&client_id, &client_secret, &redirect_uri, &code).await;
    let access_token = tokens["access_token"].as_str().expect("access_token");
    assert!(access_token_active(access_token).await);

    // Control: Hydra remembers the login, so the next authorize is a skip.
    let challenge = fresh_login_challenge(&user.manual_client, &auth_url).await;
    assert!(
        oauth_login_request_skip(&challenge).await,
        "precondition: a remembered Hydra login session yields skip=true"
    );

    let body = user
        .client
        .get(format!("{PORTAL}/settings"))
        .send()
        .await
        .expect("GET /settings")
        .text()
        .await
        .expect("settings body");
    let logout_csrf = extract_csrf_form_token(&body).expect("_csrf on /settings");
    let res = user
        .client
        .post(format!("{PORTAL}/logout"))
        .form(&[("_csrf", logout_csrf.as_str())])
        .send()
        .await
        .expect("POST /logout");
    assert!(res.status().is_success() || res.status().is_redirection());

    let challenge = fresh_login_challenge(&user.manual_client, &auth_url).await;
    assert!(
        !oauth_login_request_skip(&challenge).await,
        "after /logout Hydra must not skip-login the old subject"
    );

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    user.cleanup().await;
}

// --- Consent trust signals (finding 4) ------------------------------------

/// Finding 4 (round-2 review): the "Reviewed by your administrator" badge
/// rendered for any verified client, and a client Forseti had no metadata row
/// for defaulted to verified. An org owner can create a client in their own
/// org, and Hydra's `/oauth2/register` is publicly routed — so neither was an
/// operator review.
#[tokio::test]
async fn only_an_operator_client_wears_the_admin_badge() {
    assert!(portal_reachable().await);

    let user = register_test_user("consent-badge").await;
    let (client_id, _secret, redirect_uri) = oauth_create_test_client(&["openid"]).await;

    // 1. No metadata row at all: Forseti must not vouch for it.
    let auth_url = oauth_auth_url(&client_id, &redirect_uri, "openid", "");
    let (_challenge, _csrf, body) = drive_to_consent(&user.client, &auth_url).await;
    assert!(
        !body.contains("Reviewed by your administrator"),
        "a client with no metadata row must not wear the admin badge"
    );

    // 2. Org-vouched: a distinct, weaker label, never the admin checkmark.
    mark_client_org_verified(&client_id);
    let (_challenge, _csrf, body) = drive_to_consent(&user.client, &auth_url).await;
    assert!(
        !body.contains("Reviewed by your administrator"),
        "an org-created client must not wear the admin badge"
    );
    assert!(
        body.contains("Added by your organization"),
        "an org-created client should carry its own, weaker label"
    );

    // 3. Operator-created: the badge is back.
    mark_client_verified(&client_id);
    let (_challenge, _csrf, body) = drive_to_consent(&user.client, &auth_url).await;
    assert!(
        body.contains("Reviewed by your administrator"),
        "an operator-created client must still wear the admin badge"
    );

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    user.cleanup().await;
}

/// Anyone can own an org, so its word counts for its own members only; a remembered consent
/// doesn't depend on the label.
#[tokio::test]
async fn an_orgs_label_shows_to_its_members_only() {
    assert!(portal_reachable().await);
    const LABEL: &str = "Added by your organization";
    const WARNING: &str = "This application has not been reviewed by an administrator.";

    let org = format!("consent-org-{}", chrono::Utc::now().timestamp_micros());
    seed_organization(&org, &org, "Consent Tenant", "all");
    let user = register_test_user("consent-org-label").await;
    let (client_id, _secret, redirect_uri) = oauth_create_test_client(&["openid"]).await;
    set_client_metadata_owner(&client_id, "org", &org);
    mark_client_org_verified(&client_id);
    let auth_url = oauth_auth_url(&client_id, &redirect_uri, "openid", "");

    seed_org_membership(&org, &user.identity_id, "member");
    let (_challenge, _csrf, body) = drive_to_consent(&user.client, &auth_url).await;
    assert!(body.contains(LABEL) && !body.contains(WARNING), "member");

    delete_org_membership(&org, &user.identity_id);
    let (_challenge, _csrf, body) = drive_to_consent(&user.client, &auth_url).await;
    assert!(!body.contains(LABEL) && body.contains(WARNING), "outsider");

    approve_and_remember(&user, &auth_url).await;
    assert!(is_silent(&user, &auth_url).await);

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    user.cleanup().await;
    delete_organization(&org);
}

/// An org-vouched client is not auto-grant eligible: `skip_consent` must not
/// bypass the consent screen for it, only for an operator-reviewed client.
#[tokio::test]
async fn an_org_vouched_client_does_not_auto_grant() {
    assert!(portal_reachable().await);

    let user = register_test_user("consent-autogrant").await;
    let (client_id, _secret, redirect_uri) = oauth_create_test_client(&["openid"]).await;
    oauth_set_client_skip_consent(&client_id, true).await;

    mark_client_org_verified(&client_id);
    let auth_url = oauth_auth_url(&client_id, &redirect_uri, "openid", "");
    assert!(
        lands_on_the_consent_form(&user.client, &auth_url).await,
        "an org-vouched skip_consent client must still show the consent form"
    );

    // The operator-reviewed case is what skip_consent is for.
    mark_client_verified(&client_id);
    assert!(
        !lands_on_the_consent_form(&user.client, &auth_url).await,
        "an operator-reviewed skip_consent client should auto-grant"
    );

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    user.cleanup().await;
}

// --- RFC 8707 consent audience (finding 5) --------------------------------

/// An auto-granted registry resource is written onto the client like an
/// approved one, so the refresh grant keeps it (Hydra refuses a refresh whose
/// granted audience is not on the client).
#[tokio::test]
async fn an_auto_granted_registry_resource_is_written_onto_the_client() {
    assert!(portal_reachable().await);

    let resource = "https://registry-only.example.com/mcp";
    seed_registry_resource(resource);
    set_registry_resource_enabled(resource, true);

    let user = register_test_user("consent-aud-auto").await;
    let (client_id, client_secret, redirect_uri) =
        oauth_create_test_client(&["openid", "offline"]).await;
    mark_client_verified(&client_id);
    oauth_set_client_skip_consent(&client_id, true).await;
    assert!(
        oauth_client_audience(&client_id).await.is_empty(),
        "fixture precondition: the client starts with no registered audience"
    );

    let auth_url = oauth_auth_url(
        &client_id,
        &redirect_uri,
        "openid offline",
        &format!("&resource={}", form_urlencode(resource)),
    );
    let callback = authorize_chase_callback(&user.manual_client, &auth_url)
        .await
        .expect("fixture precondition: the client should auto-grant to its callback");
    let code = extract_query_param(&callback, "code").expect("authorization code on callback URL");

    if !is_native_oauth() {
        assert_eq!(
            oauth_client_audience(&client_id).await,
            vec![resource.to_string()],
            "an auto-granted audience must be registered, or the refresh grant fails"
        );
    }

    let tokens = exchange_code_for_tokens(&client_id, &client_secret, &redirect_uri, &code).await;
    let refresh_token = tokens["refresh_token"].as_str().expect("refresh_token");
    let refreshed = refresh_tokens(&client_id, &client_secret, refresh_token)
        .await
        .expect("the refresh grant must succeed for an auto-granted audience");
    let access_token = refreshed["access_token"].as_str().expect("access_token");
    let introspected = oauth_introspect(access_token).await;
    let aud = introspected["aud"].as_array().cloned().unwrap_or_default();
    assert!(
        aud.iter().any(|a| a.as_str() == Some(resource)),
        "the refreshed token must keep the auto-granted audience; got {introspected}"
    );

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    delete_registry_resource(resource);
    user.cleanup().await;
}

/// Consents to `auth_url` with "remember my decision" ticked.
async fn approve_and_remember(user: &RegisteredUser, auth_url: &str) {
    let (challenge, csrf, _) = drive_to_consent(&user.client, auth_url).await;
    consent_accept_chase_code(&user.manual_client, &csrf, &challenge, &["openid"], true)
        .await
        .expect("authorization code");
}

/// Whether `auth_url` ends at the client with a code and no page on the way.
async fn is_silent(user: &RegisteredUser, auth_url: &str) -> bool {
    authorize_chase_callback(&user.manual_client, auth_url)
        .await
        .is_some_and(|cb| extract_query_param(&cb, "code").is_some())
}

/// A remembered consent covers the audiences its own user approved: another user's approval of a
/// resource, which Hydra keeps on the client, doesn't count.
#[tokio::test]
async fn a_remembered_consent_covers_only_the_audiences_this_user_approved() {
    assert!(portal_reachable().await);

    let resource = "https://per-user-approval.example.com/mcp";
    seed_registry_resource(resource);
    set_registry_resource_enabled(resource, true);

    let alice = register_test_user("consent-aud-a").await;
    let bob = register_test_user("consent-aud-b").await;
    let (client_id, _secret, redirect_uri) = oauth_create_test_client(&["openid"]).await;
    mark_client_verified(&client_id);
    let plain = oauth_auth_url(&client_id, &redirect_uri, "openid", "");
    let with_resource = format!("{plain}&resource={}", form_urlencode(resource));

    approve_and_remember(&alice, &with_resource).await;
    if !is_native_oauth() {
        assert_eq!(oauth_client_audience(&client_id).await, [resource]);
    }
    assert!(is_silent(&alice, &with_resource).await);
    assert!(is_silent(&alice, &format!("{with_resource}%2F")).await);

    approve_and_remember(&bob, &plain).await;
    assert!(is_silent(&bob, &plain).await);
    let silent = format!("{with_resource}&prompt=none");
    crate::sso_spec::assert_rp_error(
        authorize_chase_callback(&bob.manual_client, &silent).await,
        "consent_required",
    );
    // Allowed once without the tick, so the next request asks again.
    let (challenge, csrf, body) = drive_to_consent(&bob.client, &with_resource).await;
    assert!(body.contains(resource), "the page names the audience");
    consent_accept_chase_code(&bob.manual_client, &csrf, &challenge, &["openid"], false)
        .await
        .expect("authorization code");
    approve_and_remember(&bob, &with_resource).await;
    assert!(is_silent(&bob, &with_resource).await);
    assert!(is_silent(&bob, &silent).await);

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    delete_registry_resource(resource);
    alice.cleanup().await;
    bob.cleanup().await;
}

/// Consent grants a disabled resource to nobody, so asking for one keeps a remembered consent.
#[tokio::test]
async fn a_disabled_resource_keeps_a_remembered_consent_silent() {
    assert!(portal_reachable().await);

    let resource = "https://disabled-resource.example.com/mcp";
    seed_registry_resource(resource);
    set_registry_resource_enabled(resource, false);

    let user = register_test_user("consent-aud-off").await;
    let (client_id, _secret, redirect_uri) = oauth_create_test_client(&["openid"]).await;
    mark_client_verified(&client_id);
    let auth_url = oauth_auth_url(
        &client_id,
        &redirect_uri,
        "openid",
        &format!("&resource={}", form_urlencode(resource)),
    );
    approve_and_remember(&user, &auth_url).await;
    assert!(is_silent(&user, &auth_url).await);
    assert!(is_silent(&user, &format!("{auth_url}&prompt=none")).await);

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    delete_registry_resource(resource);
    user.cleanup().await;
}

/// An audience the operator wrote on the client, with no registry row, needs no approval of its
/// own on top of a remembered consent.
#[cfg(feature = "oauth-ory")]
#[tokio::test]
async fn an_operator_written_audience_stays_silent_on_a_remembered_consent() {
    assert!(portal_reachable().await);

    let audience = "operator-written.example.com";
    let user = register_test_user("consent-aud-op").await;
    let (client_id, _secret, redirect_uri) =
        oauth_create_test_client_with_audience(&["openid"], &[audience]).await;
    mark_client_verified(&client_id);
    let plain = oauth_auth_url(&client_id, &redirect_uri, "openid", "");
    approve_and_remember(&user, &plain).await;
    assert!(is_silent(&user, &format!("{plain}&audience={audience}")).await);

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    user.cleanup().await;
}

/// An approved registry resource is registered on the client, or a refresh
/// grant fails; `cimd::cimd_golden_path_end_to_end` depends on the same.
#[tokio::test]
async fn an_approved_registry_resource_is_registered_for_the_refresh_grant() {
    assert!(portal_reachable().await);

    let resource = "https://approved-resource.example.com/mcp";
    seed_registry_resource(resource);
    set_registry_resource_enabled(resource, true);

    let user = register_test_user("consent-aud-approve").await;
    let (client_id, client_secret, redirect_uri) =
        oauth_create_test_client(&["openid", "offline"]).await;
    mark_client_verified(&client_id);

    let auth_url = oauth_auth_url(
        &client_id,
        &redirect_uri,
        "openid offline",
        &format!("&resource={}", form_urlencode(resource)),
    );
    let (consent_challenge, csrf, _body) = drive_to_consent(&user.client, &auth_url).await;
    let code = consent_accept_chase_code(
        &user.manual_client,
        &csrf,
        &consent_challenge,
        &["openid", "offline"],
        false,
    )
    .await
    .expect("authorization code on callback URL");

    let tokens = exchange_code_for_tokens(&client_id, &client_secret, &redirect_uri, &code).await;
    let access_token = tokens["access_token"].as_str().expect("access_token");
    let introspected = oauth_introspect(access_token).await;
    let aud: Vec<String> = introspected["aud"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    assert!(
        aud.iter().any(|a| a == resource),
        "an approved registry resource must be granted on the token; got {introspected}"
    );
    if is_native_oauth() {
        // Native keeps the granted audience on the grant, not on the client record.
        let refresh_token = tokens["refresh_token"].as_str().expect("refresh_token");
        let refreshed = refresh_tokens(&client_id, &client_secret, refresh_token)
            .await
            .expect("the refresh grant must succeed for an approved audience");
        let access_token = refreshed["access_token"].as_str().expect("access_token");
        let introspected = oauth_introspect(access_token).await;
        let aud = introspected["aud"].as_array().cloned().unwrap_or_default();
        assert!(
            aud.iter().any(|a| a.as_str() == Some(resource)),
            "the refreshed token must keep the approved audience; got {introspected}"
        );
    } else {
        assert_eq!(
            oauth_client_audience(&client_id).await,
            vec![resource.to_string()],
            "an approved audience must be registered, or the refresh grant fails"
        );
    }

    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    delete_registry_resource(resource);
    user.cleanup().await;
}

/// Run one confidential auth-code flow for `resource` and return the tokens.
pub(crate) async fn registry_claims_flow(
    user: &RegisteredUser,
    resource: &str,
) -> (serde_json::Value, String, String) {
    let (client_id, client_secret, redirect_uri) =
        oauth_create_test_client(&["openid", "offline"]).await;
    mark_client_verified(&client_id);
    let auth_url = oauth_auth_url(
        &client_id,
        &redirect_uri,
        "openid offline",
        &format!("&resource={}", form_urlencode(resource)),
    );
    let (consent_challenge, csrf, _body) = drive_to_consent(&user.client, &auth_url).await;
    let code = consent_accept_chase_code(
        &user.manual_client,
        &csrf,
        &consent_challenge,
        &["openid", "offline"],
        false,
    )
    .await
    .expect("authorization code on callback URL");
    let tokens = exchange_code_for_tokens(&client_id, &client_secret, &redirect_uri, &code).await;
    (tokens, client_id, client_secret)
}

/// A registry row's access-token claims reach tokens for that resource only,
/// at the top level (the playground's Hydra lists `forgejo_aud` in
/// `allowed_top_level_claims`), and survive the refresh grant. Other
/// `metadata_admin` keys, other resources and disabled rows contribute nothing.
#[tokio::test]
async fn registry_access_token_claims_follow_the_granted_resource() {
    assert!(portal_reachable().await);

    let with_claims = "https://claims-resource.example.com/mcp";
    let without_claims = "https://no-claims-resource.example.com/mcp";
    for r in [with_claims, without_claims] {
        delete_registry_resource(r);
        seed_registry_resource(r);
    }
    set_registry_resource_claims(with_claims, "forgejo_aud");

    let user = register_test_user("registry-claims").await;
    kratos_set_metadata_admin(
        &user.identity_id,
        serde_json::json!({"forgejo_aud": "u:7:integration", "note": "operator only"}),
    )
    .await;

    // Granted resource with claims: top level and under ext, nothing else copied.
    let (tokens, client_id, client_secret) = registry_claims_flow(&user, with_claims).await;
    let claims = decode_jwt_claims(tokens["access_token"].as_str().expect("access_token"));
    assert_eq!(
        claims["forgejo_aud"], "u:7:integration",
        "top-level claim; got {claims}"
    );
    assert_eq!(
        claims["ext"]["forgejo_aud"], "u:7:integration",
        "ext claim; got {claims}"
    );
    assert!(claims.get("note").is_none() && claims["ext"].get("note").is_none());
    assert!(
        claims["aud"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == with_claims)),
        "aud must carry the resource; got {claims}"
    );
    let id_claims = decode_jwt_claims(tokens["id_token"].as_str().expect("id_token"));
    assert!(
        id_claims.get("forgejo_aud").is_none(),
        "never in the id_token; got {id_claims}"
    );

    let refreshed = refresh_tokens(
        &client_id,
        &client_secret,
        tokens["refresh_token"].as_str().expect("refresh_token"),
    )
    .await
    .expect("refresh grant");
    let claims = decode_jwt_claims(
        refreshed["access_token"]
            .as_str()
            .expect("refreshed access_token"),
    );
    assert_eq!(
        claims["forgejo_aud"], "u:7:integration",
        "refresh keeps the claim; got {claims}"
    );
    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);

    // Another resource: no claim anywhere.
    let (tokens, client_id, _) = registry_claims_flow(&user, without_claims).await;
    let claims = decode_jwt_claims(tokens["access_token"].as_str().expect("access_token"));
    assert!(
        claims.get("forgejo_aud").is_none() && claims["ext"].get("forgejo_aud").is_none(),
        "a resource without claims must not get them; got {claims}"
    );
    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);

    // Disabled row: the audience is dropped, and its claims with it.
    set_registry_resource_enabled(with_claims, false);
    let (tokens, client_id, _) = registry_claims_flow(&user, with_claims).await;
    let claims = decode_jwt_claims(tokens["access_token"].as_str().expect("access_token"));
    assert!(
        claims.get("forgejo_aud").is_none() && claims["ext"].get("forgejo_aud").is_none(),
        "a disabled row must not contribute claims; got {claims}"
    );
    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);
    set_registry_resource_enabled(with_claims, true);

    // No metadata on the identity: the flow still succeeds, without the claim.
    kratos_set_metadata_admin(&user.identity_id, serde_json::json!({})).await;
    let (tokens, client_id, _) = registry_claims_flow(&user, with_claims).await;
    let claims = decode_jwt_claims(tokens["access_token"].as_str().expect("access_token"));
    assert!(
        claims.get("forgejo_aud").is_none(),
        "no metadata, no claim; got {claims}"
    );
    oauth_delete_client(&client_id).await;
    delete_client_metadata(&client_id);

    for r in [with_claims, without_claims] {
        delete_registry_resource(r);
    }
    user.cleanup().await;
}
