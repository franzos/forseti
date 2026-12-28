use serde_json::json;

use super::*;
use crate::backend::OAuthBackend;
use crate::oauth_native::challenge::Resumed;
use crate::oauth_native::test_support::*;

/// A grant from a request whose consent the server reported as skipped.
async fn finish_skipped(
    o: &crate::oauth_native::NativeOAuth,
    client_id: &str,
    subject: &str,
) -> (String, String) {
    let s = start(o, client_id, "").await;
    let consent = to_consent(o, &s, subject, true).await;
    assert_eq!(
        o.get_consent_request(&consent).await.unwrap().skip,
        Some(true)
    );
    let r = accept_consent(o, &consent, &["openid", "email"], &[API], true)
        .await
        .unwrap();
    match resume(o, &s, &r).await.unwrap() {
        Resumed::Code { code, .. } => (s.id, code),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn lists_unskipped_grants_remembered_or_not_in_the_hydra_shape() {
    let o = backend().await;
    register(&o, "app").await;
    register(&o, "other").await;
    let (once, _) = finish(&o, "app", "alice", false).await;
    let (kept, _) = finish(&o, "app", "alice", true).await;
    let (skipped, _) = finish_skipped(&o, "app", "alice").await;
    let (second, _) = finish(&o, "other", "alice", true).await;
    finish(&o, "app", "bob", true).await;

    let listed = o.list_consent_sessions_by_subject("alice").await.unwrap();
    let ids: Vec<&str> = listed
        .iter()
        .map(|s| s.consent_request_id.as_deref().unwrap())
        .collect();
    assert_eq!(ids, [second.as_str(), kept.as_str(), once.as_str()]);
    assert!(!ids.contains(&skipped.as_str()));
    assert_eq!(listed[2].remember, Some(false));
    assert_eq!(listed[2].remember_for, Some(0));

    let s = &listed[1];
    assert_eq!(s.grant_scope, Some(strings(&["openid", "email"])));
    assert_eq!(s.grant_access_token_audience, Some(strings(&[API])));
    assert_eq!(s.remember, Some(true));
    let handled_at = s.handled_at.as_deref().unwrap();
    assert!(
        crate::oauth_native::parse_time(handled_at).is_ok(),
        "{handled_at}"
    );
    let req = s.consent_request.as_ref().unwrap();
    assert_eq!(req.consent_request_id.as_deref(), Some(kept.as_str()));
    assert_eq!(req.subject.as_deref(), Some("alice"));
    let sid = sid_of(&o.db, &kept).await;
    assert_eq!(req.login_session_id.as_deref(), Some(sid.as_str()));
    let client = req.client.as_ref().unwrap();
    assert_eq!(client.client_id.as_deref(), Some("app"));
    assert_eq!(client.client_name.as_deref(), Some("App app"));
    assert_eq!(
        client.metadata,
        Some(json!({"forseti": {"client_type": "web_app"}}))
    );
    assert_eq!(client.client_secret, None);

    let by_sid = o
        .list_consent_sessions_by_login_session("alice", &sid)
        .await
        .unwrap();
    let ids: Vec<_> = by_sid
        .iter()
        .filter_map(|s| s.consent_request_id.clone())
        .collect();
    assert_eq!(ids, std::slice::from_ref(&kept));
    assert!(
        o.list_consent_sessions_by_login_session("bob", &sid)
            .await
            .unwrap()
            .is_empty()
    );
    let once_sid = sid_of(&o.db, &once).await;
    let by_sid = o
        .list_consent_sessions_by_login_session("alice", &once_sid)
        .await
        .unwrap();
    let ids: Vec<_> = by_sid
        .iter()
        .filter_map(|s| s.consent_request_id.clone())
        .collect();
    assert_eq!(ids, std::slice::from_ref(&once));
    assert_eq!(by_sid[0].remember, Some(false));
}

#[tokio::test]
async fn a_one_off_grant_is_notified_on_deletion_and_revocable_per_client() {
    let o = backend().await;
    let mut notified = client("notified");
    notified.metadata = Some(json!({"forseti": {
        "client_type": "web_app",
        "account_deletion_url": "https://app.example/deleted",
    }}));
    o.create_client(notified).await.unwrap();
    finish(&o, "notified", "alice", false).await;

    let targets = crate::identity::delete::notified_clients(&o.db, &o, "alice")
        .await
        .unwrap();
    let ids: Vec<&str> = targets.iter().map(|t| t.client_id.as_str()).collect();
    assert_eq!(ids, ["notified"]);

    o.revoke_consent_sessions_for_client("alice", "notified")
        .await
        .unwrap();
    assert!(
        o.list_consent_sessions_by_subject("alice")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(grant_count(&o.db, "alice").await, 0);
}

#[tokio::test]
async fn consent_skip_needs_a_covering_remembered_unskipped_grant() {
    let o = backend().await;
    let app = register(&o, "app").await;
    let skip = |scope: &[&str], audience: &[&str], prompt_consent: bool| {
        let (o, app) = (o.clone(), app.clone());
        let (scope, audience) = (strings(scope), strings(audience));
        async move {
            consent_skip(
                &o.db,
                "alice",
                &app,
                REDIRECT,
                &scope,
                &audience,
                &ClaimsRequest::default(),
                prompt_consent,
            )
            .await
            .unwrap()
        }
    };

    assert!(!skip(&["openid"], &[], false).await);
    finish(&o, "app", "alice", false).await;
    assert!(!skip(&["openid"], &[], false).await, "not remembered");

    finish(&o, "app", "alice", true).await;
    assert!(skip(&["openid"], &[], false).await);
    assert!(skip(&["openid", "email"], &[API], false).await);
    assert!(
        skip(&["openid"], &["https://api.example/"], false).await,
        "the granted resource with a trailing slash"
    );
    assert!(
        !skip(&["openid", "email"], &[API], true).await,
        "prompt=consent"
    );
    assert!(
        !skip(&["openid", "profile"], &[], false).await,
        "scope not covered"
    );
    assert!(
        !skip(&["openid"], &["https://other.example"], false).await,
        "audience not covered"
    );
    assert!(
        !consent_skip(
            &o.db,
            "bob",
            &app,
            REDIRECT,
            &strings(&["openid"]),
            &[],
            &ClaimsRequest::default(),
            false
        )
        .await
        .unwrap()
    );

    let mut public = app.clone();
    public.token_endpoint_auth_method = Some(AUTH_NONE.to_string());
    for (uri, want) in [
        ("myapp:/cb", false),
        ("http://app.example/cb", false),
        ("http://127.0.0.1:5000/cb", true),
        ("https://app.example/cb", true),
    ] {
        let got = consent_skip(
            &o.db,
            "alice",
            &public,
            uri,
            &strings(&["openid"]),
            &[],
            &ClaimsRequest::default(),
            false,
        )
        .await
        .unwrap();
        assert_eq!(got, want, "{uri}");
    }
}

#[tokio::test]
async fn a_skipped_grant_never_makes_the_next_consent_skip() {
    let o = backend().await;
    let app = register(&o, "app").await;
    finish(&o, "app", "alice", true).await;
    finish_skipped(&o, "app", "alice").await;
    // Revoking the remembered grant leaves only the skipped one.
    let remembered = o.list_consent_sessions_by_subject("alice").await.unwrap();
    for s in remembered {
        o.revoke_consent_sessions_by_request_id(s.consent_request_id.as_deref().unwrap())
            .await
            .unwrap();
    }
    assert_eq!(grant_count(&o.db, "alice").await, 1);
    let got = consent_skip(
        &o.db,
        "alice",
        &app,
        REDIRECT,
        &strings(&["openid"]),
        &[],
        &ClaimsRequest::default(),
        false,
    )
    .await
    .unwrap();
    assert!(!got);
}

#[tokio::test]
async fn an_auto_grant_is_listed_but_no_basis_for_consent_skip() {
    let o = backend().await;
    register(&o, "app").await;
    let id = finish_auto(&o, "app", "alice").await;
    assert_eq!(grant_flags(&o.db, &id).await.2, 1);
    for on in [true, false] {
        set_skip_consent(&o, "app", on).await;
        let app = clients::get(&o.db, "app").await.unwrap().unwrap();
        let skip = consent_skip(
            &o.db,
            "alice",
            &app,
            REDIRECT,
            &strings(&["openid"]),
            &[],
            &ClaimsRequest::default(),
            false,
        )
        .await
        .unwrap();
        assert!(!skip, "skip_consent {on}");
    }

    let by_subject = o.list_consent_sessions_by_subject("alice").await.unwrap();
    assert_eq!(by_subject.len(), 1);
    assert_eq!(
        by_subject[0].consent_request_id.as_deref(),
        Some(id.as_str())
    );
    assert_eq!(by_subject[0].remember, Some(false));
    let sid = sid_of(&o.db, &id).await;
    let by_sid = o
        .list_consent_sessions_by_login_session("alice", &sid)
        .await
        .unwrap();
    assert_eq!(by_sid.len(), 1);
    o.revoke_consent_sessions_for_subject("alice")
        .await
        .unwrap();
    assert_eq!(grant_count(&o.db, "alice").await, 0);
}

#[tokio::test]
async fn every_revoke_deletes_all_grants_of_its_key_and_their_codes() {
    let o = backend().await;
    register(&o, "app").await;
    register(&o, "other").await;
    let mut codes = Vec::new();
    for (client, subject, remember) in [
        ("app", "alice", true),
        ("app", "alice", false),
        ("other", "alice", true),
        ("app", "bob", true),
    ] {
        codes.push(finish(&o, client, subject, remember).await);
    }
    codes.push(finish_skipped(&o, "app", "alice").await);
    assert_eq!(code_count(&o.db).await, 5);

    o.revoke_consent_sessions_by_request_id(&codes[2].0)
        .await
        .unwrap();
    assert!(code_row(&o.db, &codes[2].1).await.is_none());
    assert_eq!(grant_count(&o.db, "alice").await, 3);
    o.revoke_consent_sessions_by_request_id("unknown")
        .await
        .unwrap();

    o.revoke_consent_sessions_for_client("alice", "app")
        .await
        .unwrap();
    assert_eq!(grant_count(&o.db, "alice").await, 0);
    for i in [0, 1, 4] {
        assert!(code_row(&o.db, &codes[i].1).await.is_none(), "{i}");
    }
    assert!(code_row(&o.db, &codes[3].1).await.is_some());

    finish(&o, "other", "bob", false).await;
    o.revoke_consent_sessions_for_subject("bob").await.unwrap();
    assert_eq!(grant_count(&o.db, "bob").await, 0);
    assert_eq!(code_count(&o.db).await, 0);
}

#[tokio::test]
async fn deleting_a_client_removes_its_requests_grants_and_codes() {
    let o = backend().await;
    register(&o, "app").await;
    register(&o, "other").await;
    finish(&o, "app", "alice", true).await;
    finish(&o, "app", "alice", false).await;
    start(&o, "app", "").await;
    let (_, kept) = finish(&o, "other", "alice", true).await;
    assert_eq!(flow_count(&o.db, "app").await, 3);

    o.delete_client("app").await.unwrap();
    assert_eq!(flow_count(&o.db, "app").await, 0);
    assert_eq!(grant_count(&o.db, "alice").await, 1);
    assert_eq!(code_count(&o.db).await, 1);
    assert!(code_row(&o.db, &kept).await.is_some());
}

#[tokio::test]
async fn a_grant_revoked_before_the_code_is_issued_ends_the_request() {
    let o = backend().await;
    register(&o, "app").await;
    let s = start(&o, "app", "").await;
    let consent = to_consent(&o, &s, "alice", true).await;
    let r = accept_consent(&o, &consent, &["openid"], &[], true)
        .await
        .unwrap();
    o.revoke_consent_sessions_for_subject("alice")
        .await
        .unwrap();
    match resume(&o, &s, &r).await.unwrap() {
        Resumed::Error { error, .. } => assert_eq!(error, "access_denied"),
        other => panic!("{other:?}"),
    }
    assert_eq!(code_count(&o.db).await, 0);
    assert_eq!(flow_state(&o.db, &s.id).await.0, "done");
}

#[tokio::test]
async fn requested_resources_must_be_in_the_remembered_audience_to_skip() {
    let o = backend().await;
    register(&o, "app").await;
    let s = start(&o, "app", "").await;
    let consent = to_consent(&o, &s, "alice", true).await;
    let r = accept_consent(&o, &consent, &["openid", "email"], &[], true)
        .await
        .unwrap();
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Code { .. }
    ));

    let skip_for = |extra: String| {
        let o = o.clone();
        async move {
            let s = start(&o, "app", &extra).await;
            let consent = to_consent(&o, &s, "alice", true).await;
            o.get_consent_request(&consent).await.unwrap().skip
        }
    };
    let other = format!(
        "&resource={}",
        crate::web::urlencode("https://other-api.example")
    );
    let api = format!("&resource={}", crate::web::urlencode(API));
    enroll(&o.db, API).await;
    enroll(&o.db, "https://other-api.example").await;
    assert_eq!(skip_for(String::new()).await, Some(true));
    assert_eq!(skip_for(other.clone()).await, Some(false));
    assert_eq!(skip_for(api.clone()).await, Some(false));

    // `prompt=consent` keeps this grant from being recorded as a skipped one.
    let s = start(&o, "app", "&prompt=consent").await;
    let consent = to_consent(&o, &s, "alice", true).await;
    let r = accept_consent(&o, &consent, &["openid", "email"], &[API], true)
        .await
        .unwrap();
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Code { .. }
    ));
    assert_eq!(skip_for(api.clone()).await, Some(true));
    assert_eq!(skip_for(format!("{api}{other}")).await, Some(false));
}

#[tokio::test]
async fn an_audience_consent_never_grants_does_not_stop_the_skip() {
    use crate::oauth_client_metadata::{insert_form_created, source};
    let o = backend().await;
    let row = enroll(&o.db, API).await;
    for (id, source) in [("ops", source::ADMIN), ("team", source::ORG)] {
        register(&o, id).await;
        insert_form_created(&o.db, id, "a@x.test", "default", None, source, Utc::now())
            .await
            .unwrap();
        code_with(&o, id, "alice", &["openid", "email"], &[], "").await;
    }
    let api = crate::web::urlencode(API);
    // Whether each spelling of the request skips, for `client_id`.
    let skips = async |client_id: &str| {
        let mut out = Vec::new();
        for extra in ["&audience=", "&resource="] {
            let s = start(&o, client_id, &format!("{extra}{api}")).await;
            let consent = to_consent(&o, &s, "alice", true).await;
            out.push(o.get_consent_request(&consent).await.unwrap().skip == Some(true));
        }
        out
    };
    assert_eq!(skips("ops").await, [false, false], "enabled");
    assert_eq!(skips("team").await, [false, false], "enabled");
    crate::resource_registry::set_enabled(&o.db, row, false)
        .await
        .unwrap();
    assert_eq!(skips("team").await, [true, true], "nobody can grant it");
    assert_eq!(skips("ops").await, [false, false], "the operator wrote it");

    let scope = ["openid", "email"];
    code_with(&o, "ops", "alice", &scope, &[API], "&prompt=consent").await;
    assert_eq!(skips("ops").await, [true, true], "approved");
}

/// Whether a request by `subject` with `extra` on the query reports consent `skip`.
async fn skip_with(o: &crate::oauth_native::NativeOAuth, subject: &str, extra: &str) -> bool {
    let raw = format!(
        "client_id=app&redirect_uri={}&response_type=code&state=xyz{extra}",
        crate::web::urlencode(REDIRECT),
    );
    let s = start_raw(o, &raw, None).await;
    let consent = to_consent(o, &s, subject, true).await;
    o.get_consent_request(&consent).await.unwrap().skip == Some(true)
}

fn claims(scope: &str, claims: &str) -> String {
    format!("&scope={scope}&claims={}", crate::web::urlencode(claims))
}

async fn plant_granted_claims(db: &DbPool, grant_id: &str, names: &str) {
    let (id, names) = (grant_id.to_string(), names.to_string());
    let r: Result<usize> = async {
        Ok(db_interact!(db, |c| {
            diesel::update(oauth_consent_grants::table.find(id))
                .set(oauth_consent_grants::granted_claims.eq(names))
                .execute(c)
        })?)
    }
    .await;
    assert_eq!(r.unwrap(), 1);
}

#[tokio::test]
async fn consent_skip_needs_claims_covered_by_scope_or_granted_names() {
    let o = backend().await;
    register(&o, "app").await;
    code_with(&o, "app", "alice", &["openid", "profile"], &[], "").await;
    assert!(skip_with(&o, "alice", "&scope=openid").await);
    for covered in [
        r#"{"userinfo":{"name":null}}"#,
        r#"{"id_token":{"name":{"essential":true}}}"#,
        r#"{"id_token":{"sub":null,"acr":{"values":["aal1"]}}}"#,
    ] {
        assert!(
            skip_with(&o, "alice", &claims("openid", covered)).await,
            "{covered}"
        );
    }
    let email = claims("openid", r#"{"userinfo":{"email":null}}"#);
    assert!(!skip_with(&o, "alice", &email).await);

    // A granted name with no stored value (the identity lacks it) still covers.
    let (grant, _) = code_with(&o, "app", "bob", &["openid"], &[], "").await;
    plant_granted_claims(&o.db, &grant, r#"{"id_token":[],"userinfo":["picture"]}"#).await;
    for target in ["userinfo", "id_token"] {
        let picture = claims("openid", &format!(r#"{{"{target}":{{"picture":null}}}}"#));
        assert!(skip_with(&o, "bob", &picture).await, "{target}");
    }
}

#[tokio::test]
async fn a_grant_with_other_names_does_not_cover() {
    let o = backend().await;
    register(&o, "app").await;
    let (grant, _) = code_with(&o, "app", "alice", &["openid"], &[], "").await;
    plant_granted_claims(&o.db, &grant, r#"{"id_token":["picture"],"userinfo":[]}"#).await;
    for uncovered in [
        r#"{"userinfo":{"name":null}}"#,
        r#"{"id_token":{"email":null}}"#,
        r#"{"userinfo":{"picture":null,"name":null}}"#,
    ] {
        assert!(
            !skip_with(&o, "alice", &claims("openid", uncovered)).await,
            "{uncovered}"
        );
    }
    let none = format!(
        "{}&prompt=none",
        claims("openid", r#"{"userinfo":{"name":null}}"#)
    );
    assert!(!skip_with(&o, "alice", &none).await, "prompt=none");

    // A grant stored before claims were recorded holds `{}`.
    let (grant, _) = code_with(&o, "app", "bob", &["openid", "email"], &[], "").await;
    plant_granted_claims(&o.db, &grant, "{}").await;
    let email = claims("openid", r#"{"userinfo":{"email":null}}"#);
    assert!(skip_with(&o, "bob", &email).await);
    let name = claims("openid", r#"{"userinfo":{"name":null}}"#);
    assert!(!skip_with(&o, "bob", &name).await);
}

#[tokio::test]
async fn listed_grants_carry_their_granted_claim_names() {
    let o = backend().await;
    register(&o, "app").await;
    let (old, _) = code_with(&o, "app", "alice", &["openid"], &[], "").await;
    plant_granted_claims(&o.db, &old, "{}").await;
    let (named, _) = code_with(&o, "app", "bob", &["openid"], &[], "").await;
    plant_granted_claims(&o.db, &named, r#"{"id_token":["name"],"userinfo":[]}"#).await;
    let names = async |subject: &str, id: &str| {
        let listed = list_by_subject(&o.db, subject).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].consent_request_id.as_deref(), Some(id));
        listed[0].granted_claims.clone()
    };
    assert_eq!(names("alice", &old).await, ClaimNames::default());
    assert_eq!(
        names("bob", &named).await,
        ClaimNames {
            id_token: vec!["name".to_string()],
            userinfo: vec![],
        }
    );
}
