use std::sync::Arc;

use serde_json::json;

use super::*;
use crate::backend::OAuthBackend;
use crate::backend::oauth::{
    ChallengeExpired, ChallengeGone, ConsentRequest, LoginRequest, OAuthClient,
};
use crate::oauth_native::challenge;
use crate::oauth_native::test_support::*;
use crate::oauth_native::test_support::{accept_consent, accept_login, resume, to_consent};

const FIXTURE_CLIENT: &str = include_str!("../../ory/fixtures/hydra/client.json");
const FIXTURE_LOGIN: &str = include_str!("../../ory/fixtures/hydra/login_request.json");
const FIXTURE_CONSENT: &str = include_str!("../../ory/fixtures/hydra/consent_request.json");

fn query_of(url: &str) -> String {
    url::Url::parse(url).unwrap().query().unwrap().to_string()
}

/// The Hydra fixtures' authorization request, replayed against the native server.
#[tokio::test]
async fn login_and_consent_requests_carry_what_the_hydra_fixtures_carry() {
    let o = backend().await;
    let fixture_client: OAuthClient = serde_json::from_str(FIXTURE_CLIENT).unwrap();
    // The fixture's backchannel_logout_uri is on 127.0.0.1.
    crate::oauth_native::clients::create(&o.db, &o.hash_permits, fixture_client, true)
        .await
        .unwrap();
    let hydra_login: LoginRequest = serde_json::from_str(FIXTURE_LOGIN).unwrap();
    let raw = query_of(&hydra_login.request_url);
    let s = start_raw(&o, &raw, None).await;

    let native = o.get_login_request(&s.challenge).await.unwrap();
    assert_eq!(
        native.request_url,
        format!("{}/oauth2/authorize?{raw}", o.issuer)
    );
    assert_eq!(native.requested_scope, hydra_login.requested_scope);
    assert_eq!(native.oidc_context, hydra_login.oidc_context);
    assert_eq!(native.skip, hydra_login.skip);
    assert_eq!(native.subject, hydra_login.subject);
    assert_eq!(native.client.client_id, hydra_login.client.client_id);
    assert_eq!(native.client.metadata, hydra_login.client.metadata);
    assert_eq!(
        native.client.redirect_uris,
        hydra_login.client.redirect_uris
    );
    let sid = native.session_id.clone().unwrap();
    assert!(uuid::Uuid::parse_str(&sid).is_ok(), "{sid}");

    let hydra_consent: ConsentRequest = serde_json::from_str(FIXTURE_CONSENT).unwrap();
    let consent = to_consent(&o, &s, "fixture-subject-1", true).await;
    let native = o.get_consent_request(&consent).await.unwrap();
    assert_eq!(
        native.request_url,
        Some(format!("{}/oauth2/authorize?{raw}", o.issuer))
    );
    assert_eq!(native.requested_scope, hydra_consent.requested_scope);
    assert_eq!(
        native.requested_access_token_audience,
        hydra_consent.requested_access_token_audience
    );
    assert_eq!(native.oidc_context, hydra_consent.oidc_context);
    assert_eq!(native.skip, hydra_consent.skip);
    assert_eq!(native.subject, hydra_consent.subject);
    assert_eq!(native.consent_request_id.as_deref(), Some(s.id.as_str()));
    assert_eq!(native.login_session_id, Some(sid));
    let client = native.client.unwrap();
    let hydra_client = hydra_consent.client.unwrap();
    assert_eq!(client.client_id, hydra_client.client_id);
    assert_eq!(client.skip_consent, hydra_client.skip_consent);
    assert_eq!(client.metadata, hydra_client.metadata);
}

#[tokio::test]
async fn login_accept_answers_with_a_resume_url_and_every_replay_is_refused() {
    let o = backend().await;
    register(&o, "app").await;
    let s = start(&o, "app", "").await;
    let r = accept_login(&o, &s, "alice", true).await.unwrap();
    assert!(
        r.redirect_to.starts_with(&format!(
            "{}/oauth2/auth/resume/{}?verifier=",
            o.issuer, s.id
        )),
        "{}",
        r.redirect_to
    );
    let after = flow_state(&o.db, &s.id).await;
    assert_eq!(after.0, "login_accepted");

    let used = Some(ChallengeError::Used);
    assert_eq!(
        refusal(&accept_login(&o, &s, "alice", true).await.unwrap_err()),
        used
    );
    assert_eq!(
        refusal(&accept_login(&o, &s, "bob", true).await.unwrap_err()),
        used
    );
    let rejected = o
        .reject_login_request(&s.challenge, "access_denied", "x")
        .await;
    assert_eq!(refusal(&rejected.unwrap_err()), used);
    let e = o.get_login_request(&s.challenge).await.unwrap_err();
    assert!(e.downcast_ref::<ChallengeGone>().is_some(), "{e}");
    assert_eq!(flow_state(&o.db, &s.id).await, after);
    assert_eq!(
        refusal(&o.get_login_request("unknown").await.unwrap_err()),
        Some(ChallengeError::Unknown)
    );
}

#[tokio::test]
async fn accept_after_reject_is_refused() {
    let o = backend().await;
    register(&o, "app").await;
    let s = start(&o, "app", "").await;
    o.reject_login_request(&s.challenge, "login_required", "The user is not signed in.")
        .await
        .unwrap();
    let after = flow_state(&o.db, &s.id).await;
    assert_eq!(after.0, "rejected");
    let e = accept_login(&o, &s, "alice", true).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Used));
    let e = o
        .reject_login_request(&s.challenge, "x", "y")
        .await
        .unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Used));
    assert_eq!(flow_state(&o.db, &s.id).await, after);
}

#[tokio::test]
async fn an_expired_request_reads_as_expired_and_takes_no_transition() {
    let o = backend().await;
    register(&o, "app").await;
    let s = start(&o, "app", "").await;
    expire_flow(&o.db, &s.id).await;
    let assert_expired = |e: anyhow::Error| assert!(e.is::<ChallengeExpired>(), "{e}");
    assert_expired(o.get_login_request(&s.challenge).await.unwrap_err());
    assert_expired(accept_login(&o, &s, "alice", true).await.unwrap_err());
    let e = o
        .reject_login_request(&s.challenge, "x", "y")
        .await
        .unwrap_err();
    assert_expired(e);
    assert_eq!(flow_state(&o.db, &s.id).await.0, "login");

    let s = start(&o, "app", "").await;
    let consent = to_consent(&o, &s, "alice", true).await;
    expire_flow(&o.db, &s.id).await;
    assert_expired(o.get_consent_request(&consent).await.unwrap_err());
    let e = accept_consent(&o, &consent, &["openid"], &[], true)
        .await
        .unwrap_err();
    assert_expired(e);
    assert_eq!(flow_state(&o.db, &s.id).await.0, "consent");
}

#[tokio::test]
async fn consent_transitions_refuse_replays_and_early_calls() {
    let o = backend().await;
    register(&o, "app").await;
    let s = start(&o, "app", "").await;
    // Before the login is accepted there is no consent challenge; the login one is not one.
    let e = accept_consent(&o, &s.challenge, &["openid"], &[], true)
        .await
        .unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unknown));
    let r = accept_login(&o, &s, "alice", true).await.unwrap();
    let state = flow_state(&o.db, &s.id).await;
    let e = accept_consent(&o, &s.challenge, &["openid"], &[], true)
        .await
        .unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unknown));
    assert_eq!(flow_state(&o.db, &s.id).await, state);

    let consent = match resume(&o, &s, &r).await.unwrap() {
        Resumed::Consent { challenge, .. } => challenge,
        other => panic!("{other:?}"),
    };
    let accepted = accept_consent(&o, &consent, &["openid"], &[], true)
        .await
        .unwrap();
    let after = flow_state(&o.db, &s.id).await;
    assert_eq!(after.0, "consent_accepted");
    let used = Some(ChallengeError::Used);
    let e = accept_consent(&o, &consent, &["openid", "email"], &[], true)
        .await
        .unwrap_err();
    assert_eq!(refusal(&e), used);
    let e = o
        .reject_consent_request(&consent, "access_denied", "x")
        .await
        .unwrap_err();
    assert_eq!(refusal(&e), used);
    let e = o.get_consent_request(&consent).await.unwrap_err();
    assert!(e.downcast_ref::<ChallengeGone>().is_some(), "{e}");
    assert_eq!(flow_state(&o.db, &s.id).await, after);
    assert_eq!(grant_count(&o.db, "alice").await, 1);
    assert!(matches!(
        resume(&o, &s, &accepted).await.unwrap(),
        Resumed::Code { .. }
    ));
}

#[tokio::test]
async fn a_verifier_is_consumed_once_and_only_by_the_bound_browser() {
    let o = backend().await;
    register(&o, "app").await;
    let s = start(&o, "app", "").await;
    let r = accept_login(&o, &s, "alice", true).await.unwrap();
    let verifier = verifier_of(&r);
    let before = flow_state(&o.db, &s.id).await;

    let mut asked = None;
    let e = challenge::resume(&o.db, &s.id, &verifier, |id| {
        asked = Some(id.to_string());
        false
    })
    .await
    .unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unbound));
    assert_eq!(asked.as_deref(), Some(s.id.as_str()));
    assert_eq!(flow_state(&o.db, &s.id).await, before);

    // A path naming another request is refused even when its binding is present.
    let other = start(&o, "app", "").await;
    let e = challenge::resume(&o.db, &other.id, &verifier, |_| true)
        .await
        .unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unbound));
    assert_eq!(flow_state(&o.db, &s.id).await, before);
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Consent { .. }
    ));
    let (state, verifier_hash, _) = flow_state(&o.db, &s.id).await;
    assert_eq!((state.as_str(), verifier_hash), ("consent", None));
    let e = resume(&o, &s, &r).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unknown));
    let e = challenge::resume(&o.db, &s.id, "never-issued", |_| true)
        .await
        .unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unknown));
}

async fn unbound(o: &NativeOAuth, s: &Started, r: &RedirectTo) -> anyhow::Result<Resumed> {
    challenge::resume(&o.db, &s.id, &verifier_of(r), |_| false).await
}

#[tokio::test]
async fn an_unbound_browser_gets_only_a_stored_rejection() {
    let o = backend().await;
    register(&o, "app").await;

    let s = start(&o, "app", "").await;
    let r = o
        .reject_login_request(&s.challenge, "login_required", "x")
        .await
        .unwrap();
    match unbound(&o, &s, &r).await.unwrap() {
        Resumed::Error {
            error, delivery, ..
        } => {
            assert_eq!(error, "login_required");
            assert_eq!(delivery.state.as_deref(), Some("xyz"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(flow_state(&o.db, &s.id).await.0, "done");
    let e = resume(&o, &s, &r).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unknown));
    assert_eq!(code_count(&o.db).await, 0);

    let s = start(&o, "app", "").await;
    let r = accept_login(&o, &s, "alice", true).await.unwrap();
    let e = unbound(&o, &s, &r).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unbound));
    assert_eq!(flow_state(&o.db, &s.id).await.0, "login_accepted");

    let s = start(&o, "app", "").await;
    let consent = to_consent(&o, &s, "alice", true).await;
    let r = accept_consent(&o, &consent, &["openid"], &[], true)
        .await
        .unwrap();
    let e = unbound(&o, &s, &r).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unbound));
    assert_eq!(flow_state(&o.db, &s.id).await.0, "consent_accepted");
    assert_eq!(code_count(&o.db).await, 0);
}

#[tokio::test]
async fn resuming_twice_after_consent_issues_one_code() {
    let o = backend().await;
    register(&o, "app").await;
    let s = start(&o, "app", "").await;
    let consent = to_consent(&o, &s, "alice", true).await;
    let r = accept_consent(&o, &consent, &["openid"], &[], true)
        .await
        .unwrap();
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Code { .. }
    ));
    let e = resume(&o, &s, &r).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unknown));
    assert_eq!(code_count(&o.db).await, 1);
    assert_eq!(flow_state(&o.db, &s.id).await.0, "done");
}

#[tokio::test]
async fn an_expired_verifier_is_refused() {
    let o = backend().await;
    register(&o, "app").await;
    let s = start(&o, "app", "").await;
    let r = accept_login(&o, &s, "alice", true).await.unwrap();
    expire_flow(&o.db, &s.id).await;
    let e = resume(&o, &s, &r).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unknown));
    assert_eq!(flow_state(&o.db, &s.id).await.0, "login_accepted");
}

#[tokio::test]
async fn a_remembered_login_accepts_only_its_own_subject() {
    let o = backend().await;
    register(&o, "app").await;
    let first = start(&o, "app", "").await;
    to_consent(&o, &first, "alice", true).await;
    let sid = sid_of(&o.db, &first.id).await;
    let session = sessions::find(&o.db, &sid).await.unwrap().unwrap();

    let s = start_raw(&o, &raw_query("app", ""), Some(&session)).await;
    let req = o.get_login_request(&s.challenge).await.unwrap();
    assert!(req.skip);
    assert_eq!(req.subject, "alice");
    assert_eq!(req.session_id.as_deref(), Some(sid.as_str()));
    let before = flow_state(&o.db, &s.id).await;
    for other in ["bob", ""] {
        let e = accept_login(&o, &s, other, true).await.unwrap_err();
        assert!(
            matches!(
                refusal(&e),
                Some(ChallengeError::SubjectMismatch | ChallengeError::EmptySubject)
            ),
            "{e}"
        );
        assert_eq!(flow_state(&o.db, &s.id).await, before);
    }
    accept_login(&o, &s, "alice", true).await.unwrap();
}

/// The OP session `alice` holds after one remembered login.
async fn alices_session(o: &NativeOAuth) -> sessions::LoginSession {
    let first = start(o, "app", "").await;
    to_consent(o, &first, "alice", true).await;
    let sid = sid_of(&o.db, &first.id).await;
    sessions::find(&o.db, &sid).await.unwrap().unwrap()
}

fn with_hint(hint: &str) -> String {
    raw_query(
        "app",
        &format!("&id_token_hint={}", crate::web::urlencode(hint)),
    )
}

#[tokio::test]
async fn subject_not_matching_the_hint_gets_login_required() {
    let o = backend().await;
    o.init().await.unwrap();
    register(&o, "app").await;
    let bobs = id_token(&o, "app", "bob", "sid-b", 3600);

    let s = start_raw(&o, &with_hint(&bobs), None).await;
    let r = accept_login(&o, &s, "alice", true).await.unwrap();
    match resume(&o, &s, &r).await.unwrap() {
        Resumed::Error {
            error, delivery, ..
        } => {
            assert_eq!(error, "login_required");
            assert_eq!(delivery.redirect_uri, REDIRECT);
            assert_eq!(delivery.state.as_deref(), Some("xyz"));
        }
        other => panic!("{other:?}"),
    }
    assert!(
        sessions::find(&o.db, &sid_of(&o.db, &s.id).await)
            .await
            .unwrap()
            .is_none(),
        "no OP session for a refused login"
    );

    // A remembered login fixes the subject at authorize; the hint still decides.
    let session = alices_session(&o).await;
    let s = start_raw(&o, &with_hint(&bobs), Some(&session)).await;
    assert!(o.get_login_request(&s.challenge).await.unwrap().skip);
    let r = accept_login(&o, &s, "alice", true).await.unwrap();
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Error { error, .. } if error == "login_required"
    ));
    assert_eq!(grant_count(&o.db, "alice").await, 0);
}

#[tokio::test]
async fn hint_subject_is_the_sub_of_a_verified_hint() {
    let o = backend().await;
    o.init().await.unwrap();
    register(&o, "app").await;
    let bobs = id_token(&o, "app", "bob", "sid-b", 3600);
    assert_eq!(o.hint_subject(&bobs).await.as_deref(), Some("bob"));
    let expired = id_token(&o, "app", "bob", "sid-b", -3600);
    assert_eq!(o.hint_subject(&expired).await.as_deref(), Some("bob"));
    let mut forged = bobs.clone();
    forged.pop();
    let nobody = id_token(&o, "app", "", "sid-n", 3600);
    for junk in ["junk", "eyJ.e30.sig", forged.as_str(), nobody.as_str()] {
        assert_eq!(o.hint_subject(junk).await, None, "{junk}");
    }
}

#[tokio::test]
async fn a_hint_issued_to_another_client_gets_login_required_at_accept() {
    let o = backend().await;
    o.init().await.unwrap();
    register(&o, "app").await;
    let for_other = id_token(&o, "other", "alice", "sid-a", 3600);
    let s = start_raw(&o, &with_hint(&for_other), None).await;
    let r = accept_login(&o, &s, "alice", true).await.unwrap();
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Error { error, .. } if error == "login_required"
    ));
}

#[tokio::test]
async fn matching_hint_completes() {
    let o = backend().await;
    o.init().await.unwrap();
    register(&o, "app").await;
    // OIDC Core 3.1.2.1: an expired ID token is still a hint.
    let expired = id_token(&o, "app", "alice", "sid-a", -3600);

    let s = start_raw(&o, &with_hint(&expired), None).await;
    let consent = to_consent(&o, &s, "alice", true).await;
    let r = accept_consent(&o, &consent, &["openid", "email"], &[], true)
        .await
        .unwrap();
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Code { .. }
    ));

    let session = alices_session(&o).await;
    let s = start_raw(&o, &with_hint(&expired), Some(&session)).await;
    to_consent(&o, &s, "alice", true).await;
}

fn with_claims(claims: &str) -> String {
    format!("&claims={}", crate::web::urlencode(claims))
}

fn login_at(subject: &str, acr: &str) -> LoginAccept {
    LoginAccept {
        acr: Some(acr.to_string()),
        ..login_accept(subject, true)
    }
}

/// Accepts the login of `s` as `subject` at `acr` and resumes it: the error, if refused.
async fn claims_outcome(o: &NativeOAuth, s: &Started, subject: &str, acr: &str) -> Option<String> {
    let r = o
        .accept_login_request(&s.challenge, login_at(subject, acr))
        .await
        .unwrap();
    match resume(o, s, &r).await.unwrap() {
        Resumed::Consent { .. } => None,
        Resumed::Error {
            error,
            description,
            delivery,
            ..
        } => {
            assert_eq!(delivery.redirect_uri, REDIRECT);
            assert_eq!(delivery.state.as_deref(), Some("xyz"));
            Some(format!("{error}: {description}"))
        }
        other => panic!("{other:?}"),
    }
}

const SUB_MISMATCH: &str =
    "login_required: The signed-in user is not the one the claims parameter names.";
const ACR_UNMET: &str = "access_denied: The required authentication context could not be met.";

#[tokio::test]
async fn accept_login_refuses_a_sub_mismatch_with_login_required() {
    let o = backend().await;
    register(&o, "app").await;
    let bob = with_claims(r#"{"id_token":{"sub":{"value":"bob"}}}"#);
    let s = start(&o, "app", &bob).await;
    assert_eq!(
        claims_outcome(&o, &s, "alice", "aal1").await.as_deref(),
        Some(SUB_MISMATCH)
    );
    assert!(
        sessions::find(&o.db, &sid_of(&o.db, &s.id).await)
            .await
            .unwrap()
            .is_none(),
        "no OP session for a refused login"
    );

    let either = with_claims(r#"{"id_token":{"sub":{"values":["bob","carol"]}}}"#);
    let s = start(&o, "app", &either).await;
    assert_eq!(
        claims_outcome(&o, &s, "alice", "aal1").await.as_deref(),
        Some(SUB_MISMATCH)
    );
    for admitted in [
        r#"{"id_token":{"sub":{"value":"alice"}}}"#,
        r#"{"id_token":{"sub":{"values":["bob","alice"]}}}"#,
        r#"{"id_token":{"sub":{"essential":true}}}"#,
        r#"{"id_token":{"sub":null}}"#,
    ] {
        let s = start(&o, "app", &with_claims(admitted)).await;
        assert_eq!(
            claims_outcome(&o, &s, "alice", "aal1").await,
            None,
            "{admitted}"
        );
    }
}

#[tokio::test]
async fn accept_login_refuses_an_unmet_essential_acr_with_access_denied() {
    let o = backend().await;
    register(&o, "app").await;
    for (claims, acr, refused) in [
        (r#"{"essential":true,"values":["aal2"]}"#, "aal1", true),
        (r#"{"essential":true,"value":"aal2"}"#, "aal1", true),
        (
            r#"{"essential":true,"values":["urn:example:loa"]}"#,
            "aal2",
            true,
        ),
        (r#"{"essential":true,"values":["aal2"]}"#, "aal2", false),
        (
            r#"{"essential":true,"values":["aal2","aal1"]}"#,
            "aal1",
            false,
        ),
        (r#"{"values":["aal2"]}"#, "aal1", false),
        (r#"{"essential":true}"#, "aal1", false),
    ] {
        let extra = with_claims(&format!(r#"{{"id_token":{{"acr":{claims}}}}}"#));
        let s = start(&o, "app", &extra).await;
        let expected = refused.then_some(ACR_UNMET);
        assert_eq!(
            claims_outcome(&o, &s, "alice", acr).await.as_deref(),
            expected,
            "{claims} at {acr}"
        );
    }
    assert_eq!(grant_count(&o.db, "alice").await, 0);
}

#[tokio::test]
async fn essential_aal1_with_an_aal2_session_is_admitted() {
    let o = backend().await;
    register(&o, "app").await;
    let extra = with_claims(r#"{"id_token":{"acr":{"essential":true,"values":["aal1"]}}}"#);
    let s = start(&o, "app", &extra).await;
    let r = o
        .accept_login_request(&s.challenge, login_at("alice", "aal2"))
        .await
        .unwrap();
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Consent { .. }
    ));
    let id = s.id.clone();
    let stored: anyhow::Result<Option<String>> = async {
        Ok(db_interact!(&o.db, |c| {
            oauth_authorize_requests::table
                .find(id)
                .select(oauth_authorize_requests::login_result)
                .first(c)
        })?)
    }
    .await;
    let login: LoginResult = from_json(&stored.unwrap().unwrap()).unwrap();
    assert_eq!(login.acr.as_deref(), Some("aal2"));
}

#[tokio::test]
async fn a_skipped_login_gets_the_same_claims_refusals() {
    let o = backend().await;
    register(&o, "app").await;
    let session = alices_session(&o).await;
    for (claims, expected) in [
        (r#"{"id_token":{"sub":{"value":"bob"}}}"#, SUB_MISMATCH),
        (
            r#"{"id_token":{"acr":{"essential":true,"values":["aal2"]}}}"#,
            ACR_UNMET,
        ),
    ] {
        let raw = raw_query("app", &with_claims(claims));
        let s = start_raw(&o, &raw, Some(&session)).await;
        assert!(o.get_login_request(&s.challenge).await.unwrap().skip);
        assert_eq!(
            claims_outcome(&o, &s, "alice", "aal1").await.as_deref(),
            Some(expected),
            "{claims}"
        );
    }
    assert_eq!(grant_count(&o.db, "alice").await, 0);
}

#[tokio::test]
async fn auth_time_is_the_handlers_session_time() {
    let o = backend().await;
    register(&o, "app").await;
    let earlier = Utc::now() - chrono::Duration::hours(2);
    let accepted = |auth_time| LoginAccept {
        auth_time,
        ..login_accept("alice", true)
    };

    let s = start(&o, "app", "").await;
    let r = o
        .accept_login_request(&s.challenge, accepted(earlier))
        .await
        .unwrap();
    let consent = match resume(&o, &s, &r).await.unwrap() {
        Resumed::Consent { challenge, .. } => challenge,
        other => panic!("{other:?}"),
    };
    let r = accept_consent(&o, &consent, &["openid"], &[], true)
        .await
        .unwrap();
    let Resumed::Code { code, .. } = resume(&o, &s, &r).await.unwrap() else {
        panic!("expected a code");
    };
    let (_, code_auth_time, ..) = code_row(&o.db, &code).await.unwrap();
    assert_eq!(code_auth_time, crate::db::rfc3339(earlier));
    let sid = sid_of(&o.db, &s.id).await;
    let session = sessions::find(&o.db, &sid).await.unwrap().unwrap();
    assert_eq!(
        crate::db::rfc3339(session.auth_time),
        crate::db::rfc3339(earlier)
    );

    // A skipped login keeps the session's time; a time ahead of the server's is cut to now.
    let s = start_raw(&o, &raw_query("app", ""), Some(&session)).await;
    let r = o
        .accept_login_request(&s.challenge, accepted(Utc::now()))
        .await
        .unwrap();
    resume(&o, &s, &r).await.unwrap();
    assert_eq!(
        login_auth_time(&o.db, &s.id).await,
        crate::db::rfc3339(earlier)
    );

    let s = start(&o, "app", "").await;
    let r = o
        .accept_login_request(
            &s.challenge,
            accepted(Utc::now() + chrono::Duration::hours(1)),
        )
        .await
        .unwrap();
    resume(&o, &s, &r).await.unwrap();
    let stamped = crate::oauth_native::parse_time(&login_auth_time(&o.db, &s.id).await).unwrap();
    assert!(stamped <= Utc::now(), "{stamped}");
}

/// The `auth_time` the accepted login of request `id` stored.
async fn login_auth_time(db: &crate::db::DbPool, id: &str) -> String {
    let id = id.to_string();
    let r: anyhow::Result<Option<String>> = async {
        Ok(crate::db_interact!(db, |c| {
            oauth_authorize_requests::table
                .find(id)
                .select(oauth_authorize_requests::login_result)
                .first(c)
        })?)
    }
    .await;
    let raw = r.unwrap().unwrap();
    serde_json::from_str::<serde_json::Value>(&raw).unwrap()["auth_time"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn consent_accept_checks_the_grant_against_the_request() {
    let o = backend().await;
    register(&o, "app").await;
    let s = start(&o, "app", "").await;
    let consent = to_consent(&o, &s, "alice", true).await;
    let before = flow_state(&o.db, &s.id).await;
    let many: Vec<String> = (0..21).map(|i| format!("https://r{i}.example")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    for (scope, audience, want) in [
        (
            &["openid", "profile"][..],
            &[][..],
            ChallengeError::ScopeNotRequested,
        ),
        (
            &["openid", "admin"][..],
            &[][..],
            ChallengeError::ScopeNotRequested,
        ),
        (&["email"][..], &[][..], ChallengeError::OpenidRequired),
        (&[][..], &[][..], ChallengeError::OpenidRequired),
        (&["openid"][..], &many[..], ChallengeError::AudienceTooLarge),
    ] {
        let e = accept_consent(&o, &consent, scope, audience, true)
            .await
            .unwrap_err();
        assert_eq!(refusal(&e), Some(want), "{scope:?}");
        assert_eq!(flow_state(&o.db, &s.id).await, before);
    }
    assert_eq!(grant_count(&o.db, "alice").await, 0);

    let r = accept_consent(
        &o,
        &consent,
        &["openid", "email", "openid"],
        &many[..20],
        true,
    )
    .await
    .unwrap();
    let code = match resume(&o, &s, &r).await.unwrap() {
        Resumed::Code { code, .. } => code,
        other => panic!("{other:?}"),
    };
    let row = code_row(&o.db, &code).await.unwrap();
    assert_eq!(row.2, r#"["openid","email"]"#);
    assert_eq!(
        serde_json::from_str::<Vec<String>>(&row.3).unwrap().len(),
        20
    );
}

#[tokio::test]
async fn rejected_requests_deliver_the_handlers_error() {
    let o = backend().await;
    register(&o, "app").await;

    let s = start(&o, "app", "&response_mode=form_post").await;
    let r = o
        .reject_login_request(&s.challenge, "login_required", "The user is not signed in.")
        .await
        .unwrap();
    match resume(&o, &s, &r).await.unwrap() {
        Resumed::Error {
            flow_id,
            delivery,
            error,
            description,
            nav,
        } => {
            assert_eq!(flow_id, s.id);
            assert_eq!(error, "login_required");
            assert_eq!(description, "The user is not signed in.");
            assert_eq!(nav, Navigation::Document);
            assert_eq!(delivery.redirect_uri, REDIRECT);
            assert_eq!(delivery.mode, ResponseMode::FormPost);
            assert_eq!(delivery.state.as_deref(), Some("xyz"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(flow_state(&o.db, &s.id).await.0, "done");
    assert!(resume(&o, &s, &r).await.is_err());

    let s = start(&o, "app", "").await;
    let consent = to_consent(&o, &s, "alice", true).await;
    let r = o
        .reject_consent_request(
            &consent,
            "access_denied",
            "The resource owner denied the request.",
        )
        .await
        .unwrap();
    match resume(&o, &s, &r).await.unwrap() {
        Resumed::Error { error, nav, .. } => {
            assert_eq!(error, "access_denied");
            assert_eq!(nav, Navigation::Redirect);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(grant_count(&o.db, "alice").await, 0);
    assert_eq!(code_count(&o.db).await, 0);
}

#[tokio::test]
async fn the_code_carries_the_request_and_the_login() {
    let o = backend().await;
    register(&o, "app").await;
    let s = start(&o, "app", "&nonce=n-1").await;
    let consent = to_consent(&o, &s, "alice", true).await;
    let r = accept_consent(&o, &consent, &["openid", "email"], &[API], true)
        .await
        .unwrap();
    let (delivery, code) = match resume(&o, &s, &r).await.unwrap() {
        Resumed::Code {
            flow_id,
            delivery,
            code,
        } => {
            assert_eq!(flow_id, s.id);
            (delivery, code)
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(delivery.redirect_uri, REDIRECT);
    assert_eq!(delivery.state.as_deref(), Some("xyz"));
    assert_eq!(code.len(), 43);
    let (grant_id, auth_time, scope, audience, family_id, expires_at) =
        code_row(&o.db, &code).await.unwrap();
    assert_eq!(grant_id, s.id);
    assert!(uuid::Uuid::parse_str(&family_id).is_ok());
    assert_eq!(scope, r#"["openid","email"]"#);
    assert_eq!(audience, format!(r#"["{API}"]"#));
    let ttl = crate::oauth_native::parse_time(&expires_at).unwrap()
        - crate::oauth_native::parse_time(&auth_time).unwrap();
    assert!((595..=600).contains(&ttl.num_seconds()), "{ttl}");
}

#[tokio::test]
#[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
async fn concurrent_accept_and_resume_each_win_once_on_postgres() {
    let setup = crate::db::test_postgres_pool().await;
    let o = backend_on(&setup).await;
    let client_id = format!("race-{}", uuid::Uuid::new_v4().simple());
    let subject = format!("subject-{}", uuid::Uuid::new_v4().simple());
    register(&o, &client_id).await;
    let s = start(&o, &client_id, "").await;

    let a = backend_on(&crate::db::test_postgres_pool().await).await;
    let b = backend_on(&crate::db::test_postgres_pool().await).await;
    let (ra, rb) = tokio::join!(
        accept_login(&a, &s, &subject, true),
        accept_login(&b, &s, &subject, true)
    );
    let accepted: Vec<RedirectTo> = [ra, rb].into_iter().filter_map(Result::ok).collect();

    let resumed = match accepted.first() {
        Some(r) => {
            let (xa, xb) = tokio::join!(resume(&a, &s, r), resume(&b, &s, r));
            [xa, xb].into_iter().filter(Result::is_ok).count()
        }
        None => 0,
    };
    let state = flow_state(&setup, &s.id).await.0;

    o.delete_client(&client_id).await.unwrap();
    o.revoke_login_sessions_for_subject(&subject).await.unwrap();
    assert_eq!(accepted.len(), 1);
    assert_eq!(resumed, 1);
    assert_eq!(state, "consent");
}

/// The row was read while live; the expiry passes before the conditional update runs.
#[tokio::test]
async fn a_resume_whose_request_expires_after_the_read_changes_nothing() {
    let o = backend().await;
    register(&o, "app").await;
    let stale = |verifier: String| {
        let o = o.clone();
        async move {
            let hash = token_hash(&verifier);
            let row = find(&o.db, Lookup::Verifier(hash.clone()))
                .await
                .unwrap()
                .unwrap();
            expire_flow(&o.db, &row.id).await;
            let before = flow_state(&o.db, &row.id).await;
            let result = match row.state.as_str() {
                LOGIN_ACCEPTED => super::to_consent(&o.db, row.clone(), hash).await,
                CONSENT_ACCEPTED => issue_code(&o.db, row.clone(), hash, Utc::now()).await,
                REJECTED => deliver_rejection(&o.db, row.clone(), hash).await,
                other => panic!("{other}"),
            };
            assert_eq!(refusal(&result.unwrap_err()), Some(ChallengeError::Used));
            assert_eq!(flow_state(&o.db, &row.id).await, before);
        }
    };

    let s = start(&o, "app", "").await;
    stale(verifier_of(
        &accept_login(&o, &s, "alice", true).await.unwrap(),
    ))
    .await;

    let s = start(&o, "app", "").await;
    let consent = to_consent(&o, &s, "alice", true).await;
    stale(verifier_of(
        &accept_consent(&o, &consent, &["openid"], &[], true)
            .await
            .unwrap(),
    ))
    .await;
    assert_eq!(code_count(&o.db).await, 0);

    let s = start(&o, "app", "").await;
    let r = o
        .reject_login_request(&s.challenge, "login_required", "x")
        .await
        .unwrap();
    stale(verifier_of(&r)).await;
}

/// The `skip` a fresh request of `client_id` for `subject` reports at consent.
async fn next_skip(o: &NativeOAuth, client_id: &str, subject: &str) -> Option<bool> {
    let s = start(o, client_id, "").await;
    let consent = to_consent(o, &s, subject, true).await;
    o.get_consent_request(&consent).await.unwrap().skip
}

async fn register_skip_consent(o: &NativeOAuth, id: &str, on: bool) {
    o.create_client(OAuthClient {
        skip_consent: Some(on),
        ..client(id)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_automatic_accept_is_marked_and_never_lets_a_later_request_skip() {
    let o = backend().await;
    register_skip_consent(&o, "app", true).await;
    let id = finish_auto(&o, "app", "alice").await;
    assert_eq!(grant_flags(&o.db, &id).await, (1, 0, 1));
    assert_eq!(next_skip(&o, "app", "alice").await, Some(false));
    set_skip_consent(&o, "app", false).await;
    assert_eq!(next_skip(&o, "app", "alice").await, Some(false));

    let listed = o.list_consent_sessions_by_subject("alice").await.unwrap();
    assert!(
        listed
            .iter()
            .any(|s| s.consent_request_id.as_deref() == Some(id.as_str()))
    );
}

#[tokio::test]
async fn the_mark_follows_the_handlers_decision_not_the_client_at_accept() {
    let o = backend().await;
    // The handler chose the automatic path; the operator turns `skip_consent` off before accept.
    register_skip_consent(&o, "flipped-off", true).await;
    let s = start(&o, "flipped-off", "").await;
    let consent = to_consent(&o, &s, "alice", true).await;
    set_skip_consent(&o, "flipped-off", false).await;
    accept_auto(&o, &consent).await;
    assert_eq!(grant_flags(&o.db, &s.id).await, (1, 0, 1));
    assert_eq!(next_skip(&o, "flipped-off", "alice").await, Some(false));

    // The user approved on the screen; the operator turns `skip_consent` on before accept.
    register_skip_consent(&o, "flipped-on", false).await;
    let s = start(&o, "flipped-on", "").await;
    let consent = to_consent(&o, &s, "alice", true).await;
    set_skip_consent(&o, "flipped-on", true).await;
    accept_consent(&o, &consent, &["openid", "email"], &[API], true)
        .await
        .unwrap();
    assert_eq!(grant_flags(&o.db, &s.id).await, (1, 0, 0));
    assert_eq!(next_skip(&o, "flipped-on", "alice").await, Some(true));
}

#[tokio::test]
async fn a_user_approved_grant_keeps_skipping_after_automatic_ones() {
    let o = backend().await;
    register_skip_consent(&o, "app", false).await;
    let (confirmed, _) = finish(&o, "app", "bob", true).await;
    assert_eq!(grant_flags(&o.db, &confirmed).await, (1, 0, 0));
    set_skip_consent(&o, "app", true).await;
    let s = start(&o, "app", "&prompt=consent").await;
    let consent = to_consent(&o, &s, "bob", true).await;
    accept_auto(&o, &consent).await;
    assert_eq!(grant_flags(&o.db, &s.id).await, (1, 0, 1));
    set_skip_consent(&o, "app", false).await;
    assert_eq!(next_skip(&o, "app", "bob").await, Some(true));
}

#[tokio::test]
async fn consent_accept_goes_through_the_trait_with_the_grant_path() {
    let o = backend().await;
    register_skip_consent(&o, "app", true).await;
    for (path, flags) in [
        (GrantPath::Auto, (1, 0, 1)),
        (GrantPath::Interactive { remember: false }, (0, 0, 0)),
    ] {
        let s = start(&o, "app", "").await;
        let consent = to_consent(&o, &s, "alice", true).await;
        OAuthBackend::accept_consent_request(
            &*o,
            &consent,
            strings(&["openid"]),
            vec![],
            path,
            serde_json::json!({}),
            Map::new(),
            crate::oauth::claims_request::GrantedClaims::default(),
        )
        .await
        .unwrap();
        assert_eq!(grant_flags(&o.db, &s.id).await, flags, "{path:?}");
    }
}

#[tokio::test]
async fn a_handled_login_challenge_returns_challenge_gone_with_the_request_url() {
    let o = backend().await;
    register(&o, "app").await;
    for reject in [false, true] {
        let s = start(&o, "app", "").await;
        let request_url = o.get_login_request(&s.challenge).await.unwrap().request_url;
        if reject {
            o.reject_login_request(&s.challenge, "access_denied", "x")
                .await
                .unwrap();
        } else {
            accept_login(&o, &s, "alice", true).await.unwrap();
        }
        let after = flow_state(&o.db, &s.id).await;
        let e = o.get_login_request(&s.challenge).await.unwrap_err();
        let gone = e
            .downcast_ref::<ChallengeGone>()
            .expect("a handled challenge is gone");
        assert_eq!(gone.redirect_to, request_url);
        let e = accept_login(&o, &s, "alice", true).await.unwrap_err();
        assert_eq!(refusal(&e), Some(ChallengeError::Used));
        assert_eq!(flow_state(&o.db, &s.id).await, after);
    }
}

#[tokio::test]
async fn a_handled_consent_challenge_returns_challenge_gone_with_the_request_url() {
    let o = backend().await;
    register(&o, "app").await;
    for reject in [false, true] {
        let s = start(&o, "app", "").await;
        let consent = to_consent(&o, &s, "alice", true).await;
        let request_url = o
            .get_consent_request(&consent)
            .await
            .unwrap()
            .request_url
            .unwrap();
        if reject {
            o.reject_consent_request(&consent, "access_denied", "x")
                .await
                .unwrap();
        } else {
            accept_consent(&o, &consent, &["openid"], &[], true)
                .await
                .unwrap();
        }
        let after = flow_state(&o.db, &s.id).await;
        let e = o.get_consent_request(&consent).await.unwrap_err();
        let gone = e
            .downcast_ref::<ChallengeGone>()
            .expect("a handled challenge is gone");
        assert_eq!(gone.redirect_to, request_url);
        let e = accept_consent(&o, &consent, &["openid"], &[], true)
            .await
            .unwrap_err();
        assert_eq!(refusal(&e), Some(ChallengeError::Used));
        assert_eq!(flow_state(&o.db, &s.id).await, after);
    }
}

#[tokio::test]
async fn an_automatic_accept_of_a_skipped_request_is_stored_skipped_not_auto() {
    let o = backend().await;
    register_skip_consent(&o, "app", true).await;
    finish(&o, "app", "alice", true).await;
    let s = start(&o, "app", "").await;
    let consent = to_consent(&o, &s, "alice", true).await;
    assert_eq!(
        o.get_consent_request(&consent).await.unwrap().skip,
        Some(true)
    );
    accept_auto(&o, &consent).await;
    assert_eq!(grant_flags(&o.db, &s.id).await, (1, 1, 0));
}

fn secret() -> crate::secrets::Secrets {
    crate::secrets::Secrets::single(&[0x42; 32])
}
const FLOW_A: &str = "0b9a3c1e-6f2d-4e8a-9c3b-1d2e3f4a5b6c";
const FLOW_B: &str = "7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f";

/// The `name=value` a browser stores from a `Set-Cookie` line.
fn stored(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap().to_string()
}

fn jar(cookies: &[String]) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        axum::http::header::COOKIE,
        cookies.join("; ").parse().unwrap(),
    );
    h
}

fn value_of(set_cookie: &str) -> String {
    stored(set_cookie).split_once('=').unwrap().1.to_string()
}

/// A fresh browser cookie: its value and the `name=value` the browser sends.
fn browser(secure: bool) -> (String, String) {
    let (value, set) = sessions::browser_value(&secret(), &HeaderMap::new(), secure);
    (value, stored(&set.unwrap()))
}

#[test]
fn a_binding_is_scoped_to_its_flows_resume_path() {
    let (value, cookie) = browser(true);
    let set = bind(&secret(), FLOW_A, &value, true);
    assert!(set.starts_with("forseti_flow="), "{set}");
    let path = format!("Path=/oauth2/auth/resume/{FLOW_A}");
    for attr in [
        "HttpOnly",
        "SameSite=Lax",
        path.as_str(),
        "Secure",
        "Max-Age=1800",
    ] {
        assert!(set.contains(attr), "{attr}: {set}");
    }
    let headers = jar(&[cookie.clone(), stored(&set)]);
    assert!(is_bound(&secret(), &headers, FLOW_A, true));
    assert!(
        !is_bound(&secret(), &headers, FLOW_B, true),
        "A's value on B's path"
    );
    assert!(!is_bound(
        &crate::secrets::Secrets::single(&[0x43; 32]),
        &headers,
        FLOW_A,
        true
    ));
    assert!(!is_bound(&secret(), &jar(&[]), FLOW_A, true));
    assert!(
        !is_bound(&secret(), &headers, FLOW_A, false),
        "the secure name only"
    );

    let other_name = jar(&[cookie, format!("forseti_op={}", value_of(&set))]);
    assert!(!is_bound(&secret(), &other_name, FLOW_A, true));
}

#[test]
fn a_binding_holds_only_in_the_browser_it_was_made_for() {
    let (value, cookie) = browser(true);
    let binding = stored(&bind(&secret(), FLOW_A, &value, true));
    assert!(cookie.starts_with("__Host-forseti_browser="), "{cookie}");
    assert!(is_bound(
        &secret(),
        &jar(&[cookie.clone(), binding.clone()]),
        FLOW_A,
        true
    ));

    let (_, other) = browser(true);
    assert!(!is_bound(
        &secret(),
        &jar(&[other, binding.clone()]),
        FLOW_A,
        true
    ));
    assert!(
        !is_bound(
            &secret(),
            &jar(std::slice::from_ref(&binding)),
            FLOW_A,
            true
        ),
        "no browser cookie"
    );

    let mut tampered = cookie;
    let last = if tampered.ends_with('0') { "1" } else { "0" };
    tampered.replace_range(tampered.len() - 1.., last);
    assert!(!is_bound(
        &secret(),
        &jar(&[tampered, binding]),
        FLOW_A,
        true
    ));
}

#[test]
fn an_expired_binding_is_not_bound() {
    let (value, cookie) = browser(false);
    let path = resume_path(FLOW_A);
    let old = binding_cookie(&path, false).encode(
        &secret(),
        token_hash(&value).as_bytes(),
        unix_seconds_now() - FLOW_TTL_SECS.unsigned_abs() - 1,
    );
    assert!(!is_bound(
        &secret(),
        &jar(&[cookie, format!("forseti_flow={old}")]),
        FLOW_A,
        false
    ));
}

#[test]
fn any_valid_value_among_same_named_cookies_binds() {
    let (value, cookie) = browser(false);
    let set = bind(&secret(), FLOW_A, &value, false);
    let junk = "forseti_flow=1.00.00".to_string();
    let other_flow = stored(&bind(&secret(), FLOW_B, &value, false));
    let headers = jar(&[cookie, junk.clone(), other_flow, stored(&set), junk]);
    assert!(is_bound(&secret(), &headers, FLOW_A, false));
}

#[test]
fn unbind_clears_the_flows_cookie_on_its_path() {
    let clear = unbind(FLOW_A, true);
    assert!(clear.starts_with("forseti_flow=;"), "{clear}");
    let path = format!("Path=/oauth2/auth/resume/{FLOW_A}");
    for attr in [path.as_str(), "Secure", "Expires=Thu, 01 Jan 1970"] {
        assert!(clear.contains(attr), "{attr}: {clear}");
    }
}

// --- Device requests ---------------------------------------------------------------------

const DEV: &str = "dev";

async fn device_backend() -> Arc<NativeOAuth> {
    let o = backend().await;
    o.create_client(device_client(DEV, clients::AUTH_BASIC))
        .await
        .unwrap();
    o
}

/// A device request of [`DEV`] for `scope` and `alice`, login accepted and resumed: the device
/// code, the request and the consent challenge.
async fn device_consent_for(o: &NativeOAuth, scope: &[&str]) -> (String, Started, String) {
    let a = start_device(o, DEV, scope).await;
    let s = accept_device(o, &a.user_code).await.unwrap();
    let r = accept_login(o, &s, "alice", true).await.unwrap();
    let consent = match resume(o, &s, &r).await.unwrap() {
        Resumed::Consent {
            challenge,
            remembered,
        } => {
            assert_eq!(remembered, None, "a device request never sets forseti_op");
            challenge
        }
        other => panic!("{other:?}"),
    };
    (a.device_code, s, consent)
}

async fn device_consent(o: &NativeOAuth) -> (String, Started, String) {
    device_consent_for(o, &["openid", "offline_access"]).await
}

#[tokio::test]
async fn a_device_request_goes_from_pending_to_approved() {
    let o = device_backend().await;
    let a = start_device(&o, DEV, &["openid", "offline_access"]).await;
    assert_eq!(device_row(&o.db, &a.device_code).await.0, "pending");
    let (device_expires_at, typed) = (
        device_row(&o.db, &a.device_code).await.2,
        a.user_code.to_lowercase().replace('-', ""),
    );

    let s = accept_device(&o, &typed).await.unwrap();
    assert_eq!(
        device_row(&o.db, &a.device_code).await.0,
        "pending",
        "confirming a code settles nothing"
    );
    let row = find(&o.db, Lookup::Login(token_hash(&s.challenge)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (row.response_mode.as_str(), row.device_code_hash()),
        (DEVICE, token_hash(&a.device_code).as_str())
    );
    assert_eq!((row.code_challenge, row.nonce), (None, None));
    assert_eq!(row.client_id, DEV);
    assert_eq!(
        row.expires_at, device_expires_at,
        "the request ends with the device code"
    );
    let login = o.get_login_request(&s.challenge).await.unwrap();
    assert!(!login.skip);
    assert_eq!(login.subject, "");
    assert_eq!(login.request_url, format!("{}/oauth/device", o.issuer));
    assert_eq!(
        login.requested_scope,
        Some(strings(&["openid", "offline_access"]))
    );
    let sid = login.session_id.unwrap();

    let r = accept_login(&o, &s, "alice", true).await.unwrap();
    let consent = match resume(&o, &s, &r).await.unwrap() {
        Resumed::Consent {
            challenge,
            remembered,
        } => {
            assert_eq!(remembered, None);
            challenge
        }
        other => panic!("{other:?}"),
    };
    let r = accept_consent(&o, &consent, &["openid"], &[], false)
        .await
        .unwrap();
    assert_eq!(device_row(&o.db, &a.device_code).await.0, "pending");
    assert!(device_code_row(&o.db, &a.device_code).await.is_none());
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Device(DeviceEnd::Approved)
    ));
    let (status, flow_id, _) = device_row(&o.db, &a.device_code).await;
    assert_eq!(
        (status.as_str(), flow_id.as_deref()),
        ("approved", Some(s.id.as_str()))
    );
    assert_eq!(flow_state(&o.db, &s.id).await.0, "done");

    let code = device_code_row(&o.db, &a.device_code).await.unwrap();
    assert_eq!(code.grant_id, s.id);
    assert_eq!(code.client_id, DEV);
    assert_eq!(code.subject, "alice");
    assert_eq!(
        code.session_id, sid,
        "the ID token's sid is the login session"
    );
    assert_eq!(code.redirect_uri, "");
    assert_eq!((&code.code_challenge, &code.nonce), (&None, &None));
    assert_eq!(code.scope, r#"["openid"]"#);
    assert!(code.expires_at <= device_expires_at, "{code:?}");
    assert!(
        crate::oauth_native::sessions::find(&o.db, &sid)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn only_a_denial_at_consent_settles_a_device_code() {
    let o = device_backend().await;
    let (device_code, s, consent) = device_consent(&o).await;
    let r = o
        .reject_consent_request(&consent, "access_denied", "x")
        .await
        .unwrap();
    assert_eq!(device_row(&o.db, &device_code).await.0, "pending");
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Device(DeviceEnd::Cancelled)
    ));
    assert_eq!(device_row(&o.db, &device_code).await.0, "denied");
    assert!(device_code_row(&o.db, &device_code).await.is_none());

    // A rejected login, or a consent rejected for a failure, ends that request only.
    let a = start_device(&o, DEV, &["openid"]).await;
    let s = accept_device(&o, &a.user_code).await.unwrap();
    let r = o
        .reject_login_request(&s.challenge, "server_error", "x")
        .await
        .unwrap();
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Device(DeviceEnd::Failed)
    ));
    assert_eq!(flow_state(&o.db, &s.id).await.0, "done");
    assert_eq!(device_row(&o.db, &a.device_code).await.0, "pending");
    let s = accept_device(&o, &a.user_code).await.unwrap();
    let consent = to_consent(&o, &s, "alice", false).await;
    let r = o
        .reject_consent_request(&consent, "server_error", "x")
        .await
        .unwrap();
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Device(DeviceEnd::Failed)
    ));
    assert_eq!(device_row(&o.db, &a.device_code).await.0, "pending");
    let (s, r) = consented_device(&o, &a.user_code, "alice").await;
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Device(DeviceEnd::Approved)
    ));
}

#[tokio::test]
async fn a_user_code_is_accepted_until_its_device_row_is_settled() {
    let o = device_backend().await;
    let a = start_device(&o, DEV, &["openid"]).await;
    let first = accept_device(&o, &a.user_code).await.unwrap();
    let after = device_row(&o.db, &a.device_code).await;
    for again in [a.user_code.clone(), a.user_code.to_lowercase()] {
        accept_device(&o, &again).await.unwrap();
    }
    assert_eq!(device_row(&o.db, &a.device_code).await, after);
    assert_eq!(flow_count(&o.db, DEV).await, 3);
    assert!(o.get_login_request(&first.challenge).await.is_ok());

    for unknown in ["BCDF-GHJK", "not a code", ""] {
        let e = accept_code(&o, unknown).await.unwrap_err();
        assert_eq!(refusal(&e), Some(ChallengeError::Unknown), "{unknown:?}");
    }
    // Approved and denied codes are refused.
    let (s, r) = consented_device(&o, &a.user_code, "alice").await;
    resume(&o, &s, &r).await.unwrap();
    let e = accept_code(&o, &a.user_code).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unknown));
    let (device_code, s, consent) = device_consent(&o).await;
    let r = o
        .reject_consent_request(&consent, "access_denied", "x")
        .await
        .unwrap();
    resume(&o, &s, &r).await.unwrap();
    assert_eq!(device_row(&o.db, &device_code).await.0, "denied");
    let user_code: String = {
        let hash = token_hash(&device_code);
        let r: anyhow::Result<String> = async {
            Ok(crate::db_interact!(o.db, |c| {
                oauth_device_codes::table
                    .find(hash)
                    .select(oauth_device_codes::user_code)
                    .first(c)
            })?)
        }
        .await;
        r.unwrap()
    };
    let e = accept_code(&o, &user_code).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unknown));
}

/// A device request of [`DEV`]'s user code `user_code`, login accepted for `subject` and consent
/// accepted for `openid`: the request and the resume of the consent.
async fn consented_device(
    o: &NativeOAuth,
    user_code: &str,
    subject: &str,
) -> (Started, RedirectTo) {
    let s = accept_device(o, user_code).await.unwrap();
    let consent = to_consent(o, &s, subject, false).await;
    let r = accept_consent(o, &consent, &["openid"], &[], false)
        .await
        .unwrap();
    (s, r)
}

#[tokio::test]
async fn an_abandoned_user_code_can_be_confirmed_again_and_completed() {
    let o = device_backend().await;
    let a = start_device(&o, DEV, &["openid"]).await;
    let abandoned = accept_device(&o, &a.user_code).await.unwrap();
    assert_eq!(device_row(&o.db, &a.device_code).await.0, "pending");

    let (s, r) = consented_device(&o, &a.user_code.to_lowercase(), "bob").await;
    assert_ne!(s.id, abandoned.id);
    assert_eq!(flow_count(&o.db, DEV).await, 2);
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Device(DeviceEnd::Approved)
    ));
    let (status, flow_id, _) = device_row(&o.db, &a.device_code).await;
    assert_eq!(
        (status.as_str(), flow_id.as_deref()),
        ("approved", Some(s.id.as_str()))
    );
    assert_eq!(
        device_code_row(&o.db, &a.device_code)
            .await
            .unwrap()
            .subject,
        "bob"
    );

    // Settled: the code is refused, and the abandoned request ends without a second code.
    let e = accept_code(&o, &a.user_code).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unknown));
    let r = accept_login(&o, &abandoned, "alice", false).await.unwrap();
    assert!(matches!(
        resume(&o, &abandoned, &r).await.unwrap(),
        Resumed::Device(DeviceEnd::Failed)
    ));
    assert_eq!(code_count(&o.db).await, 1);
    assert_eq!(grant_count(&o.db, "alice").await, 0);
    let code = device_code_row(&o.db, &a.device_code).await.unwrap();
    assert_eq!((code.subject.as_str(), code.grant_id), ("bob", s.id));
}

#[tokio::test]
async fn of_two_verifications_of_one_code_the_first_approval_wins() {
    let o = device_backend().await;
    let a = start_device(&o, DEV, &["openid"]).await;
    let (x, rx) = consented_device(&o, &a.user_code, "alice").await;
    let (y, ry) = consented_device(&o, &a.user_code, "bob").await;
    let (ex, ey) = tokio::join!(resume(&o, &x, &rx), resume(&o, &y, &ry));
    let approved =
        [ex.unwrap(), ey.unwrap()].map(|r| matches!(r, Resumed::Device(DeviceEnd::Approved)));
    assert_eq!(approved.iter().filter(|a| **a).count(), 1, "{approved:?}");
    let (winner, subject) = if approved[0] {
        (&x, "alice")
    } else {
        (&y, "bob")
    };
    assert_eq!(code_count(&o.db).await, 1);
    let code = device_code_row(&o.db, &a.device_code).await.unwrap();
    assert_eq!(
        (code.subject.as_str(), &code.grant_id),
        (subject, &winner.id)
    );
    assert_eq!(
        device_row(&o.db, &a.device_code).await.1.as_deref(),
        Some(winner.id.as_str())
    );
    for s in [&x, &y] {
        assert_eq!(flow_state(&o.db, &s.id).await.0, "done");
    }
    let (alice, bob) = (
        grant_count(&o.db, "alice").await,
        grant_count(&o.db, "bob").await,
    );
    assert_eq!((alice, bob), if approved[0] { (1, 0) } else { (0, 1) });
}

#[tokio::test]
async fn a_request_of_a_settled_code_ends_before_the_consent_screen() {
    let o = device_backend().await;
    let a = start_device(&o, DEV, &["openid"]).await;
    let late = accept_device(&o, &a.user_code).await.unwrap();
    let (s, r) = consented_device(&o, &a.user_code, "alice").await;
    resume(&o, &s, &r).await.unwrap();
    let r = accept_login(&o, &late, "bob", false).await.unwrap();
    assert!(matches!(
        resume(&o, &late, &r).await.unwrap(),
        Resumed::Device(DeviceEnd::Failed)
    ));
    let (state, _, consent) = flow_state(&o.db, &late.id).await;
    assert_eq!((state.as_str(), consent), ("done", None));
}

#[tokio::test]
async fn a_denial_settles_the_code_and_ends_the_other_verification() {
    let o = device_backend().await;
    let a = start_device(&o, DEV, &["openid"]).await;
    let x = accept_device(&o, &a.user_code).await.unwrap();
    let consent = to_consent(&o, &x, "mallory", false).await;
    let (y, ry) = consented_device(&o, &a.user_code, "alice").await;
    let rx = o
        .reject_consent_request(&consent, "access_denied", "x")
        .await
        .unwrap();
    assert!(matches!(
        resume(&o, &x, &rx).await.unwrap(),
        Resumed::Device(DeviceEnd::Cancelled)
    ));
    assert_eq!(device_row(&o.db, &a.device_code).await.0, "denied");
    assert!(matches!(
        resume(&o, &y, &ry).await.unwrap(),
        Resumed::Device(DeviceEnd::Failed)
    ));
    assert_eq!(device_row(&o.db, &a.device_code).await.0, "denied");
    assert!(device_code_row(&o.db, &a.device_code).await.is_none());
    let e = accept_code(&o, &a.user_code).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unknown));
}

#[tokio::test]
async fn every_device_transition_refuses_a_replay() {
    let o = device_backend().await;
    let a = start_device(&o, DEV, &["openid"]).await;
    let s = accept_device(&o, &a.user_code).await.unwrap();
    let used = Some(ChallengeError::Used);

    let login = accept_login(&o, &s, "alice", true).await.unwrap();
    assert_eq!(
        refusal(&accept_login(&o, &s, "alice", true).await.unwrap_err()),
        used
    );
    let consent = match resume(&o, &s, &login).await.unwrap() {
        Resumed::Consent { challenge, .. } => challenge,
        other => panic!("{other:?}"),
    };
    let e = resume(&o, &s, &login).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unknown));

    let accepted = accept_consent(&o, &consent, &["openid"], &[], false)
        .await
        .unwrap();
    let e = accept_consent(&o, &consent, &["openid"], &[], false)
        .await
        .unwrap_err();
    assert_eq!(refusal(&e), used);
    let e = o
        .reject_consent_request(&consent, "access_denied", "x")
        .await
        .unwrap_err();
    assert_eq!(refusal(&e), used);

    assert!(matches!(
        resume(&o, &s, &accepted).await.unwrap(),
        Resumed::Device(DeviceEnd::Approved)
    ));
    let e = resume(&o, &s, &accepted).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unknown));
    assert_eq!(device_row(&o.db, &a.device_code).await.0, "approved");
    assert_eq!(code_count(&o.db).await, 1);

    // The denial path: the verifier of a rejection is used once and the row stays denied.
    let (device_code, s, consent) = device_consent(&o).await;
    let rejected = o
        .reject_consent_request(&consent, "access_denied", "x")
        .await
        .unwrap();
    resume(&o, &s, &rejected).await.unwrap();
    let e = resume(&o, &s, &rejected).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unknown));
    let e = accept_consent(&o, &consent, &["openid"], &[], false)
        .await
        .unwrap_err();
    assert_eq!(refusal(&e), used);
    assert_eq!(device_row(&o.db, &device_code).await.0, "denied");
    assert_eq!(code_count(&o.db).await, 1);
}

#[tokio::test]
async fn a_device_request_resumes_only_with_its_binding() {
    let o = device_backend().await;
    register(&o, "app").await;

    // Every hop of a device request is refused without the binding and consumes nothing.
    let a = start_device(&o, DEV, &["openid"]).await;
    let s = accept_device(&o, &a.user_code).await.unwrap();
    let login = accept_login(&o, &s, "alice", true).await.unwrap();
    let e = unbound(&o, &s, &login).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unbound));
    assert_eq!(flow_state(&o.db, &s.id).await.0, "login_accepted");
    let consent = match resume(&o, &s, &login).await.unwrap() {
        Resumed::Consent { challenge, .. } => challenge,
        other => panic!("{other:?}"),
    };
    let accepted = accept_consent(&o, &consent, &["openid"], &[], false)
        .await
        .unwrap();
    let e = unbound(&o, &s, &accepted).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unbound));
    assert_eq!(device_row(&o.db, &a.device_code).await.0, "pending");
    assert!(matches!(
        resume(&o, &s, &accepted).await.unwrap(),
        Resumed::Device(DeviceEnd::Approved)
    ));

    // A rejection settles the device row, so it too waits for the bound browser.
    let (device_code, s, consent) = device_consent(&o).await;
    let rejected = o
        .reject_consent_request(&consent, "access_denied", "x")
        .await
        .unwrap();
    let e = unbound(&o, &s, &rejected).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unbound));
    assert_eq!(flow_state(&o.db, &s.id).await.0, "rejected");
    assert_eq!(device_row(&o.db, &device_code).await.0, "pending");
    assert!(matches!(
        resume(&o, &s, &rejected).await.unwrap(),
        Resumed::Device(DeviceEnd::Cancelled)
    ));

    // The path must still name the verifier's request.
    let a = start_device(&o, DEV, &["openid"]).await;
    let s = accept_device(&o, &a.user_code).await.unwrap();
    let r = accept_login(&o, &s, "alice", true).await.unwrap();
    let other = start(&o, "app", "").await;
    let e = challenge::resume(&o.db, &other.id, &verifier_of(&r), |_| true)
        .await
        .unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unbound));
    assert_eq!(flow_state(&o.db, &s.id).await.0, "login_accepted");

    // A code request is refused without its binding, and a remembered login sets forseti_op.
    let s = start(&o, "app", "").await;
    let r = accept_login(&o, &s, "alice", true).await.unwrap();
    let e = unbound(&o, &s, &r).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unbound));
    match resume(&o, &s, &r).await.unwrap() {
        Resumed::Consent { remembered, .. } => assert!(remembered.is_some()),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_device_request_always_shows_the_consent_screen() {
    let o = backend().await;
    // Operator-skipped, and registered for the code grant too, with a remembered grant from it.
    o.create_client(OAuthClient {
        grant_types: Some(strings(&[
            "authorization_code",
            crate::oauth_native::device::DEVICE_CODE_GRANT,
        ])),
        skip_consent: Some(true),
        ..client(DEV)
    })
    .await
    .unwrap();
    let (granted, _) = finish(&o, DEV, "alice", true).await;
    assert_eq!(grant_flags(&o.db, &granted).await, (1, 0, 0));
    assert_eq!(next_skip(&o, DEV, "alice").await, Some(true));

    let (device_code, s, consent) = device_consent_for(&o, &["openid"]).await;
    let req = o.get_consent_request(&consent).await.unwrap();
    assert_eq!(req.skip, Some(false));
    assert_eq!(req.client.unwrap().skip_consent, Some(false));

    let before = flow_state(&o.db, &s.id).await;
    let auto = o
        .accept_consent_request(
            &consent,
            strings(&["openid"]),
            vec![],
            GrantPath::Auto,
            serde_json::json!({}),
            serde_json::Map::new(),
            crate::oauth::claims_request::GrantedClaims::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(refusal(&auto), Some(ChallengeError::ConsentRequired));
    assert_eq!(flow_state(&o.db, &s.id).await, before);
    assert_eq!(device_row(&o.db, &device_code).await.0, "pending");

    // A device grant is never stored as remembered, and no later device request skips.
    let r = accept_consent(&o, &consent, &["openid"], &[], true)
        .await
        .unwrap();
    resume(&o, &s, &r).await.unwrap();
    assert_eq!(grant_flags(&o.db, &s.id).await, (0, 0, 0));
    let (_, _, consent) = device_consent_for(&o, &["openid"]).await;
    assert_eq!(
        o.get_consent_request(&consent).await.unwrap().skip,
        Some(false)
    );
}

#[tokio::test]
async fn an_expired_device_code_can_be_neither_accepted_nor_approved() {
    let o = device_backend().await;
    let a = start_device(&o, DEV, &["openid"]).await;
    expire_device(&o.db, &a.device_code).await;
    let e = accept_code(&o, &a.user_code).await.unwrap_err();
    assert_eq!(refusal(&e), Some(ChallengeError::Unknown));
    assert_eq!(device_row(&o.db, &a.device_code).await.0, "pending");
    assert_eq!(flow_count(&o.db, DEV).await, 0);

    // Expired after consent: the request ends, nothing is stored, the row is left pending.
    let (device_code, s, consent) = device_consent(&o).await;
    let r = accept_consent(&o, &consent, &["openid"], &[], false)
        .await
        .unwrap();
    expire_device(&o.db, &device_code).await;
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Device(DeviceEnd::Failed)
    ));
    assert_eq!(device_row(&o.db, &device_code).await.0, "pending");
    assert!(device_code_row(&o.db, &device_code).await.is_none());

    // Expired before a rejection is delivered: not denied either.
    let (device_code, s, consent) = device_consent(&o).await;
    let r = o
        .reject_consent_request(&consent, "access_denied", "x")
        .await
        .unwrap();
    expire_device(&o.db, &device_code).await;
    resume(&o, &s, &r).await.unwrap();
    assert_eq!(device_row(&o.db, &device_code).await.0, "pending");
}

#[tokio::test]
async fn a_revoked_grant_denies_the_device_code() {
    let o = device_backend().await;
    let (device_code, s, consent) = device_consent(&o).await;
    let r = accept_consent(&o, &consent, &["openid"], &[], false)
        .await
        .unwrap();
    o.revoke_consent_sessions_by_request_id(&s.id)
        .await
        .unwrap();
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Device(DeviceEnd::Failed)
    ));
    assert_eq!(device_row(&o.db, &device_code).await.0, "denied");
    assert!(device_code_row(&o.db, &device_code).await.is_none());
}

#[tokio::test]
async fn a_device_approval_whose_session_ended_leaves_the_code_pending() {
    let o = device_backend().await;
    let a = start_device(&o, DEV, &["openid"]).await;
    let (s, r) = consented_device(&o, &a.user_code, "alice").await;
    o.revoke_login_session_by_sid(&sid_of(&o.db, &s.id).await)
        .await
        .unwrap();
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Device(DeviceEnd::Failed)
    ));
    assert_eq!(device_row(&o.db, &a.device_code).await.0, "pending");
    assert!(device_code_row(&o.db, &a.device_code).await.is_none());
    assert_eq!(grant_count(&o.db, "alice").await, 0);

    let (s, r) = consented_device(&o, &a.user_code, "alice").await;
    assert!(matches!(
        resume(&o, &s, &r).await.unwrap(),
        Resumed::Device(DeviceEnd::Approved)
    ));
}

mod postgres_races {
    use super::*;
    use crate::db::PostgresGate;

    /// Two single-connection backends on one database, a client of both flows, and its subject.
    async fn setup() -> (Arc<NativeOAuth>, Arc<NativeOAuth>, String, String) {
        let one = backend_on(&crate::db::test_postgres_pool().await).await;
        let two = backend_on(&crate::db::test_postgres_pool().await).await;
        let id = uuid::Uuid::new_v4().simple();
        let client_id = format!("revoke-{id}");
        one.create_client(OAuthClient {
            grant_types: Some(strings(&[
                "authorization_code",
                crate::oauth_native::device::DEVICE_CODE_GRANT,
            ])),
            ..client(&client_id)
        })
        .await
        .unwrap();
        (one, two, client_id, format!("subject-{id}"))
    }

    /// A request with its consent accepted, of a device code or `remembered`'s next one.
    async fn consented(
        o: &NativeOAuth,
        client_id: &str,
        subject: &str,
        device: bool,
        remembered: Option<&sessions::LoginSession>,
    ) -> (Started, RedirectTo) {
        if device {
            let a = start_device(o, client_id, &["openid"]).await;
            return consented_device(o, &a.user_code, subject).await;
        }
        let s = start_raw(o, &raw_query(client_id, ""), remembered).await;
        let consent = to_consent(o, &s, subject, true).await;
        let r = accept_consent(o, &consent, &["openid"], &[], true)
            .await
            .unwrap();
        (s, r)
    }

    fn revoke(
        o: &Arc<NativeOAuth>,
        sid: &str,
        subject: &str,
        by_sid: bool,
    ) -> tokio::task::JoinHandle<Result<()>> {
        let (o, sid, subject) = (o.clone(), sid.to_string(), subject.to_string());
        tokio::spawn(async move {
            if by_sid {
                o.revoke_login_session_by_sid(&sid).await
            } else {
                o.revoke_login_sessions_for_subject(&subject).await
            }
        })
    }

    fn issue(
        o: &Arc<NativeOAuth>,
        s: Started,
        r: RedirectTo,
    ) -> tokio::task::JoinHandle<Result<Resumed>> {
        let o = o.clone();
        tokio::spawn(async move { resume(&o, &s, &r).await })
    }

    async fn codes_under(db: &DbPool, sid: &str) -> i64 {
        let sid = sid.to_string();
        let count = async {
            Ok::<_, anyhow::Error>(db_interact!(db, |c| {
                oauth_authorization_codes::table
                    .filter(oauth_authorization_codes::session_id.eq(sid))
                    .count()
                    .get_result(c)
            })?)
        };
        count.await.unwrap()
    }

    #[tokio::test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn revoking_a_session_while_its_code_is_issued_leaves_no_code() {
        let (one, two, client_id, subject) = setup().await;
        let mut left = Vec::new();
        for (device, by_sid) in [(false, true), (false, false), (true, true), (true, false)] {
            let (s, r) = consented(&one, &client_id, &subject, device, None).await;
            let sid = sid_of(&one.db, &s.id).await;
            // The code's foreign key waits for the locked grant.
            let mut gate = PostgresGate::hold(&format!(
                "SELECT 1 FROM oauth_consent_grants WHERE id = '{}' FOR UPDATE",
                s.id
            ));
            let issued = issue(&one, s, r);
            gate.until_blocked(1, || false).await;
            let revoked = revoke(&two, &sid, &subject, by_sid);
            gate.until_blocked(2, || revoked.is_finished()).await;
            gate.release();
            assert!(matches!(
                issued.await.unwrap().unwrap(),
                Resumed::Code { .. } | Resumed::Device(DeviceEnd::Approved)
            ));
            revoked.await.unwrap().unwrap();
            assert!(sessions::find(&one.db, &sid).await.unwrap().is_none());
            left.push((device, by_sid, codes_under(&one.db, &sid).await));
        }
        one.delete_client(&client_id).await.unwrap();
        assert!(left.iter().all(|(_, _, codes)| *codes == 0), "{left:?}");
    }

    #[tokio::test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn a_code_asked_for_while_its_session_is_revoked_is_refused() {
        let (one, two, client_id, subject) = setup().await;
        let mut left = Vec::new();
        for by_sid in [true, false] {
            let (first, r) = consented(&one, &client_id, &subject, false, None).await;
            let sid = sid_of(&one.db, &first.id).await;
            resume(&one, &first, &r).await.unwrap();
            let session = sessions::find(&one.db, &sid).await.unwrap();
            let (s, r) = consented(&one, &client_id, &subject, false, session.as_ref()).await;
            // The locked first code stops the revoke after it deleted the session.
            let mut gate = PostgresGate::hold(&format!(
                "SELECT 1 FROM oauth_authorization_codes WHERE session_id = '{sid}' FOR UPDATE"
            ));
            let revoked = revoke(&two, &sid, &subject, by_sid);
            gate.until_blocked(1, || false).await;
            let issued = issue(&one, s, r);
            gate.until_blocked(2, || issued.is_finished()).await;
            gate.release();
            revoked.await.unwrap().unwrap();
            let refused = matches!(issued.await.unwrap().unwrap(), Resumed::Error { .. });
            left.push((by_sid, refused, codes_under(&one.db, &sid).await));
        }
        one.delete_client(&client_id).await.unwrap();
        assert_eq!(left, [(true, true, 0), (false, true, 0)]);
    }
}

#[tokio::test]
#[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
async fn concurrent_approvals_of_one_user_code_win_once_on_postgres() {
    const ROUNDS: usize = 10;
    let setup = crate::db::test_postgres_pool().await;
    let o = backend_on(&setup).await;
    let client_id = format!("device-approve-{}", uuid::Uuid::new_v4().simple());
    o.create_client(device_client(&client_id, clients::AUTH_NONE))
        .await
        .unwrap();
    let a = backend_on(&crate::db::test_postgres_pool().await).await;
    let b = backend_on(&crate::db::test_postgres_pool().await).await;

    let mut wins = Vec::new();
    let mut subjects = Vec::new();
    let mut grants = Vec::new();
    for _ in 0..ROUNDS {
        let issued = start_device(&o, &client_id, &["openid"]).await;
        let grants_before = grant_count(&setup, "alice").await + grant_count(&setup, "bob").await;
        let mut pending = Vec::new();
        for subject in ["alice", "bob"] {
            let s = accept_device(&o, &issued.user_code).await.unwrap();
            let consent = to_consent(&o, &s, subject, false).await;
            let r = accept_consent(&o, &consent, &["openid"], &[], false)
                .await
                .unwrap();
            pending.push((s, r));
        }
        let [(sa, ra), (sb, rb)] = &pending[..] else {
            unreachable!()
        };
        let (ea, eb) = tokio::join!(resume(&a, sa, ra), resume(&b, sb, rb));
        grants.push(
            grant_count(&setup, "alice").await + grant_count(&setup, "bob").await - grants_before,
        );
        let ends = [ea.unwrap(), eb.unwrap()];
        wins.push(
            ends.iter()
                .filter(|e| matches!(e, Resumed::Device(DeviceEnd::Approved)))
                .count(),
        );
        let winner = if matches!(ends[0], Resumed::Device(DeviceEnd::Approved)) {
            "alice"
        } else {
            "bob"
        };
        let code = device_code_row(&setup, &issued.device_code).await;
        subjects.push((winner, code.map(|c| c.subject)));
    }

    o.delete_client(&client_id).await.unwrap();
    assert!(wins.iter().all(|w| *w == 1), "{wins:?}");
    assert!(grants.iter().all(|g| *g == 1), "{grants:?}");
    assert!(
        subjects
            .iter()
            .all(|(winner, subject)| subject.as_deref() == Some(*winner)),
        "{subjects:?}"
    );
}

#[test]
fn a_stored_context_without_prompt_max_age_or_hint_still_loads() {
    let s: StoredOidcContext =
        serde_json::from_str(r#"{"acr_values":["aal2"],"login_hint":null,"ui_locales":null}"#)
            .unwrap();
    assert_eq!(s.acr_values, Some(vec!["aal2".to_string()]));
    assert!(s.prompt.is_empty());
    assert_eq!(s.max_age, None);
    assert_eq!(s.id_token_hint, None);
}

#[test]
fn stored_context_defaults_claims_for_old_rows() {
    let s: StoredOidcContext = serde_json::from_str(
        r#"{"acr_values":null,"login_hint":null,"ui_locales":null,"prompt":[],"max_age":null,"id_token_hint":null}"#,
    )
    .unwrap();
    assert_eq!(s.claims, ClaimsRequest::default());
}

#[tokio::test]
async fn claims_reach_the_login_and_consent_requests() {
    let o = backend().await;
    register(&o, "app").await;
    let json = r#"{"id_token":{"email":{"essential":true}},"userinfo":{"name":null}}"#;
    let s = start(
        &o,
        "app",
        &format!("&claims={}", crate::web::urlencode(json)),
    )
    .await;
    let login = o.get_login_request(&s.challenge).await.unwrap();
    let claims = login.oidc_context.unwrap().claims;
    assert_eq!(claims.id_token.keys().collect::<Vec<_>>(), ["email"]);
    assert!(claims.id_token["email"].essential);
    assert_eq!(claims.userinfo.keys().collect::<Vec<_>>(), ["name"]);

    let consent = to_consent(&o, &s, "alice", false).await;
    let consent = o.get_consent_request(&consent).await.unwrap();
    assert_eq!(consent.oidc_context.unwrap().claims, claims);
}

fn granted(id_token: &[&str], userinfo: &[&str], values: Value) -> GrantedClaims {
    GrantedClaims {
        names: crate::oauth::claims_request::ClaimNames {
            id_token: strings(id_token),
            userinfo: strings(userinfo),
        },
        userinfo: values.as_object().unwrap().clone(),
    }
}

async fn accept_with_claims(
    o: &NativeOAuth,
    consent: &str,
    claims: GrantedClaims,
) -> Result<RedirectTo> {
    o.accept_consent_request(
        consent,
        strings(&["openid"]),
        vec![],
        GrantPath::Interactive { remember: true },
        json!({}),
        Map::new(),
        claims,
    )
    .await
}

async fn start_with_claims(o: &NativeOAuth) -> Started {
    register(o, "app").await;
    let json = r#"{"id_token":{"email":null},"userinfo":{"name":null,"given_name":null}}"#;
    start(
        o,
        "app",
        &format!("&claims={}", crate::web::urlencode(json)),
    )
    .await
}

#[tokio::test]
async fn accept_consent_stores_granted_names_and_userinfo_claims() {
    let o = backend().await;
    let s = start_with_claims(&o).await;
    let consent = to_consent(&o, &s, "alice", true).await;
    accept_with_claims(
        &o,
        &consent,
        granted(
            &["email"],
            &["name", "given_name"],
            json!({"name": "Alice"}),
        ),
    )
    .await
    .unwrap();
    let id = s.id.clone();
    let r: Result<(String, String)> = async {
        Ok(db_interact!(o.db, |c| {
            oauth_consent_grants::table
                .find(id)
                .select((
                    oauth_consent_grants::granted_claims,
                    oauth_consent_grants::userinfo_claims,
                ))
                .first::<(String, String)>(c)
        })?)
    }
    .await;
    let (names, values) = r.unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&names).unwrap(),
        json!({"id_token": ["email"], "userinfo": ["name", "given_name"]})
    );
    assert_eq!(
        serde_json::from_str::<Value>(&values).unwrap(),
        json!({"name": "Alice"})
    );
}

#[tokio::test]
async fn accept_consent_refuses_a_claim_not_requested() {
    let o = backend().await;
    let s = start_with_claims(&o).await;
    let consent = to_consent(&o, &s, "alice", true).await;
    let before = flow_state(&o.db, &s.id).await;
    for claims in [
        granted(&["name"], &[], json!({})),
        granted(&[], &["email"], json!({})),
        granted(&[], &["name"], json!({"email": "alice@example.com"})),
        granted(&[], &[], json!({"name": "Alice"})),
    ] {
        let e = accept_with_claims(&o, &consent, claims.clone())
            .await
            .unwrap_err();
        assert_eq!(
            refusal(&e),
            Some(ChallengeError::ClaimNotRequested),
            "{claims:?}"
        );
        assert_eq!(flow_state(&o.db, &s.id).await, before);
    }
    assert_eq!(grant_count(&o.db, "alice").await, 0);
}

/// The claims and the refusals of a request with `organization_id` set to the user's own org.
#[tokio::test]
async fn a_grant_holds_the_bound_groups_or_the_client_gets_a_refusal() {
    use crate::oauth_client_metadata::{insert_form_created, set_claim_org, source};
    use crate::orgs::{self, Role, teams};

    let own = json!({ "id": "own-id", "slug": "own", "role": "owner", "name": "Own" });
    for (claim_org, broken, want) in [
        (None, None, Some(json!({ "groups": [] }))),
        (
            Some("own-id"),
            None,
            Some(json!({ "org": own, "groups": ["admins"] })),
        ),
        (None, Some("DROP TABLE oauth_client_metadata"), None),
        (None, Some("DROP TABLE organization_members"), None),
        (None, Some("DROP TABLE app_authorizations"), None),
    ] {
        let (_, state) = crate::oauth_native::test_support::token_app().await;
        let (o, db) = (&state.oauth, &state.db);
        o.create_client(OAuthClient {
            scope: Some("openid org groups".to_string()),
            ..client("app")
        })
        .await
        .unwrap();
        insert_form_created(
            db,
            "app",
            "op@example.com",
            orgs::DEFAULT_ORG_ID,
            None,
            source::ADMIN,
            Utc::now(),
        )
        .await
        .unwrap();
        orgs::create_org(db, "own-id", "own", "Own", None)
            .await
            .unwrap();
        orgs::db::add_member_race_safe(db, "alice", "own-id", Role::Owner)
            .await
            .unwrap();
        let team = teams::create_team(db, "own-id", "Admins", None)
            .await
            .unwrap();
        teams::add_member(db, "own-id", &team.id, "alice")
            .await
            .unwrap();
        if let Some(org) = claim_org {
            set_claim_org(db, "app", org, false).await.unwrap();
        }

        let raw = raw_query("app", "&organization_id=own")
            .replace("scope=openid+email", "scope=openid+org+groups");
        let s = start_raw(o, &raw, None).await;
        let consent = to_consent(o, &s, "alice", true).await;
        if let Some(statement) = broken {
            let ran: anyhow::Result<usize> = async {
                Ok(db_interact!(db, |c| {
                    diesel::sql_query(statement).execute(c)
                })?)
            }
            .await;
            ran.unwrap();
        }
        let scope = ["openid", "org", "groups"];
        crate::oauth::consent::allow(&state, &consent, "alice", &scope).await;

        let id = s.id.clone();
        let stored: anyhow::Result<(Vec<String>, Option<String>)> = async {
            Ok(db_interact!(db, |c| {
                let grants = oauth_consent_grants::table
                    .find(&id)
                    .select(oauth_consent_grants::id_token_claims)
                    .load(c)?;
                let error = oauth_authorize_requests::table
                    .find(&id)
                    .select(oauth_authorize_requests::error)
                    .first(c)?;
                Ok::<_, diesel::result::Error>((grants, error))
            })?)
        }
        .await;
        let (grants, error) = stored.unwrap();
        let grants: Vec<serde_json::Value> = grants
            .iter()
            .map(|c| serde_json::from_str(c).unwrap())
            .collect();
        if let Some(claims) = want {
            assert_eq!(grants, [claims], "{claim_org:?}");
            assert_eq!(error, None, "{claim_org:?}");
        } else {
            assert!(grants.is_empty(), "{broken:?}: {grants:?}");
            let error: serde_json::Value = serde_json::from_str(&error.unwrap()).unwrap();
            assert_eq!(error["error"], "temporarily_unavailable", "{broken:?}");
        }
    }
}
