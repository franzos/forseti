//! CIMD authorization shim (`GET /oauth2/authorize`) integration tests:
//! document validation rejections, non-CIMD passthrough, the admin-client
//! collision guard, Hydra's loopback port matching and the `localhost`
//! port-literal upsert that keeps a pending login's port, the warm-path
//! skip of the Hydra admin write, the golden-path flow (PKCE + RFC 8707
//! `resource=` + refresh-leg audience assertions), the ports of the retired
//! DCR suite's audience invariants (client-record-is-never-policy, the
//! no-metadata-row direct-Hydra client, resource_url provenance capture), and
//! the front proxy's discovery augmentation + redirect/cookie passthrough.
//!
//! Fixture CIMD documents are served from a tokio loopback listener inside
//! each test; `[oauth.cimd].allow_private_targets = true` in the playground
//! config lets the shim treat those `http://127.0.0.1:{port}/doc` URLs as
//! CIMD client_ids and fetch them past the SSRF guard.

use crate::common::*;
use reqwest::StatusCode;

// --- helpers local to this module -----------------------------------------

/// Serve a static CIMD document from a loopback listener; returns the doc URL,
/// which doubles as the client_id. `mutate` edits the Claude-shaped default
/// (whose `client_id` member echoes the URL exactly) before it is frozen.
async fn serve_cimd_doc(mutate: impl FnOnce(&mut serde_json::Value)) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture listener");
    let addr = listener.local_addr().expect("fixture addr");
    let url = format!("http://{addr}/doc");
    let mut doc = serde_json::json!({
        "client_id": url,
        "client_name": "integration-test-cimd",
        "redirect_uris": ["http://127.0.0.1/callback", "http://localhost/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    });
    mutate(&mut doc);
    let body = doc.to_string();
    let handler = move || {
        let body = body.clone();
        async move {
            (
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                body,
            )
        }
    };
    let app = axum::Router::new().route("/doc", axum::routing::get(handler));
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    url
}

/// Drive the shim without following redirects. Returns status, the Location
/// header (empty when absent) and the body.
async fn shim_authorize(client_id: &str, redirect_uri: &str) -> (StatusCode, String, String) {
    shim_authorize_scope(client_id, redirect_uri, "openid offline").await
}

/// [`shim_authorize`] with a caller-chosen `scope`.
async fn shim_authorize_scope(
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
) -> (StatusCode, String, String) {
    shim_authorize_scope_resource(client_id, redirect_uri, scope, None).await
}

/// [`shim_authorize_scope`] with an optional RFC 8707 `resource=`.
async fn shim_authorize_scope_resource(
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    resource: Option<&str>,
) -> (StatusCode, String, String) {
    let resource = resource
        .map(|r| format!("&resource={}", form_urlencode(r)))
        .unwrap_or_default();
    // Native validates the request once CIMD is done, and a CIMD client is public.
    let pkce = if is_native_oauth() {
        format!(
            "&code_challenge={}&code_challenge_method=S256",
            pkce_pair().1
        )
    } else {
        String::new()
    };
    let url = format!(
        "{PORTAL}/oauth2/authorize?client_id={}&response_type=code&scope={}\
         &redirect_uri={}&state=cimd-test{resource}{pkce}",
        form_urlencode(client_id),
        form_urlencode(scope),
        form_urlencode(redirect_uri)
    );
    let res = manual_redirect_client()
        .get(&url)
        .send()
        .await
        .expect("shim transport");
    let status = res.status();
    let location = res
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = res.text().await.unwrap_or_default();
    (status, location, body)
}

/// Status of a request CIMD lets through: a 302 on to Hydra's authorize endpoint, or on native a
/// 303 to the login page, or to the client with an authorization error.
fn proceeds_status() -> StatusCode {
    if is_native_oauth() {
        StatusCode::SEE_OTHER
    } else {
        StatusCode::FOUND
    }
}

/// Start of the `Location` of a request CIMD lets through and that validates.
fn proceeds_location() -> String {
    if is_native_oauth() {
        format!("{}/oauth/login?login_challenge=", oauth_issuer())
    } else {
        "/hydra/oauth2/auth".to_string()
    }
}

/// A loopback RFC 9728 protected-resource fixture.
pub(crate) struct Prm {
    /// `http://127.0.0.1:{port}{path}`, the registry row's resource.
    pub resource: String,
    pub scopes: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    pub hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Prm {
    pub fn hits(&self) -> usize {
        self.hits.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn advertise(&self, scope: &str) {
        self.scopes.lock().unwrap().push(scope.to_string());
    }
}

/// Serve `/.well-known/oauth-protected-resource{path}` on a loopback port.
/// The document names `doc_resource` (default: the fixture's own resource),
/// lists `authorization_servers` (default: Forseti's issuer) and advertises
/// a mutable `scopes_supported`.
pub(crate) async fn serve_prm(
    path: &str,
    doc_resource: Option<&str>,
    authorization_servers: Option<Vec<String>>,
    scopes: &[&str],
) -> Prm {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind prm listener");
    let addr = listener.local_addr().expect("prm addr");
    let resource = format!("http://{addr}{path}");
    let prm = Prm {
        resource: resource.clone(),
        scopes: std::sync::Arc::new(std::sync::Mutex::new(
            scopes.iter().map(|s| s.to_string()).collect(),
        )),
        hits: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    };
    let doc_resource = doc_resource.unwrap_or(&resource).to_string();
    let servers = authorization_servers.unwrap_or_else(|| vec![oauth_issuer().to_string()]);
    let (scopes, hits) = (prm.scopes.clone(), prm.hits.clone());
    let handler = move || {
        let body = serde_json::json!({
            "resource": doc_resource,
            "authorization_servers": servers,
            "scopes_supported": *scopes.lock().unwrap(),
        })
        .to_string();
        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async move {
            (
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                body,
            )
        }
    };
    let app = axum::Router::new().route(
        &format!("/.well-known/oauth-protected-resource{path}"),
        axum::routing::get(handler),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve prm fixture");
    });
    prm
}

fn unique_suffix() -> String {
    format!(
        "{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    )
}

async fn client_row_scopes(client_id: &str) -> Vec<String> {
    oauth_get_client_json(client_id).await["scope"]
        .as_str()
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

fn client_redirect_uris(client: &serde_json::Value) -> Vec<String> {
    client["redirect_uris"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

/// PKCE code_verifier + S256 code_challenge pair. Hydra enforces PKCE for
/// public clients, which every CIMD client is.
fn pkce_pair() -> (String, String) {
    use base64::Engine;
    use rand::RngExt;
    use sha2::Digest;
    let mut buf = [0u8; 32];
    rand::rng().fill(&mut buf);
    let verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf);
    let mut h = sha2::Sha256::new();
    h.update(verifier.as_bytes());
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(h.finalize());
    (verifier, challenge)
}

/// Full shim authorize URL for a browser-style (session-carrying) flow. Uses
/// the issuer's host (not `localhost`) so Hydra's CSRF cookie set on the
/// first `/hydra/oauth2/auth` hop rides along on the resumed one; on native
/// the issuer is the portal itself. The verifier is discarded — callers that
/// exchange the code use
/// [`shim_auth_url_with`] with a caller-held pair.
fn shim_auth_url(client_id: &str, redirect_uri: &str, state: &str) -> String {
    shim_auth_url_with(client_id, redirect_uri, state, &pkce_pair().1, "")
}

/// As [`shim_auth_url`], with a caller-held PKCE challenge and extra query
/// parameters (`&key=value`-shaped, or empty).
fn shim_auth_url_with(
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    challenge: &str,
    extra: &str,
) -> String {
    shim_auth_url_scoped(
        client_id,
        redirect_uri,
        state,
        challenge,
        "openid offline",
        extra,
    )
}

/// As [`shim_auth_url_with`], with a caller-chosen `scope`.
fn shim_auth_url_scoped(
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    challenge: &str,
    scope: &str,
    extra: &str,
) -> String {
    let origin = if is_native_oauth() {
        oauth_public()
    } else {
        "http://host.containers.internal:3000"
    };
    format!(
        "{origin}/oauth2/authorize?client_id={}&response_type=code\
         &scope={}&redirect_uri={}&state={state}\
         &code_challenge={challenge}&code_challenge_method=S256{extra}",
        form_urlencode(client_id),
        form_urlencode(scope),
        form_urlencode(redirect_uri),
    )
}

/// Exchange an authorization code at Hydra's token endpoint as a public
/// client: no client_secret, PKCE verifier only. Returns the parsed token
/// response JSON.
async fn exchange_code_public(
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
) -> serde_json::Value {
    let res = browser_client()
        .post(format!("{}/oauth2/token", oauth_public()))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("code", code),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .expect("token exchange transport");
    assert!(
        res.status().is_success(),
        "token exchange: status {} body {}",
        res.status(),
        res.text().await.unwrap_or_default()
    );
    res.json().await.expect("token body")
}

/// The `aud` claim of a decoded JWT as a list; absent/empty both come back
/// as an empty vec.
pub(crate) fn jwt_aud(claims: &serde_json::Value) -> Vec<String> {
    match &claims["aud"] {
        serde_json::Value::String(s) => vec![s.clone()],
        serde_json::Value::Array(a) => a
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

/// The `aud` of an access token whose grant holds no audience: empty from Hydra, the issuer from
/// the native server (RFC 9068 section 3).
fn unbound_aud() -> Vec<String> {
    if is_native_oauth() {
        vec![oauth_issuer().to_string()]
    } else {
        Vec::new()
    }
}

/// Best-effort cleanup of a shim-created Hydra client (URL-shaped id).
async fn cleanup_cimd_client(client_id: &str) {
    oauth_delete_client(client_id).await;
}

// --- tests ----------------------------------------------------------------

/// The document's `client_id` member must equal the fetched URL byte-for-byte.
#[tokio::test]
async fn cimd_document_client_id_mismatch_rejected() {
    assert!(portal_reachable().await);

    let url = serve_cimd_doc(|d| {
        d["client_id"] = serde_json::json!("https://claude.ai/oauth/other-doc");
    })
    .await;
    let (status, _loc, body) = shim_authorize(&url, "http://127.0.0.1:43210/callback").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert!(
        body.contains("client_id"),
        "rejection must name the client_id mismatch; got: {body}"
    );
}

/// v1 accepts public clients only: any auth method but "none" is refused.
#[tokio::test]
async fn cimd_confidential_doc_rejected() {
    assert!(portal_reachable().await);

    let url = serve_cimd_doc(|d| {
        d["token_endpoint_auth_method"] = serde_json::json!("client_secret_basic");
    })
    .await;
    let (status, _loc, body) = shim_authorize(&url, "http://127.0.0.1:43210/callback").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert!(
        body.contains("token_endpoint_auth_method"),
        "rejection must name the auth method; got: {body}"
    );
}

#[tokio::test]
async fn cimd_document_with_too_many_redirect_uris_is_rejected() {
    assert!(portal_reachable().await);

    let url = serve_cimd_doc(|d| {
        let uris: Vec<String> = (0..21)
            .map(|i| format!("http://127.0.0.1/callback{i}"))
            .collect();
        d["redirect_uris"] = serde_json::json!(uris);
    })
    .await;
    let (status, _loc, body) = shim_authorize(&url, "http://127.0.0.1:43210/callback0").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert!(
        body.contains("at most 20"),
        "rejection must name the redirect_uris cap; got: {body}"
    );
}

/// No auth method property means `none`, and `response_types` only needs to
/// contain `code`; the client is registered public with `["code"]` alone.
#[tokio::test]
async fn cimd_doc_without_auth_method_registers_a_public_code_client() {
    assert!(portal_reachable().await);

    let url = serve_cimd_doc(|d| {
        d.as_object_mut()
            .expect("doc object")
            .remove("token_endpoint_auth_method");
        d["response_types"] = serde_json::json!(["code", "token"]);
    })
    .await;
    let (status, location, body) = shim_authorize(&url, "http://127.0.0.1:43211/callback").await;
    assert_eq!(status, proceeds_status(), "body: {body}");
    assert!(location.starts_with(&proceeds_location()), "got {location}");

    let client = oauth_get_client_json(&url).await;
    assert_eq!(client["token_endpoint_auth_method"], "none", "{client}");
    assert_eq!(
        client["response_types"],
        serde_json::json!(["code"]),
        "{client}"
    );
    cleanup_cimd_client(&url).await;
}

/// A document offering both methods registers a public client, whose signed assertion is refused.
#[cfg(feature = "oauth-ory")]
#[tokio::test]
async fn cimd_client_offering_private_key_jwt_cant_authenticate_with_it() {
    use crate::oauth::client_assertion;
    assert!(portal_reachable().await);

    let (key, _) = client_assertion::rsa_key();
    let url = serve_cimd_doc(|d| {
        d["token_endpoint_auth_method"] = serde_json::json!("private_key_jwt");
        d["token_endpoint_auth_methods_supported"] = serde_json::json!(["none", "private_key_jwt"]);
        d["token_endpoint_auth_signing_alg"] = serde_json::json!("RS256");
        d["jwks_uri"] = serde_json::json!("https://client.example/jwks.json");
    })
    .await;
    let redirect = "http://127.0.0.1/callback";
    let (status, location, body) = shim_authorize(&url, redirect).await;
    assert!(status.is_redirection(), "{status} {location} {body}");
    assert_eq!(
        oauth_get_client_json(&url).await["token_endpoint_auth_method"],
        "none"
    );

    let form = [
        ("grant_type", "authorization_code"),
        ("code", "bogus"),
        ("redirect_uri", redirect),
        ("client_id", url.as_str()),
    ];
    let (status, answer) = client_assertion::token(&form, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["error"], "invalid_grant", "{answer}");

    let assertion = client_assertion::sign(&key, &url);
    let (status, answer) = client_assertion::token(&form, Some(&assertion)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    assert_eq!(answer["error"], "invalid_client", "{answer}");
    cleanup_cimd_client(&url).await;
}

/// A conventional (non-URL) client_id passes straight through to Hydra with
/// the query untouched — pre-registered clients never hit the CIMD machinery.
#[tokio::test]
async fn cimd_non_https_client_id_passes_through() {
    assert!(portal_reachable().await);

    let (status, location, body) = shim_authorize(
        "integration-test-cimd-passthrough",
        "http://127.0.0.1:5555/callback",
    )
    .await;
    if is_native_oauth() {
        // Unregistered and not URL-shaped: client validation answers, CIMD never runs.
        assert_eq!(status, StatusCode::SEE_OTHER, "body: {body}");
        assert!(
            location.starts_with("/error?error=invalid_client&"),
            "{location}, body: {body}"
        );
        return;
    }
    assert_eq!(status, StatusCode::FOUND, "body: {body}");
    assert!(
        location.starts_with("/hydra/oauth2/auth"),
        "passthrough must 302 to the fronted Hydra authorize endpoint; got {location}"
    );
    assert!(
        location.contains("client_id=integration-test-cimd-passthrough"),
        "query must ride through byte-identical; got {location}"
    );
}

/// Invariant D.2: a CIMD flow must never create or mutate a Hydra client whose
/// metadata row has `source != 'cimd'`. Seed an admin-sourced row for the
/// fixture URL (what `/admin/clients` create would write) and drive the shim.
#[tokio::test]
async fn cimd_cannot_overwrite_admin_client() {
    assert!(portal_reachable().await);

    let url = serve_cimd_doc(|_| {}).await;
    // Inserts an `oauth_client_metadata` row with `source = 'admin'` — the
    // same trust state an admin-created URL-named client carries.
    mark_client_verified(&url);

    let (status, _loc, body) = shim_authorize(&url, "http://127.0.0.1:43210/callback").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert!(
        body.contains("collides"),
        "rejection must name the collision; got: {body}"
    );
}

/// A metadata row without a client is completed by the next request. A client
/// without a row is refused until it is deleted.
#[tokio::test]
async fn cimd_completes_a_row_without_a_client_and_refuses_a_client_without_a_row() {
    assert!(portal_reachable().await);
    let redirect = "http://127.0.0.1/callback";

    let url = serve_cimd_doc(|_| {}).await;
    seed_cimd_metadata_row(&url);
    let (status, _loc, body) = shim_authorize(&url, redirect).await;
    assert_eq!(status, proceeds_status(), "body: {body}");
    assert!(read_client_cimd_doc_hash(&url).is_some(), "hash stored");

    delete_client_metadata(&url);
    let (status, _loc, body) = shim_authorize(&url, redirect).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert!(
        body.contains("an operator has to delete the client"),
        "got: {body}"
    );
    assert!(read_client_metadata_row(&url).is_none(), "no row written");

    oauth_delete_client(&url).await;
    let (status, _loc, body) = shim_authorize(&url, redirect).await;
    assert_eq!(status, proceeds_status(), "body: {body}");

    delete_client_metadata(&url);
    cleanup_cimd_client(&url).await;
}

/// Pins Hydra's RFC 8252 §7.3 port matching, bypassing the shim: any port on a
/// registered `127.0.0.1` or `[::1]` redirect reaches login, while `localhost`
/// is not port-matched, so the shim still stores `localhost` literals.
#[tokio::test]
async fn hydra_port_matches_ip_loopback_redirects_only() {
    assert!(portal_reachable().await);
    if is_native_oauth() {
        return;
    }

    let client_id = oauth_admin_create_public_client(
        "integration-test-hydra-loopback",
        "openid",
        &[
            "http://127.0.0.1/callback",
            "http://[::1]/callback",
            "http://localhost/callback",
        ],
        &[],
    )
    .await;
    let location = |redirect: String| {
        let client_id = client_id.clone();
        async move {
            let url = format!(
                "{}/oauth2/auth?client_id={client_id}&response_type=code&scope=openid\
                 &redirect_uri={}&state=hydra-loopback\
                 &code_challenge={}&code_challenge_method=S256",
                oauth_public(),
                form_urlencode(&redirect),
                pkce_pair().1
            );
            redirect_location(&url).await
        }
    };
    for host in ["127.0.0.1", "[::1]"] {
        let loc = location(format!("http://{host}:43311/callback")).await;
        assert!(
            loc.contains("/oauth/login?login_challenge="),
            "Hydra must port-match {host}; got {loc}"
        );
    }
    let loc = location("http://localhost:43311/callback".to_string()).await;
    assert!(
        loc.contains("redirect_uri") && !loc.contains("login_challenge="),
        "Hydra must not port-match localhost; got {loc}"
    );

    oauth_delete_client(&client_id).await;
}

/// The `Location` of a GET that is not followed, or empty.
async fn redirect_location(url: &str) -> String {
    let res = manual_redirect_client()
        .get(url)
        .send()
        .await
        .expect("authorize transport");
    res.headers()
        .get(reqwest::header::LOCATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

/// Drive the shim with PKCE and assert it proceeds; on Ory, also follow its
/// redirect to Hydra and assert Hydra accepts the redirect_uri and asks for login.
async fn assert_authorize_reaches_login(client_id: &str, redirect_uri: &str) {
    let res = manual_redirect_client()
        .get(shim_auth_url(client_id, redirect_uri, "cimd-loopback"))
        .send()
        .await
        .expect("shim transport");
    let status = res.status();
    let location = res
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = res.text().await.unwrap_or_default();
    assert_eq!(status, proceeds_status(), "{redirect_uri} body: {body}");
    assert!(
        location.starts_with(&proceeds_location()),
        "{redirect_uri}: got {location}"
    );
    if !is_native_oauth() {
        let hydra =
            redirect_location(&format!("http://host.containers.internal:3000{location}")).await;
        assert!(
            hydra.contains("/oauth/login?login_challenge="),
            "Hydra must accept {redirect_uri}; got {hydra}"
        );
    }
}

/// Overwrite `client_name` out of band; a cold-path upsert resets it from the document.
async fn set_warm_canary(client_id: &str) {
    #[cfg(feature = "oauth-ory")]
    {
        let patch = serde_json::json!([
            { "op": "replace", "path": "/client_name", "value": "cimd-warm-canary" }
        ]);
        let res = browser_client()
            .patch(format!(
                "{HYDRA_ADMIN}/admin/clients/{}",
                form_urlencode(client_id)
            ))
            .header("content-type", "application/json")
            .json(&patch)
            .send()
            .await
            .expect("hydra patch transport");
        assert!(res.status().is_success(), "canary patch: {}", res.status());
    }
    #[cfg(feature = "oauth-native")]
    oauth_set_client_name(client_id, "cimd-warm-canary").await;
}

/// An IP-literal loopback request on any port, also where the document names another one, is left
/// to Hydra's own port matching: the row holds exactly the document URIs, and Hydra accepts it.
#[tokio::test]
async fn cimd_ip_loopback_port_is_not_stored_and_hydra_accepts_it() {
    assert!(portal_reachable().await);

    let doc_uris = [
        "http://127.0.0.1/callback",
        "http://[::1]/callback",
        "http://localhost/callback",
        "http://127.0.0.1:33418/named",
    ];
    let url = serve_cimd_doc(|d| d["redirect_uris"] = serde_json::json!(doc_uris)).await;
    for redirect in [
        "http://127.0.0.1:43320/named",
        "http://127.0.0.1:43321/callback",
        "http://[::1]:43322/callback",
        "http://127.0.0.1:43323/callback",
    ] {
        assert_authorize_reaches_login(&url, redirect).await;
    }

    let uris = client_redirect_uris(&oauth_get_client_json(&url).await);
    assert_eq!(uris, doc_uris, "row must hold the document URIs only");

    cleanup_cimd_client(&url).await;
}

/// Hydra doesn't port-match `localhost`, so on Ory each fresh port's literal is
/// stored; native stores none. One requester keeps at most 8 live literals, so
/// its ninth port evicts its own oldest. A repeat flow on a stored port is
/// warm: no admin write. A query the document entry doesn't carry is refused.
#[tokio::test]
async fn cimd_localhost_port_literal_is_stored_and_capped() {
    assert!(portal_reachable().await);

    let url = serve_cimd_doc(|_| {}).await;
    let doc_uris = ["http://127.0.0.1/callback", "http://localhost/callback"];
    let literal = |port: u16| format!("http://localhost:{port}/callback");
    let ports: Vec<u16> = (43301..=43309).collect();
    for port in &ports {
        assert_authorize_reaches_login(&url, &literal(*port)).await;
    }

    let uris = client_redirect_uris(&oauth_get_client_json(&url).await);
    let mut expected: Vec<String> = doc_uris.iter().map(|u| u.to_string()).collect();
    if !is_native_oauth() {
        expected.extend(ports[1..].iter().map(|p| literal(*p)));
    }
    assert_eq!(
        uris, expected,
        "document URIs, then the requester's 8 newest"
    );

    if !is_native_oauth() {
        let (status, _, body) = shim_authorize(&url, "http://localhost:43310/callback?x=1").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("redirect_uri does not match"), "{body}");
    }

    set_warm_canary(&url).await;
    assert_authorize_reaches_login(&url, &literal(ports[8])).await;
    let client = oauth_get_client_json(&url).await;
    assert_eq!(
        client["client_name"].as_str(),
        Some("cimd-warm-canary"),
        "a repeat flow on a stored port must be warm"
    );
    assert_eq!(client_redirect_uris(&client), expected);

    cleanup_cimd_client(&url).await;
}

/// A login paused on one `localhost` port survives another address requesting
/// 40 new ports: that address only churns its own 8 literals, and the paused
/// flow completes with a code.
#[tokio::test]
async fn cimd_paused_localhost_login_survives_port_churn() {
    assert!(portal_reachable().await);

    let url = serve_cimd_doc(|_| {}).await;
    let literal = |port: u16| format!("http://localhost:{port}/callback");
    let paused = literal(43351);
    let user = register_test_user("cimd-churn").await;

    let auth_url = shim_auth_url(&url, &paused, "cimd-churn");
    let mut resp = user
        .manual_client
        .get(&auth_url)
        .send()
        .await
        .expect("authorize");
    let login_url = loop {
        let next = next_hop(resp).await.expect("authorize chain continues");
        if next.as_str().contains("login_challenge=") {
            break next;
        }
        resp = user.manual_client.get(next).send().await.expect("hop");
    };

    // Another source address on the loopback interface, so another requester.
    let other = reqwest::Client::builder()
        .local_address("127.0.0.2".parse::<std::net::IpAddr>().unwrap())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client on 127.0.0.2");
    for port in 43352..43392 {
        let res = other
            .get(shim_auth_url(&url, &literal(port), "cimd-churn-other"))
            .send()
            .await
            .expect("authorize from 127.0.0.2");
        assert_eq!(res.status(), proceeds_status(), "port {port}");
        if !is_native_oauth() {
            let uris = client_redirect_uris(&oauth_get_client_json(&url).await);
            assert!(uris.contains(&paused), "paused port evicted: {uris:?}");
            let churned = (43352..43392)
                .filter(|p| uris.contains(&literal(*p)))
                .count();
            assert!(churned <= 8, "127.0.0.2 holds {churned} literals");
        }
    }

    let (consent_challenge, csrf, _body) = drive_to_consent(&user.client, login_url.as_str()).await;
    let code = consent_accept_chase_code(
        &user.manual_client,
        &csrf,
        &consent_challenge,
        &["openid", "offline"],
        false,
    )
    .await;
    assert!(code.is_some(), "the paused flow must end with a code");

    cleanup_cimd_client(&url).await;
    user.cleanup().await;
}

/// Design B hard requirement: a remembered consent must never skip the
/// consent screen for a `source='cimd'` client, reviewed or not, and the
/// rendered page shows the client_id URL's host as the primary identity with
/// the self-asserted document name demoted to a secondary line. Only an
/// operator's review adds the badge.
#[tokio::test]
async fn cimd_consent_always_rendered_and_shows_host() {
    assert!(portal_reachable().await);

    let https_redirect = "https://app.example:8443/callback";
    let url = serve_cimd_doc(|d| {
        d["redirect_uris"]
            .as_array_mut()
            .expect("redirect_uris")
            .push(https_redirect.into());
    })
    .await;
    let redirect = "http://127.0.0.1:43377/callback";
    let user = register_test_user("cimd-consent-render").await;

    // First flow: land on the consent screen and accept with remember=true.
    let (consent_challenge, csrf, _body) = drive_to_consent(
        &user.client,
        &shim_auth_url(&url, redirect, "cimd-consent-1"),
    )
    .await;
    let code = consent_accept_chase_code(
        &user.manual_client,
        &csrf,
        &consent_challenge,
        &["openid", "offline"],
        true,
    )
    .await;
    assert!(code.is_some(), "remember=true accept must yield a code");

    // Second flow: Hydra now remembers the grant (skip=true), but an
    // unverified cimd client must still render the consent screen.
    let (_challenge2, _csrf2, body) = drive_to_consent(
        &user.client,
        &shim_auth_url(&url, redirect, "cimd-consent-2"),
    )
    .await;
    assert!(
        body.contains("Authorize 127.0.0.1"),
        "client_id URL host must render as the primary identity; got {} chars",
        body.len()
    );
    assert!(
        body.contains("integration-test-cimd"),
        "self-asserted client_name must render as the secondary line"
    );
    assert!(
        !body.contains("Reviewed by your administrator"),
        "an unreviewed cimd client must not wear the badge"
    );
    assert!(body.contains(UNREVIEWED_BANNER), "unreviewed cimd banner");
    assert!(
        body.contains(RETURN_TO_DEVICE),
        "a loopback redirect names this device"
    );

    // Third flow: an operator's review adds the badge and drops the banner,
    // but consent stays manual and the host stays the primary label.
    mark_cimd_client_verified(&url);
    let (_challenge3, _csrf3, body) = drive_to_consent(
        &user.client,
        &shim_auth_url(&url, redirect, "cimd-consent-3"),
    )
    .await;
    assert!(
        body.contains("Reviewed by your administrator"),
        "a reviewed cimd client wears the badge"
    );
    assert!(
        !body.contains(UNREVIEWED_BANNER),
        "a reviewed cimd client has no banner"
    );
    assert!(
        body.contains("Authorize 127.0.0.1"),
        "the host stays the primary identity"
    );
    assert!(
        !body.contains(r#"name="remember""#),
        "remember is never offered to a cimd client"
    );

    // An https redirect names its origin under the host.
    let (_challenge4, _csrf4, body) = drive_to_consent(
        &user.client,
        &shim_auth_url(&url, https_redirect, "cimd-consent-4"),
    )
    .await;
    assert!(
        body.contains("Authorize 127.0.0.1"),
        "the client_id host stays the lead"
    );
    assert!(
        body.contains("be sent back to https://app.example:8443."),
        "the redirect origin renders under the name"
    );
    assert!(!body.contains(RETURN_TO_DEVICE));

    cleanup_cimd_client(&url).await;
    user.cleanup().await;
}

/// An operator's verify through the admin handler keeps `source = cimd`, so the
/// detail page offers Revoke, consent shows the badge, and a revoke brings the
/// banner back.
#[tokio::test]
async fn operator_verify_and_revoke_of_a_cimd_client_drive_admin_and_consent() {
    assert!(portal_reachable().await);
    let admin = try_admin_signed_in_client()
        .await
        .expect("FORSETI_ADMIN_TEST_* must be set");

    let url = serve_cimd_doc(|_| {}).await;
    let redirect = "http://127.0.0.1:43377/callback";
    let user = register_test_user("cimd-admin-verify").await;
    let consent_body = |state: &'static str| {
        let user_client = user.client.clone();
        let auth = shim_auth_url(&url, redirect, state);
        async move { drive_to_consent(&user_client, &auth).await.2 }
    };

    let body = consent_body("cimd-admin-verify-1").await;
    assert!(body.contains(UNREVIEWED_BANNER), "unreviewed cimd banner");
    assert!(
        body.contains(RETURN_TO_DEVICE),
        "a loopback redirect names this device"
    );

    let show_url = format!("{PORTAL}/admin/clients/{}", form_urlencode(&url));
    let show = || async {
        admin
            .get(&show_url)
            .send()
            .await
            .expect("GET client show")
            .text()
            .await
            .expect("show body")
    };
    let post = |path: &'static str, body: String| {
        let admin = admin.clone();
        let target = format!("{show_url}/{path}");
        async move {
            let csrf = regex::Regex::new(r#"name="_csrf"\s+value="([^"]+)""#)
                .expect("csrf regex")
                .captures(&body)
                .map(|c| c[1].to_string())
                .expect("_csrf on client show");
            admin
                .post(target)
                .form(&[("_csrf", csrf.as_str()), ("confirm", "yes")])
                .send()
                .await
                .expect("POST verification");
        }
    };
    let revoke_link = format!("/admin/clients/{}/unverify", form_urlencode(&url));

    let body = show().await;
    assert!(
        !body.contains(&revoke_link),
        "an unreviewed cimd row offers Verify"
    );
    post("verify", body).await;
    assert_eq!(
        read_client_metadata_row(&url).map(|(v, s, _)| (v, s)),
        Some(("verified".to_string(), "cimd".to_string())),
        "an operator verify keeps source = cimd"
    );
    assert!(
        show().await.contains(&revoke_link),
        "a reviewed cimd row offers Revoke"
    );
    let body = consent_body("cimd-admin-verify-2").await;
    assert!(
        body.contains("Reviewed by your administrator"),
        "a reviewed cimd client wears the badge"
    );
    assert!(!body.contains(UNREVIEWED_BANNER), "no banner once reviewed");

    post("unverify", show().await).await;
    let body = consent_body("cimd-admin-verify-3").await;
    assert!(
        body.contains(UNREVIEWED_BANNER),
        "a revoke brings the banner back"
    );

    cleanup_cimd_client(&url).await;
    user.cleanup().await;
}

const UNREVIEWED_BANNER: &str = "This application has not been reviewed by an administrator.";
const RETURN_TO_DEVICE: &str = "be sent back to an app on this device.";

/// A CIMD client_id is a URL, so the authorized-apps revoke form has to carry
/// it as one encoded path segment; posting the action as rendered revokes.
#[tokio::test]
async fn cimd_grant_revokes_from_the_rendered_authorized_apps_form() {
    assert!(portal_reachable().await);

    let url = serve_cimd_doc(|_| {}).await;
    let redirect = "http://127.0.0.1:43377/callback";
    let user = register_test_user("cimd-revoke-form").await;

    let (consent_challenge, csrf, _body) = drive_to_consent(
        &user.client,
        &shim_auth_url(&url, redirect, "cimd-revoke-1"),
    )
    .await;
    let code = consent_accept_chase_code(
        &user.manual_client,
        &csrf,
        &consent_challenge,
        &["openid", "offline"],
        true,
    )
    .await;
    assert!(code.is_some(), "remember=true accept must yield a code");

    let page = |client: reqwest::Client| async move {
        client
            .get(format!("{PORTAL}/settings/authorized-apps"))
            .send()
            .await
            .expect("GET /settings/authorized-apps")
            .text()
            .await
            .unwrap_or_default()
    };
    let body = page(user.client.clone()).await;
    assert!(
        body.contains("<bdi>127.0.0.1</bdi>"),
        "the client_id host must title the cimd row"
    );
    assert!(
        body.contains("Calls itself “integration-test-cimd”"),
        "the document's name must sit under the host"
    );
    let prefix = "action=\"/settings/authorized-apps/";
    let start = body.find(prefix).expect("a revoke form for the cimd grant") + "action=\"".len();
    let action = &body[start..start + body[start..].find('"').expect("closing quote")];
    assert!(
        !action.contains("://"),
        "client_id must be percent-encoded in the action: {action}"
    );
    let csrf = extract_input_value(&body, "_csrf").expect("_csrf on authorized-apps page");

    let res = user
        .client
        .post(format!("{PORTAL}{action}"))
        .form(&[("_csrf", csrf.as_str())])
        .send()
        .await
        .expect("POST rendered revoke action");
    assert!(
        res.status().is_success() || res.status().is_redirection(),
        "revoke as rendered: {}",
        res.status()
    );
    assert!(
        !page(user.client.clone()).await.contains(prefix),
        "the cimd grant must be gone after revoke"
    );

    cleanup_cimd_client(&url).await;
    user.cleanup().await;
}

/// Warm path: a second identical flow (same cached document, redirect_uri
/// port-matching a row entry) must skip the Hydra admin write entirely. An
/// out-of-band `client_name` canary distinguishes skip from an idempotent
/// rewrite: a cold-path upsert would reset it from the document.
#[tokio::test]
async fn cimd_warm_path_skips_admin_write() {
    assert!(portal_reachable().await);

    let url = serve_cimd_doc(|_| {}).await;
    let redirect = "http://127.0.0.1:43399/callback";

    let (status, _loc, body) = shim_authorize(&url, redirect).await;
    assert_eq!(status, proceeds_status(), "first flow body: {body}");
    assert!(
        read_client_cimd_doc_hash(&url).is_some(),
        "first flow must store the document hash on the metadata row"
    );
    let uris_after_first = client_redirect_uris(&oauth_get_client_json(&url).await);

    set_warm_canary(&url).await;

    let (status, _loc, body) = shim_authorize(&url, redirect).await;
    assert_eq!(status, proceeds_status(), "second flow body: {body}");
    // No IP-literal loopback port is stored, so another port is warm as well.
    let (status, _loc, body) = shim_authorize(&url, "http://127.0.0.1:43400/callback").await;
    assert_eq!(status, proceeds_status(), "other-port flow body: {body}");

    let client = oauth_get_client_json(&url).await;
    assert_eq!(
        client["client_name"].as_str(),
        Some("cimd-warm-canary"),
        "warm path must not touch the Hydra row; a write would have reset the canary"
    );
    assert_eq!(
        client_redirect_uris(&client),
        uris_after_first,
        "redirect list must be unchanged after the identical second flow"
    );

    cleanup_cimd_client(&url).await;
}

/// Requested scopes outside the allowlist stay off the Hydra row, and a
/// request naming one is still warm once the row holds every allowed scope.
#[tokio::test]
async fn cimd_junk_scopes_stay_off_the_row() {
    assert!(portal_reachable().await);

    let url = serve_cimd_doc(|d| d["scope"] = serde_json::json!("cimdtest:doc")).await;
    let redirect = "http://127.0.0.1:43399/callback";
    let scope = "openid email junk:x";

    let (status, _loc, body) = shim_authorize_scope(&url, redirect, scope).await;
    assert_eq!(status, proceeds_status(), "first flow body: {body}");
    let row_scope = oauth_get_client_json(&url).await["scope"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let entries: Vec<&str> = row_scope.split_whitespace().collect();
    assert!(entries.contains(&"cimdtest:doc"), "{row_scope}");
    assert!(entries.contains(&"email"), "{row_scope}");
    assert!(!entries.contains(&"junk:x"), "{row_scope}");

    #[cfg(feature = "oauth-ory")]
    {
        let patch = serde_json::json!([
            { "op": "replace", "path": "/client_name", "value": "cimd-junk-canary" }
        ]);
        let res = browser_client()
            .patch(format!(
                "{HYDRA_ADMIN}/admin/clients/{}",
                form_urlencode(&url)
            ))
            .header("content-type", "application/json")
            .json(&patch)
            .send()
            .await
            .expect("hydra patch transport");
        assert!(res.status().is_success(), "canary patch: {}", res.status());
    }
    #[cfg(feature = "oauth-native")]
    oauth_set_client_name(&url, "cimd-junk-canary").await;

    let (status, _loc, body) = shim_authorize_scope(&url, redirect, scope).await;
    assert_eq!(status, proceeds_status(), "second flow body: {body}");
    assert_eq!(
        oauth_get_client_json(&url).await["client_name"].as_str(),
        Some("cimd-junk-canary"),
        "a request naming a dropped scope must take the warm path"
    );

    cleanup_cimd_client(&url).await;
}

/// The marquee CIMD flow, top to bottom: a fixture document on a loopback
/// port doubles as the URL client_id, PKCE auth-code runs through the shim
/// with RFC 8707 `resource=` naming an allow-listed resource, login+consent
/// complete programmatically, the code is exchanged as a public client, and
/// the JWT access token carries the granted `aud`. Then the **refresh** leg:
/// fosite re-validates the granted audience against the client record on
/// refresh (not on the code exchange), so the refreshed token only keeps its
/// `aud` because consent registered the granted audience onto the record.
#[tokio::test]
async fn cimd_golden_path_end_to_end() {
    assert!(portal_reachable().await);

    // Canonical form: `resource=https://mcp.test/` is granted without the
    // trailing slash.
    let resource = "https://mcp.test";
    let url = serve_cimd_doc(|_| {}).await;
    let redirect = "http://127.0.0.1:43411/callback";
    let user = register_test_user("cimd-golden").await;

    let (verifier, challenge) = pkce_pair();
    let auth_url = shim_auth_url_with(
        &url,
        redirect,
        "cimd-golden-1",
        &challenge,
        &format!("&resource={}", form_urlencode("https://mcp.test/")),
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

    // Consent is what registers the audience on the record, and only the
    // granted one — the refresh below breaks without it.
    #[cfg(feature = "oauth-ory")]
    assert_eq!(
        oauth_client_audience(&url).await,
        vec![resource.to_string()],
        "consent must register exactly the audience it granted"
    );
    // Native keeps the granted audience on the grant, which the refresh reads.
    #[cfg(feature = "oauth-native")]
    assert_eq!(
        oauth_grant_audiences(&url).await,
        vec![vec![resource.to_string()]],
        "consent must grant exactly the audience requested"
    );

    let token = exchange_code_public(&url, redirect, &code, &verifier).await;
    let access_token = token["access_token"].as_str().expect("access_token");
    let refresh_token = token["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_string();
    let claims = decode_jwt_claims(access_token);
    assert!(
        jwt_aud(&claims).iter().any(|a| a == resource),
        "access token must carry the granted audience; got {claims}"
    );
    let scope = token["scope"].as_str().unwrap_or_default();
    assert!(
        scope.contains("openid") && scope.contains("offline"),
        "granted scope must survive into the token response; got {scope:?}"
    );

    // Refresh as the same public client: the CIMD URL is the client_id, no
    // client secret.
    let res = browser_client()
        .post(format!("{}/oauth2/token", oauth_public()))
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", url.as_str()),
            ("refresh_token", refresh_token.as_str()),
        ])
        .send()
        .await
        .expect("refresh transport");
    assert!(
        res.status().is_success(),
        "refresh must keep the granted audience; status {} body {}",
        res.status(),
        res.text().await.unwrap_or_default()
    );
    let refreshed: serde_json::Value = res.json().await.expect("refresh body");
    let refreshed_access = refreshed["access_token"]
        .as_str()
        .expect("refreshed access_token");
    let refreshed_claims = decode_jwt_claims(refreshed_access);
    assert!(
        jwt_aud(&refreshed_claims).iter().any(|a| a == resource),
        "refreshed access token must still carry the audience; got {refreshed_claims}"
    );
    let refreshed_scope = refreshed["scope"].as_str().unwrap_or_default();
    assert!(
        refreshed_scope.contains("openid") && refreshed_scope.contains("offline"),
        "granted scope must survive the refresh; got {refreshed_scope:?}"
    );

    cleanup_cimd_client(&url).await;
    user.cleanup().await;
}

/// Regression: consent used to dedup the audience write against the
/// source-filtered policy view of the record, which is empty for every client
/// no operator created — so a CIMD client re-appended the same audience on
/// every consent and its record grew without bound.
#[tokio::test]
async fn repeat_consent_does_not_duplicate_the_client_audience() {
    assert!(portal_reachable().await);

    let resource = "https://mcp.test";
    let url = serve_cimd_doc(|_| {}).await;
    let redirect = "http://127.0.0.1:43433/callback";
    let user = register_test_user("cimd-audience-dup").await;

    for round in 0..2 {
        let (_verifier, challenge) = pkce_pair();
        let auth_url = shim_auth_url_with(
            &url,
            redirect,
            &format!("cimd-dup-{round}"),
            &challenge,
            &format!("&resource={}", form_urlencode(resource)),
        );
        let (consent_challenge, csrf, _body) = drive_to_consent(&user.client, &auth_url).await;
        consent_accept_chase_code(
            &user.manual_client,
            &csrf,
            &consent_challenge,
            &["openid", "offline"],
            false,
        )
        .await
        .expect("authorization code on callback URL");
    }

    #[cfg(feature = "oauth-ory")]
    assert_eq!(
        oauth_client_audience(&url).await,
        vec![resource.to_string()],
        "a repeat consent for the same resource must not re-append it"
    );
    #[cfg(feature = "oauth-native")]
    assert_eq!(
        oauth_grant_audiences(&url).await,
        vec![vec![resource.to_string()]; 2],
        "each consent grants the resource once"
    );

    cleanup_cimd_client(&url).await;
    user.cleanup().await;
}

/// Port of `dcr_client_cannot_grant_itself_a_self_written_audience`: a CIMD
/// client's Hydra record stays reachable out of band (admin API here,
/// standing in for any credential that can rewrite the record), and fosite
/// validates `audience=` against exactly that record — so a self-written
/// audience passes the authorize gate and consent is the only gate left.
/// An audience on a `source='cimd'` record is never operator policy, so the
/// token's `aud` must not carry it.
#[tokio::test]
async fn cimd_client_record_audience_is_never_policy() {
    assert!(portal_reachable().await);

    // Deliberately not in `allowed_resource_audiences`: the allow-list arm is
    // a ceiling for every client, so it would mask what this pins.
    let self_written = "https://evil.mcp.test";
    let url = serve_cimd_doc(|_| {}).await;
    let redirect = "http://127.0.0.1:43422/callback";
    let user = register_test_user("cimd-self-write").await;

    // Cold-path flow creates the Hydra row the audience is then written onto.
    let (status, _loc, body) = shim_authorize(&url, redirect).await;
    assert_eq!(status, proceeds_status(), "setup flow body: {body}");

    oauth_patch_client_audience(&url, &[self_written]).await;
    assert_eq!(
        oauth_client_audience(&url).await,
        vec![self_written.to_string()],
        "test setup: the record must carry the self-written audience"
    );

    let (verifier, challenge) = pkce_pair();
    let auth_url = shim_auth_url_with(
        &url,
        redirect,
        "cimd-self-write-2",
        &challenge,
        &format!("&audience={}", form_urlencode(self_written)),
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

    let token = exchange_code_public(&url, redirect, &code, &verifier).await;
    let claims = decode_jwt_claims(token["access_token"].as_str().expect("access_token"));
    assert!(
        !jwt_aud(&claims).iter().any(|a| a == self_written),
        "a cimd client's self-written audience must never reach the token; got {claims}"
    );

    cleanup_cimd_client(&url).await;
    user.cleanup().await;
}

/// Port of dcr.rs `client_registered_outside_forseti_gets_no_audience`: a
/// client created straight against Hydra's admin API (standing in for any
/// out-of-band path now that DCR is retired) declares its own audience and
/// leaves no `oauth_client_metadata` row. No row is not evidence an operator
/// chose that audience, so consent ignores the record just as it does a
/// `source='cimd'` one.
#[tokio::test]
async fn client_registered_outside_forseti_gets_no_audience() {
    assert!(portal_reachable().await);

    // Unlisted, for the same reason as in the test above.
    let self_declared = "https://outside-forseti.test/mcp";
    let redirect_uri = "http://127.0.0.1:5555/callback";

    let client_id = oauth_admin_create_public_client(
        "integration-test-direct-hydra",
        "openid",
        &[redirect_uri],
        &[self_declared],
    )
    .await;
    assert_eq!(
        oauth_client_audience(&client_id).await,
        vec![self_declared.to_string()],
        "test setup: the admin API honours a declared audience"
    );
    assert!(
        read_client_metadata_row(&client_id).is_none(),
        "test setup: bypassing Forseti must leave no metadata row"
    );

    let user = register_test_user("direct-hydra").await;
    let (verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "{}/oauth2/auth?client_id={client_id}\
         &response_type=code\
         &scope=openid\
         &redirect_uri={redirect_uri}\
         &state=direct-hydra\
         &audience={}\
         &code_challenge={challenge}\
         &code_challenge_method=S256",
        oauth_public(),
        form_urlencode(self_declared)
    );
    let (consent_challenge, csrf, _body) = drive_to_consent(&user.client, &auth_url).await;
    let code = consent_accept_chase_code(
        &user.manual_client,
        &csrf,
        &consent_challenge,
        &["openid"],
        false,
    )
    .await
    .expect("authorization code on callback URL");

    let token = exchange_code_public(&client_id, redirect_uri, &code, &verifier).await;
    let claims = decode_jwt_claims(token["access_token"].as_str().expect("access_token"));
    assert!(
        !jwt_aud(&claims).iter().any(|a| a == self_declared),
        "a client with no metadata row must not have its record trusted; got {claims}"
    );

    oauth_delete_client(&client_id).await;
    user.cleanup().await;
}

/// Port of dcr.rs `consent_captures_resource_url_from_request_url`: the lazy
/// `resource_url` provenance capture fires for every client with a metadata
/// row, CIMD included. Drive a flow with `?resource=` and assert the row got
/// stamped. Capture is provenance, not grant, so the resource needs no
/// registry row.
#[tokio::test]
async fn cimd_consent_captures_resource_url_from_request_url() {
    assert!(portal_reachable().await);

    let resource = "http://mcp.example.test/";
    let url = serve_cimd_doc(|_| {}).await;
    let redirect = "http://127.0.0.1:43444/callback";
    let user = register_test_user("cimd-resource-capture").await;

    let (verifier, challenge) = pkce_pair();
    let auth_url = shim_auth_url_with(
        &url,
        redirect,
        "cimd-resource-capture-1",
        &challenge,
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

    // Exchange so the flow completes end-to-end; the capture fires from the
    // consent POST, but a real RP always exchanges.
    let _token = exchange_code_public(&url, redirect, &code, &verifier).await;

    let (_audience, resource_url) =
        read_client_provenance(&url).expect("oauth_client_metadata row inserted by the CIMD shim");
    assert_eq!(
        resource_url.as_deref(),
        Some(resource),
        "consent flow must stamp resource_url from the `?resource=` query param"
    );

    cleanup_cimd_client(&url).await;
    user.cleanup().await;
}

/// Drive a full CIMD PKCE flow requesting RFC 8707 `resource=` and return
/// the access token's `aud`. Owns (and cleans up) its fixture doc, user and
/// the shim-created Hydra client; registry rows are the caller's business.
/// `pub(crate)`: the admin-UI registry tests (`resources_admin.rs`) reuse it.
pub(crate) async fn cimd_flow_aud(resource: &str, redirect_port: u16, tag: &str) -> Vec<String> {
    let url = serve_cimd_doc(|_| {}).await;
    let token = cimd_flow_token(
        &url,
        Some(resource),
        &["openid", "offline"],
        redirect_port,
        tag,
    )
    .await;
    let claims = decode_jwt_claims(token["access_token"].as_str().expect("access_token"));
    cleanup_cimd_client(&url).await;
    jwt_aud(&claims)
}

/// Drive a full PKCE flow for the CIMD client `url`, requesting and granting
/// `scope` with an optional `resource=`, and return the token response. Owns
/// (and cleans up) its user; the client is the caller's business.
async fn cimd_flow_token(
    url: &str,
    resource: Option<&str>,
    scope: &[&str],
    redirect_port: u16,
    tag: &str,
) -> serde_json::Value {
    let redirect = format!("http://127.0.0.1:{redirect_port}/callback");
    let user = register_test_user(tag).await;

    let (verifier, challenge) = pkce_pair();
    let extra = resource
        .map(|r| format!("&resource={}", form_urlencode(r)))
        .unwrap_or_default();
    let auth_url = shim_auth_url_scoped(
        url,
        &redirect,
        &format!("{tag}-1"),
        &challenge,
        &scope.join(" "),
        &extra,
    );
    let (consent_challenge, csrf, _body) = drive_to_consent(&user.client, &auth_url).await;
    let code =
        consent_accept_chase_code(&user.manual_client, &csrf, &consent_challenge, scope, false)
            .await
            .expect("authorization code on callback URL");
    let token = exchange_code_public(url, &redirect, &code, &verifier).await;
    user.cleanup().await;
    token
}

/// Task 11 arm swap: a resource enrolled ONLY in the registry — never in
/// `[oauth].allowed_resource_audiences` — binds into the token's `aud`.
#[tokio::test]
async fn registry_resource_binds_audience() {
    assert!(portal_reachable().await);

    let resource = "https://registry-only.mcp.test";
    seed_registry_resource(resource);
    // Explicit, in case a prior run left the shared row disabled.
    set_registry_resource_enabled(resource, true);

    let aud = cimd_flow_aud(resource, 43431, "cimd-registry-bind").await;
    delete_registry_resource(resource);
    assert!(
        aud.iter().any(|a| a == resource),
        "a registry-enrolled resource must bind into the audience; got {aud:?}"
    );
}

/// The same row disabled must deny the audience — `enabled` is the gate,
/// not mere row existence.
#[tokio::test]
async fn registry_disabled_resource_is_denied() {
    assert!(portal_reachable().await);

    let resource = "https://registry-only.mcp.test";
    seed_registry_resource(resource);
    set_registry_resource_enabled(resource, false);

    let aud = cimd_flow_aud(resource, 43432, "cimd-registry-disabled").await;
    delete_registry_resource(resource);
    assert_eq!(
        aud,
        unbound_aud(),
        "a disabled registry row must not bind an audience"
    );
}

/// Default deny survives the arm swap: a resource with no registry row at
/// all is dropped.
#[tokio::test]
async fn unregistered_resource_is_denied() {
    assert!(portal_reachable().await);

    let aud = cimd_flow_aud(
        "https://never-registered.mcp.test",
        43433,
        "cimd-registry-none",
    )
    .await;
    assert_eq!(
        aud,
        unbound_aud(),
        "an unregistered resource must not bind an audience"
    );
}

/// The running server imported the deprecated config entries at boot:
/// `https://mcp.test` (listed in the playground + CI config) must exist as
/// an enabled registry row created by `config-import`.
#[tokio::test]
async fn config_import_seeded_registry_rows() {
    assert!(portal_reachable().await);

    let (enabled, created_by) = read_registry_resource("https://mcp.test")
        .expect("boot import must have seeded a row for https://mcp.test");
    assert!(enabled, "the imported row must be enabled");
    assert_eq!(
        created_by, "config-import",
        "the imported row must be attributed to the config import"
    );
}

/// Design A: all three discovery surfaces — both path-insertion routes on the
/// portal origin and the passthrough's special case — serve Hydra's document
/// with the CIMD mutations, CORS `*`, and the issuer untouched.
#[tokio::test]
async fn front_proxy_discovery_is_augmented_with_cors() {
    skip_on_native_oauth!("the front proxy is not mounted on native OAuth");
    assert!(portal_reachable().await);

    for url in [
        format!("{PORTAL}/.well-known/oauth-authorization-server/hydra"),
        format!("{PORTAL}/.well-known/openid-configuration/hydra"),
        "http://host.containers.internal:3000/hydra/.well-known/openid-configuration".to_string(),
    ] {
        let res = browser_client()
            .get(&url)
            .send()
            .await
            .expect("discovery transport");
        assert!(res.status().is_success(), "{url}: status {}", res.status());
        let cors = res
            .headers()
            .get("access-control-allow-origin")
            .and_then(|h| h.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert_eq!(cors, "*", "{url}: discovery must be CORS-open");

        let doc: serde_json::Value = res.json().await.expect("discovery json");
        assert_eq!(
            doc["client_id_metadata_document_supported"],
            serde_json::json!(true),
            "{url}: must advertise CIMD support"
        );
        assert!(
            doc.get("registration_endpoint").is_none(),
            "{url}: registration_endpoint must be removed"
        );
        assert_eq!(
            doc["issuer"],
            serde_json::json!(oauth_issuer()),
            "{url}: issuer must stay Hydra's, byte-identical"
        );
    }
}

/// M0 lesson 1: the passthrough must behave like haproxy — hand Hydra's 3xx
/// to the caller unfollowed and let the (multi-valued) Set-Cookie ride
/// through, or Hydra's flow CSRF checks fail on the resumed hop.
#[tokio::test]
async fn front_proxy_forwards_cookies_and_does_not_follow_redirects() {
    skip_on_native_oauth!("the front proxy is not mounted on native OAuth");
    assert!(portal_reachable().await);

    let (client_id, _secret, redirect_uri) = oauth_create_test_client(&["openid"]).await;
    // Syntactically plausible but bogus flow: real client, throwaway state.
    let url = format!(
        "http://host.containers.internal:3000/hydra/oauth2/auth?client_id={}&response_type=code\
         &scope=openid&redirect_uri={}&state=front-proxy-bogus",
        form_urlencode(&client_id),
        form_urlencode(&redirect_uri),
    );
    let res = manual_redirect_client()
        .get(&url)
        .send()
        .await
        .expect("front proxy transport");
    assert!(
        res.status().is_redirection(),
        "Hydra's 3xx must surface unfollowed; got {}",
        res.status()
    );
    let set_cookies = res
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .count();
    assert!(
        set_cookies >= 1,
        "Hydra's Set-Cookie must ride through the proxy"
    );

    oauth_delete_client(&client_id).await;
}

/// Serve two CIMD documents from one loopback listener, so both share an
/// origin - which is what the per-host ceiling keys off. Returns the two doc
/// URLs, each self-referencing.
async fn serve_two_cimd_docs() -> (String, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture listener");
    let addr = listener.local_addr().expect("fixture addr");
    let (first, second) = (format!("http://{addr}/doc"), format!("http://{addr}/doc2"));

    let doc = |url: &str| {
        serde_json::json!({
            "client_id": url,
            "client_name": "integration-test-cimd-ceiling",
            "redirect_uris": ["http://127.0.0.1/callback", "http://localhost/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        })
        .to_string()
    };
    let (b1, b2) = (doc(&first), doc(&second));
    let serve = |body: String| {
        move || {
            let body = body.clone();
            async move {
                (
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    body,
                )
            }
        }
    };
    let app = axum::Router::new()
        .route("/doc", axum::routing::get(serve(b1)))
        .route("/doc2", axum::routing::get(serve(b2)));
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    (first, second)
}

/// The standing-count ceiling: once a host has used up its allowance, a
/// client_id the shim has never seen is refused, while one already registered
/// keeps authorizing. Rate limits bound the rate; this bounds the total, which
/// is what an unauthenticated caller with time would otherwise run away with.
#[tokio::test]
async fn cimd_refuses_a_new_client_past_the_per_host_ceiling() {
    assert!(portal_reachable().await);

    let (known, fresh) = serve_two_cimd_docs().await;
    let origin = known.trim_end_matches("/doc").to_string();

    // Register the first one for real, so it has both a Hydra client and a row.
    let (status, location, body) = shim_authorize(&known, "http://127.0.0.1/callback").await;
    assert!(
        status.is_redirection(),
        "first registration should pass: {status} {location} {body}"
    );

    // Fill the host's allowance (default 250) with rows on the same origin.
    let filler: Vec<String> = (0..250).map(|i| format!("{origin}/filler-{i}")).collect();
    for id in &filler {
        seed_cimd_metadata_row(id);
    }

    let (status, _, body) = shim_authorize(&fresh, "http://127.0.0.1/callback").await;
    assert_eq!(
        status.as_u16(),
        400,
        "a new client_id past the ceiling must be refused; body: {body}"
    );
    assert!(
        read_client_metadata_row(&fresh).is_none(),
        "a refused registration must not leave a metadata row"
    );
    assert!(
        oauth_client_field(&fresh, "client_id").await.is_none(),
        "a refused registration must not leave a Hydra client"
    );

    // The already-registered client is unaffected by the ceiling.
    let (status, location, body) = shim_authorize(&known, "http://127.0.0.1/callback").await;
    assert!(
        status.is_redirection(),
        "an already-registered client must keep working: {status} {location} {body}"
    );

    for id in &filler {
        delete_client_metadata(id);
    }
    delete_client_metadata(&known);
    oauth_delete_client(&known).await;
}

/// Deleting a CIMD client on `/admin/clients` drops its metadata row, so a
/// host at its ceiling gets the slot back.
#[tokio::test]
async fn deleting_a_cimd_client_frees_its_ceiling_slot() {
    assert!(portal_reachable().await);
    let admin = try_admin_signed_in_client()
        .await
        .expect("admin session: export FORSETI_ADMIN_TEST_EMAIL/PASSWORD/TOTP_SECRET");

    let (known, fresh) = serve_two_cimd_docs().await;
    let origin = known.trim_end_matches("/doc").to_string();

    let (status, location, body) = shim_authorize(&known, "http://127.0.0.1/callback").await;
    assert!(
        status.is_redirection(),
        "first registration should pass: {status} {location} {body}"
    );

    // `known` plus 249 fillers puts the host exactly at its allowance (default 250).
    let filler: Vec<String> = (0..249).map(|i| format!("{origin}/filler-{i}")).collect();
    for id in &filler {
        seed_cimd_metadata_row(id);
    }
    let (status, _, body) = shim_authorize(&fresh, "http://127.0.0.1/callback").await;
    assert_eq!(
        status.as_u16(),
        400,
        "the host must be at its ceiling before the delete; body: {body}"
    );

    let delete_url = format!("{PORTAL}/admin/clients/{}/delete", form_urlencode(&known));
    let res = admin
        .get(&delete_url)
        .send()
        .await
        .expect("GET delete-confirm");
    assert_eq!(res.status().as_u16(), 200, "delete-confirm status");
    let page = res.text().await.unwrap_or_default();
    let csrf = extract_csrf_form_token(&page).expect("csrf in confirm form");
    let res = admin
        .post(&delete_url)
        .form(&[("_csrf", csrf.as_str()), ("confirm", "yes")])
        .send()
        .await
        .expect("POST delete");
    assert!(res.status().is_success(), "delete status {}", res.status());
    assert!(
        read_client_metadata_row(&known).is_none(),
        "the admin delete must drop the metadata row"
    );

    let (status, location, body) = shim_authorize(&fresh, "http://127.0.0.1/callback").await;
    assert!(
        status.is_redirection(),
        "the freed slot must admit a new client_id: {status} {location} {body}"
    );

    for id in &filler {
        delete_client_metadata(id);
    }
    delete_client_metadata(&fresh);
    oauth_delete_client(&fresh).await;
}

/// A CIMD client's POSTed authorization request materializes the client like
/// a GET does, then goes on to Hydra as a GET carrying the form.
#[tokio::test]
async fn cimd_post_authorize_materializes_and_redirects_303() {
    assert!(portal_reachable().await);
    let client_id = serve_cimd_doc(|_| {}).await;
    let redirect = "http://127.0.0.1/callback";
    let (_verifier, challenge) = pkce_pair();
    let res = manual_redirect_client()
        .post(format!("{PORTAL}/oauth2/authorize"))
        .form(&[
            ("client_id", client_id.as_str()),
            ("response_type", "code"),
            ("scope", "openid offline"),
            ("redirect_uri", redirect),
            ("state", "cimd-post-test"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .await
        .expect("POST authorize");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let location = res
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_string();
    #[cfg(feature = "oauth-ory")]
    assert!(
        location.contains("/oauth2/auth?") && location.contains("state=cimd-post-test"),
        "the form rides the query: {location}"
    );
    // Native answers the POST with the same request as a GET, which resolves the client.
    #[cfg(feature = "oauth-native")]
    {
        assert!(
            location.starts_with(&format!("{}/oauth2/authorize?", oauth_issuer()))
                && location.contains("state=cimd-post-test"),
            "the form rides the query: {location}"
        );
        let res = manual_redirect_client()
            .get(&location)
            .send()
            .await
            .expect("GET authorize");
        assert_eq!(res.status(), proceeds_status());
        let next = res
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|h| h.to_str().ok())
            .unwrap_or_default();
        assert!(next.starts_with(&proceeds_location()), "{next}");
    }

    let row = oauth_get_client_json(&client_id).await;
    assert!(
        client_redirect_uris(&row).iter().any(|u| u == redirect),
        "the CIMD client is materialized: {row}"
    );

    cleanup_cimd_client(&client_id).await;
    delete_client_metadata(&client_id);
}

// --- registry scope discovery ---------------------------------------------

/// A registry row with an empty stored list learns a scope on demand: the
/// shim re-fetches the row's RFC 9728 document, stores the scope and unions
/// it onto the client. A second scope within the re-fetch window stays off.
#[tokio::test]
async fn registry_scope_is_discovered_on_demand_and_throttled() {
    assert!(portal_reachable().await);
    let sfx = unique_suffix();
    let (first, second) = (format!("cimdtest:{sfx}a"), format!("cimdtest:{sfx}b"));
    let prm = serve_prm("/mcp", None, None, &[&first]).await;
    seed_registry_resource(&prm.resource);
    let url = serve_cimd_doc(|_| {}).await;
    let redirect = "http://127.0.0.1:43461/callback";

    let (status, _loc, body) = shim_authorize_scope_resource(
        &url,
        redirect,
        &format!("openid {first}"),
        Some(&prm.resource),
    )
    .await;
    assert_eq!(status, proceeds_status(), "first flow body: {body}");
    assert_eq!(prm.hits(), 1);
    assert!(client_row_scopes(&url).await.contains(&first));
    assert_eq!(
        read_registry_resource_scopes(&prm.resource),
        Some(("corroborated".to_string(), first.clone()))
    );

    prm.advertise(&second);
    let (status, _loc, body) = shim_authorize_scope_resource(
        &url,
        redirect,
        &format!("openid {second}"),
        Some(&prm.resource),
    )
    .await;
    assert_eq!(status, proceeds_status(), "second flow body: {body}");
    assert_eq!(prm.hits(), 1, "a second re-fetch within the window");
    assert!(!client_row_scopes(&url).await.contains(&second));

    cleanup_cimd_client(&url).await;
    delete_registry_resource(&prm.resource);
}

/// A document that names another resource, or omits Forseti's issuer, is not
/// corroborated: its scopes stay off the client and out of the registry.
#[tokio::test]
async fn registry_scope_from_an_uncorroborated_document_is_refused() {
    assert!(portal_reachable().await);
    let sfx = unique_suffix();
    let scope = format!("cimdtest:{sfx}");
    let wrong_resource = serve_prm(
        "/mcp",
        Some("http://127.0.0.1:1/elsewhere"),
        None,
        &[&scope],
    )
    .await;
    let wrong_issuer = serve_prm(
        "/mcp",
        None,
        Some(vec!["https://other-issuer.example.com".to_string()]),
        &[&scope],
    )
    .await;
    let redirect = "http://127.0.0.1:43462/callback";
    for prm in [&wrong_resource, &wrong_issuer] {
        seed_registry_resource(&prm.resource);
        let url = serve_cimd_doc(|_| {}).await;
        let (status, _loc, body) = shim_authorize_scope_resource(
            &url,
            redirect,
            &format!("openid {scope}"),
            Some(&prm.resource),
        )
        .await;
        assert_eq!(status, proceeds_status(), "flow body: {body}");
        assert_eq!(prm.hits(), 1, "{}", prm.resource);
        assert!(!client_row_scopes(&url).await.contains(&scope));
        assert_eq!(
            read_registry_resource_scopes(&prm.resource),
            Some(("mismatch".to_string(), String::new()))
        );
        cleanup_cimd_client(&url).await;
        delete_registry_resource(&prm.resource);
    }
}

/// No `resource=`, an unregistered one, or a disabled row: no fetch, and the
/// scope is dropped.
#[tokio::test]
async fn registry_scope_needs_a_registered_enabled_resource() {
    assert!(portal_reachable().await);
    let sfx = unique_suffix();
    let scope = format!("cimdtest:{sfx}");
    let registered = serve_prm("/mcp", None, None, &[&scope]).await;
    let unregistered = serve_prm("/mcp", None, None, &[&scope]).await;
    seed_registry_resource(&registered.resource);
    set_registry_resource_enabled(&registered.resource, false);
    let redirect = "http://127.0.0.1:43463/callback";

    for resource in [
        None,
        Some(unregistered.resource.as_str()),
        Some(registered.resource.as_str()),
    ] {
        let url = serve_cimd_doc(|_| {}).await;
        let (status, _loc, body) =
            shim_authorize_scope_resource(&url, redirect, &format!("openid {scope}"), resource)
                .await;
        assert_eq!(status, proceeds_status(), "flow body: {body}");
        assert!(
            !client_row_scopes(&url).await.contains(&scope),
            "{resource:?}"
        );
        cleanup_cimd_client(&url).await;
    }
    assert_eq!(registered.hits() + unregistered.hits(), 0);
    delete_registry_resource(&registered.resource);
}

/// A stored registry scope is per resource: without `resource=` it is dropped.
#[tokio::test]
async fn stored_registry_scope_without_resource_is_dropped() {
    assert!(portal_reachable().await);
    let scope = format!("cimdtest:{}", unique_suffix());
    let prm = serve_prm("/mcp", None, None, &[&scope]).await;
    seed_registry_resource(&prm.resource);
    set_registry_resource_scopes(&prm.resource, &scope);
    let url = serve_cimd_doc(|_| {}).await;

    let (status, _loc, body) = shim_authorize_scope_resource(
        &url,
        "http://127.0.0.1:43464/callback",
        &format!("openid {scope}"),
        None,
    )
    .await;
    assert_eq!(status, proceeds_status(), "flow body: {body}");
    assert!(!client_row_scopes(&url).await.contains(&scope));
    assert_eq!(prm.hits(), 0);

    cleanup_cimd_client(&url).await;
    delete_registry_resource(&prm.resource);
}

/// A registry scope reaches the ceiling of a shared client through resource
/// A, and Hydra then accepts it for any request; consent grants it only on a
/// token whose audience is A.
#[tokio::test]
async fn registry_scope_is_granted_only_for_its_audience() {
    assert!(portal_reachable().await);
    let sfx = unique_suffix();
    let scope = format!("cimdtest:{sfx}a");
    let a = serve_prm("/mcp", None, None, &[&scope]).await;
    let b = serve_prm("/mcp", None, None, &[&format!("cimdtest:{sfx}b")]).await;
    seed_registry_resource(&a.resource);
    seed_registry_resource(&b.resource);
    let url = serve_cimd_doc(|_| {}).await;
    let requested = ["openid", "offline", scope.as_str()];
    let granted = |token: &serde_json::Value| -> Vec<String> {
        token["scope"]
            .as_str()
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_string)
            .collect()
    };

    let token = cimd_flow_token(&url, Some(&a.resource), &requested, 43465, "reg-down-a").await;
    assert!(granted(&token).contains(&scope), "{token}");
    assert!(client_row_scopes(&url).await.contains(&scope));

    let token = cimd_flow_token(&url, Some(&b.resource), &requested, 43465, "reg-down-b").await;
    assert!(!granted(&token).contains(&scope), "{token}");
    assert!(granted(&token).contains(&"openid".to_string()), "{token}");

    let token = cimd_flow_token(&url, None, &requested, 43465, "reg-down-none").await;
    assert!(!granted(&token).contains(&scope), "{token}");

    cleanup_cimd_client(&url).await;
    delete_registry_resource(&a.resource);
    delete_registry_resource(&b.resource);
}
