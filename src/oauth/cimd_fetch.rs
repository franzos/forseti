//! CIMD document fetcher: SSRF-guarded HTTP GET of a client_id metadata URL,
//! parsed into [`CimdDocument`], validated by `cimd::validate_doc` and only
//! then cached (bounded, per-entry TTL, single-flight, stale copy served on
//! transport and status errors). Redirect matching stays in `oauth::cimd`.

use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use moka::Expiry;
use moka::future::Cache;
use sha2::Digest;
use url::Url;

use crate::state::AppState;

/// Accepted client_id URL length cap; anything longer is attacker noise.
const MAX_URL_BYTES: usize = 512;
const DOC_LIMIT_BYTES: usize = 64 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const CACHE_ENTRIES: u64 = 1024;
const TTL_MIN_SECS: u64 = 60;
const TTL_MAX_SECS: u64 = 24 * 60 * 60;
const TTL_DEFAULT: Duration = Duration::from_secs(300);
/// How long past freshness a last-good document may still serve on fetch failure.
const STALE_GRACE: Duration = Duration::from_secs(60 * 60);

/// Parsed client metadata document. Absent `grant_types`/`response_types` take
/// their RFC 7591 defaults at parse time.
#[derive(Debug)]
pub struct CimdDocument {
    /// SHA-256 of the raw response body; drives the shim's warm-path skip.
    pub raw_hash: [u8; 32],
    pub client_id: String,
    pub client_name: Option<String>,
    pub client_uri: Option<String>,
    pub logo_uri: Option<String>,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    /// The one method resolved from `token_endpoint_auth_method` and
    /// `token_endpoint_auth_methods_supported` (draft section 5): a list that
    /// parses decides alone, `none` when it holds it, else its first entry;
    /// otherwise the singular value; `none` when the document has neither.
    pub token_endpoint_auth_method: String,
    /// Unioned into the Hydra row's scope ceiling at upsert time.
    pub scope: Option<String>,
}

#[derive(Debug, Clone)]
pub enum CimdFetchError {
    /// Rejected by the pre-flight SSRF/shape guard.
    UrlRejected(String),
    Transport(String),
    Status(u16),
    TooLarge,
    Invalid(String),
}

impl std::fmt::Display for CimdFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UrlRejected(m) => write!(f, "client_id URL rejected: {m}"),
            Self::Transport(m) => write!(f, "client metadata fetch failed: {m}"),
            Self::Status(s) => write!(f, "client metadata fetch returned HTTP {s}"),
            Self::TooLarge => f.write_str("client metadata document too large"),
            Self::Invalid(m) => write!(f, "client metadata document invalid: {m}"),
        }
    }
}

impl std::error::Error for CimdFetchError {}

#[derive(Clone)]
struct CachedDoc {
    doc: Arc<CimdDocument>,
    ttl: Duration,
}

struct PerEntryTtl;

impl Expiry<String, CachedDoc> for PerEntryTtl {
    fn expire_after_create(
        &self,
        _key: &String,
        value: &CachedDoc,
        _created_at: std::time::Instant,
    ) -> Option<Duration> {
        Some(value.ttl)
    }
}

type DocCache = Cache<String, CachedDoc>;

fn new_cache() -> DocCache {
    Cache::builder()
        .max_capacity(CACHE_ENTRIES)
        .expire_after(PerEntryTtl)
        .build()
}

static FRESH: LazyLock<DocCache> = LazyLock::new(new_cache);
/// Serve-stale design: last-good docs live in this second cache with entry
/// TTL = fresh TTL + grace — simpler than fetched_at bookkeeping per entry.
static LAST_GOOD: LazyLock<DocCache> = LazyLock::new(new_cache);

/// Fetch (or serve from cache) the client metadata document at `url`, the
/// parsed form of the request's `client_id`.
pub async fn fetch_document(
    state: &AppState,
    client_id: &str,
    url: &Url,
) -> Result<Arc<CimdDocument>, CimdFetchError> {
    fetch_with(
        &FRESH,
        &LAST_GOOD,
        client_id,
        url,
        state.cfg.oauth.cimd.allow_private_targets,
        FETCH_TIMEOUT,
    )
    .await
}

/// Cache-fronted fetch; `try_get_with` coalesces concurrent misses per key
/// into one network fetch. Split from [`fetch_document`] so tests can inject
/// isolated caches and a short timeout.
async fn fetch_with(
    fresh: &DocCache,
    last_good: &DocCache,
    client_id: &str,
    url: &Url,
    allow_private: bool,
    timeout: Duration,
) -> Result<Arc<CimdDocument>, CimdFetchError> {
    // Keyed by the raw client_id: `Url` lowercases the host, and a cached
    // document must never vouch for a client_id it was not validated against.
    let key = client_id.to_string();
    let loaded = fresh
        .try_get_with(key.clone(), async {
            let (doc, ttl) = fetch_once(url, allow_private, timeout).await?;
            super::cimd::validate_doc(&doc, client_id).map_err(CimdFetchError::Invalid)?;
            last_good
                .insert(
                    key.clone(),
                    CachedDoc {
                        doc: Arc::clone(&doc),
                        ttl: ttl + STALE_GRACE,
                    },
                )
                .await;
            Ok::<_, CimdFetchError>(CachedDoc { doc, ttl })
        })
        .await;
    match loaded {
        Ok(cached) => Ok(cached.doc),
        Err(e) if matches!(*e, CimdFetchError::Transport(_) | CimdFetchError::Status(_)) => {
            match last_good.get(&key).await {
                Some(stale) => {
                    tracing::warn!(url = %url, error = %e, "cimd: serving stale document after fetch failure");
                    Ok(stale.doc)
                }
                None => Err(Arc::unwrap_or_clone(e)),
            }
        }
        Err(e) => Err(Arc::unwrap_or_clone(e)),
    }
}

async fn fetch_once(
    url: &Url,
    allow_private: bool,
    timeout: Duration,
) -> Result<(Arc<CimdDocument>, Duration), CimdFetchError> {
    guard_url(url, allow_private)?;
    let client = crate::outbound::client(allow_private);
    let resp = crate::outbound::get_ok(client, url.as_str(), Some("application/json"), timeout)
        .await
        .map_err(CimdFetchError::from)?;
    // Draft section 6: only 200 is a document; `get_ok` passes any 2xx.
    if resp.status() != reqwest::StatusCode::OK {
        return Err(CimdFetchError::Status(resp.status().as_u16()));
    }
    let ttl = ttl_from_cache_control(
        resp.headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
    );
    let buf = crate::outbound::read_capped(resp, DOC_LIMIT_BYTES)
        .await
        .map_err(CimdFetchError::from)?;
    let doc = parse_document(&buf)?;
    Ok((Arc::new(doc), ttl))
}

impl From<crate::outbound::FetchError> for CimdFetchError {
    fn from(e: crate::outbound::FetchError) -> Self {
        use crate::outbound::FetchError as F;
        match e {
            F::Transport(m) => Self::Transport(m),
            F::Status(s) => Self::Status(s),
            F::TooLarge => Self::TooLarge,
        }
    }
}

/// Pre-flight shape + SSRF check on the client_id URL. IP-literal hosts are
/// checked here; domain hosts are re-checked at connect time by the
/// DNS-rebinding guard inside the shared `outbound` client.
fn guard_url(url: &Url, allow_private: bool) -> Result<(), CimdFetchError> {
    let reject = |m: &str| Err(CimdFetchError::UrlRejected(m.to_string()));
    if url.as_str().len() > MAX_URL_BYTES {
        return reject("client_id URL exceeds 512 bytes");
    }
    match url.scheme() {
        "https" => {}
        "http" if allow_private => {}
        _ => return reject("client_id URL must use https://"),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return reject("client_id URL must not embed credentials");
    }
    if url.fragment().is_some() {
        return reject("client_id URL must not carry a fragment");
    }
    match url.host() {
        None => return reject("client_id URL must include a host"),
        Some(_) if allow_private => {}
        Some(url::Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => {
            return reject("client_id URL host must not be a loopback address");
        }
        Some(url::Host::Ipv4(v4)) if crate::webhook::is_blocked_ip(IpAddr::V4(v4)) => {
            return reject("client_id URL host must not be a private or special-use IP");
        }
        Some(url::Host::Ipv6(v6)) if crate::webhook::is_blocked_ip(IpAddr::V6(v6)) => {
            return reject("client_id URL host must not be a private or special-use IP");
        }
        Some(_) => {}
    }
    Ok(())
}

/// Freshness TTL from `Cache-Control: max-age`, clamped to [60 s, 24 h];
/// absent or unparsable → 300 s.
fn ttl_from_cache_control(header: Option<&str>) -> Duration {
    let secs = header.and_then(|h| {
        h.split(',').find_map(|directive| {
            directive
                .trim()
                .to_ascii_lowercase()
                .strip_prefix("max-age=")?
                .trim()
                .parse::<u64>()
                .ok()
        })
    });
    match secs {
        Some(s) => Duration::from_secs(s.clamp(TTL_MIN_SECS, TTL_MAX_SECS)),
        None => TTL_DEFAULT,
    }
}

fn parse_document(raw: &[u8]) -> Result<CimdDocument, CimdFetchError> {
    #[derive(serde::Deserialize)]
    struct RawDoc {
        client_id: String,
        client_name: Option<String>,
        client_uri: Option<String>,
        logo_uri: Option<String>,
        #[serde(default)]
        redirect_uris: Vec<String>,
        grant_types: Option<Vec<String>>,
        response_types: Option<Vec<String>>,
        token_endpoint_auth_method: Option<String>,
        // A Value, so a malformed one defers to the singular instead of failing the document.
        token_endpoint_auth_methods_supported: Option<serde_json::Value>,
        scope: Option<String>,
    }
    let doc: RawDoc =
        serde_json::from_slice(raw).map_err(|e| CimdFetchError::Invalid(e.to_string()))?;
    let plural = doc
        .token_endpoint_auth_methods_supported
        .map(serde_json::from_value::<Vec<String>>);
    let token_endpoint_auth_method = match (plural, doc.token_endpoint_auth_method) {
        (Some(Ok(methods)), _) if methods.iter().any(|m| m == "none") => "none".to_string(),
        // Validation refuses anything but `none`; empty stands for an empty or malformed list.
        (Some(Ok(methods)), _) => methods.into_iter().next().unwrap_or_default(),
        (_, Some(method)) => method,
        (None, None) => "none".to_string(),
        (Some(Err(_)), None) => String::new(),
    };
    Ok(CimdDocument {
        raw_hash: sha2::Sha256::digest(raw).into(),
        client_id: doc.client_id,
        client_name: doc
            .client_name
            .map(|n| n.chars().take(super::cimd::MAX_CLIENT_NAME_CHARS).collect()),
        client_uri: doc.client_uri,
        logo_uri: doc.logo_uri,
        redirect_uris: doc.redirect_uris,
        grant_types: doc
            .grant_types
            .unwrap_or_else(|| vec!["authorization_code".to_string()]),
        response_types: doc
            .response_types
            .unwrap_or_else(|| vec!["code".to_string()]),
        token_endpoint_auth_method,
        scope: doc.scope,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn doc_json(client_id: &str) -> Vec<u8> {
        format!(r#"{{"client_id":"{client_id}","token_endpoint_auth_method":"none","redirect_uris":["http://localhost/cb"]}}"#)
            .into_bytes()
    }

    struct Fixture {
        url: Url,
        hits: Arc<AtomicUsize>,
        /// Status and body of the next response.
        response: Arc<std::sync::Mutex<(u16, Vec<u8>)>>,
    }

    impl Fixture {
        fn respond(&self, status: u16, body: Vec<u8>) {
            *self.response.lock().unwrap() = (status, body);
        }
    }

    /// Loopback fixture server counting hits; `body` gets the fixture URL.
    /// `chunked` streams the body in 1 KiB frames (no Content-Length) to
    /// exercise the streaming cap.
    async fn serve_fixture(
        body: impl FnOnce(&str) -> Vec<u8>,
        chunked: bool,
        delay: Duration,
        cache_control: Option<&'static str>,
    ) -> Fixture {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/doc", listener.local_addr().unwrap())).unwrap();
        let response = Arc::new(std::sync::Mutex::new((200, body(url.as_str()))));
        let hits = Arc::new(AtomicUsize::new(0));
        let (h, r) = (Arc::clone(&hits), Arc::clone(&response));
        let handler = move || {
            let h = Arc::clone(&h);
            let (status, body) = r.lock().unwrap().clone();
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(delay).await;
                let axum_body = if chunked {
                    let chunks: Vec<Result<Vec<u8>, std::io::Error>> =
                        body.chunks(1024).map(|c| Ok(c.to_vec())).collect();
                    axum::body::Body::from_stream(futures_util::stream::iter(chunks))
                } else {
                    axum::body::Body::from(body)
                };
                let mut resp = axum::http::Response::new(axum_body);
                *resp.status_mut() = axum::http::StatusCode::from_u16(status).unwrap();
                resp.headers_mut().insert(
                    axum::http::header::CONTENT_TYPE,
                    axum::http::HeaderValue::from_static("application/json"),
                );
                if let Some(cc) = cache_control {
                    resp.headers_mut().insert(
                        axum::http::header::CACHE_CONTROL,
                        axum::http::HeaderValue::from_static(cc),
                    );
                }
                resp
            }
        };
        let app = axum::Router::new().route("/doc", axum::routing::get(handler));
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Fixture {
            url,
            hits,
            response,
        }
    }

    /// [`fetch_with`] for a loopback `client_id` with the given caches.
    async fn get(
        caches: &(DocCache, DocCache),
        client_id: &str,
        timeout: Duration,
    ) -> Result<Arc<CimdDocument>, CimdFetchError> {
        let url = Url::parse(client_id).unwrap();
        fetch_with(&caches.0, &caches.1, client_id, &url, true, timeout).await
    }

    const FIVE_SECS: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn oversized_doc_rejected() {
        let fx = serve_fixture(
            |_| vec![b'a'; DOC_LIMIT_BYTES + 1024],
            true,
            Duration::ZERO,
            None,
        )
        .await;
        let caches = (new_cache(), new_cache());
        let err = get(&caches, fx.url.as_str(), FIVE_SECS).await.unwrap_err();
        assert!(matches!(err, CimdFetchError::TooLarge), "got: {err}");
    }

    #[tokio::test]
    async fn slow_doc_times_out() {
        let fx = serve_fixture(doc_json, false, Duration::from_secs(2), None).await;
        let caches = (new_cache(), new_cache());
        let err = get(&caches, fx.url.as_str(), Duration::from_millis(150))
            .await
            .unwrap_err();
        assert!(matches!(err, CimdFetchError::Transport(_)), "got: {err}");
    }

    #[tokio::test]
    async fn cache_hit_skips_second_fetch() {
        let fx = serve_fixture(doc_json, false, Duration::ZERO, None).await;
        let caches = (new_cache(), new_cache());
        let first = get(&caches, fx.url.as_str(), FIVE_SECS).await.unwrap();
        let second = get(&caches, fx.url.as_str(), FIVE_SECS).await.unwrap();
        assert_eq!(first.client_id, fx.url.as_str());
        assert_eq!(first.raw_hash, second.raw_hash);
        assert_eq!(fx.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn concurrent_calls_coalesce_to_one_fetch() {
        let fx = serve_fixture(doc_json, false, Duration::from_millis(100), None).await;
        let caches = (new_cache(), new_cache());
        let results = futures_util::future::join_all(
            (0..5).map(|_| get(&caches, fx.url.as_str(), FIVE_SECS)),
        )
        .await;
        assert!(results.iter().all(Result::is_ok));
        assert_eq!(fx.hits.load(Ordering::SeqCst), 1);
    }

    fn confidential_doc_json(client_id: &str) -> Vec<u8> {
        format!(r#"{{"client_id":"{client_id}","token_endpoint_auth_method":"client_secret_basic","redirect_uris":["http://localhost/cb"]}}"#)
            .into_bytes()
    }

    #[tokio::test]
    async fn invalid_doc_is_refetched_on_each_request() {
        let fx = serve_fixture(confidential_doc_json, false, Duration::ZERO, None).await;
        let caches = (new_cache(), new_cache());
        for _ in 0..2 {
            let err = get(&caches, fx.url.as_str(), FIVE_SECS).await.unwrap_err();
            assert!(matches!(err, CimdFetchError::Invalid(_)), "got: {err}");
        }
        assert_eq!(fx.hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_cached_doc_never_vouches_for_a_host_case_variant() {
        let fx = serve_fixture(|_| Vec::new(), false, Duration::ZERO, None).await;
        let port = fx.url.port().unwrap();
        let lower = format!("http://localhost:{port}/doc");
        fx.respond(200, doc_json(&lower));
        let caches = (new_cache(), new_cache());
        get(&caches, &lower, FIVE_SECS).await.unwrap();
        let upper = format!("http://LOCALHOST:{port}/doc");
        match get(&caches, &upper, FIVE_SECS).await {
            Err(CimdFetchError::Invalid(m)) => assert!(m.contains("client_id"), "got: {m}"),
            other => panic!("expected a client_id refusal, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn stale_copy_covers_status_errors_but_not_invalid_docs() {
        let fx = serve_fixture(doc_json, false, Duration::ZERO, None).await;
        let caches = (new_cache(), new_cache());
        let good = get(&caches, fx.url.as_str(), FIVE_SECS).await.unwrap();
        caches.0.invalidate(fx.url.as_str()).await;

        fx.respond(503, Vec::new());
        let stale = get(&caches, fx.url.as_str(), FIVE_SECS).await.unwrap();
        assert_eq!(stale.raw_hash, good.raw_hash);

        fx.respond(200, confidential_doc_json(fx.url.as_str()));
        let err = get(&caches, fx.url.as_str(), FIVE_SECS).await.unwrap_err();
        assert!(matches!(err, CimdFetchError::Invalid(_)), "got: {err}");

        fx.respond(503, Vec::new());
        let stale = get(&caches, fx.url.as_str(), FIVE_SECS).await.unwrap();
        assert_eq!(
            stale.raw_hash, good.raw_hash,
            "the invalid doc became the stale copy"
        );
    }

    #[tokio::test]
    async fn an_invalid_doc_is_never_the_stale_copy() {
        let fx = serve_fixture(confidential_doc_json, false, Duration::ZERO, None).await;
        let caches = (new_cache(), new_cache());
        let err = get(&caches, fx.url.as_str(), FIVE_SECS).await.unwrap_err();
        assert!(matches!(err, CimdFetchError::Invalid(_)), "got: {err}");

        fx.respond(503, Vec::new());
        match get(&caches, fx.url.as_str(), FIVE_SECS).await {
            Err(CimdFetchError::Status(503)) => {}
            other => panic!("expected Status(503), got: {other:?}"),
        }
    }

    const NON_200_SUCCESS: [u16; 4] = [201, 203, 204, 206];

    #[tokio::test]
    async fn a_success_status_other_than_200_is_refused() {
        let fx = serve_fixture(doc_json, false, Duration::ZERO, None).await;
        for status in NON_200_SUCCESS {
            fx.respond(status, doc_json(fx.url.as_str()));
            let caches = (new_cache(), new_cache());
            match get(&caches, fx.url.as_str(), FIVE_SECS).await {
                Err(CimdFetchError::Status(s)) if s == status => {}
                other => panic!("{status}: expected Status({status}), got: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_success_status_other_than_200_serves_the_stale_copy() {
        let fx = serve_fixture(doc_json, false, Duration::ZERO, None).await;
        let caches = (new_cache(), new_cache());
        let good = get(&caches, fx.url.as_str(), FIVE_SECS).await.unwrap();
        for status in NON_200_SUCCESS {
            caches.0.invalidate(fx.url.as_str()).await;
            fx.respond(status, confidential_doc_json(fx.url.as_str()));
            let stale = get(&caches, fx.url.as_str(), FIVE_SECS).await.unwrap();
            assert_eq!(stale.raw_hash, good.raw_hash, "{status}");
        }
    }

    const DOC_URL: &str = "https://client.example/doc";

    /// Parse and validate a minimal valid document with `extra` merged in.
    fn accept(extra: serde_json::Value) -> Result<CimdDocument, String> {
        let mut doc =
            serde_json::json!({"client_id": DOC_URL, "redirect_uris": ["http://localhost/cb"]});
        doc.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let parsed = parse_document(doc.to_string().as_bytes()).map_err(|e| e.to_string())?;
        crate::oauth::cimd::validate_doc(&parsed, DOC_URL)?;
        Ok(parsed)
    }

    fn method(extra: serde_json::Value) -> Result<String, String> {
        accept(extra).map(|d| d.token_endpoint_auth_method)
    }

    #[test]
    fn no_auth_method_property_means_none() {
        assert_eq!(method(serde_json::json!({})), Ok("none".to_string()));
    }

    #[test]
    fn plural_auth_methods_resolve_to_none_when_listed() {
        for list in [
            serde_json::json!(["none"]),
            serde_json::json!(["private_key_jwt", "none"]),
        ] {
            assert_eq!(
                method(serde_json::json!({
                    "token_endpoint_auth_methods_supported": list,
                    "jwks_uri": "https://client.example/jwks.json",
                })),
                Ok("none".to_string()),
            );
        }
    }

    #[test]
    fn a_malformed_plural_is_ignored_next_to_a_singular() {
        for plural in [
            serde_json::json!("none"),
            serde_json::json!([1]),
            serde_json::json!({"none": true}),
        ] {
            assert_eq!(
                method(serde_json::json!({
                    "token_endpoint_auth_method": "none",
                    "token_endpoint_auth_methods_supported": plural,
                })),
                Ok("none".to_string()),
            );
        }
    }

    #[test]
    fn a_malformed_plural_alone_is_refused() {
        for plural in [
            serde_json::json!("none"),
            serde_json::json!([1]),
            serde_json::json!({"none": true}),
        ] {
            let extra = serde_json::json!({"token_endpoint_auth_methods_supported": plural});
            let err = method(extra.clone()).unwrap_err();
            assert!(err.contains("token_endpoint_auth_method"), "{extra}: {err}");
        }
    }

    #[test]
    fn auth_methods_without_none_are_refused() {
        for extra in [
            serde_json::json!({
                "token_endpoint_auth_methods_supported": ["private_key_jwt"],
                "jwks_uri": "https://client.example/jwks.json",
            }),
            serde_json::json!({"token_endpoint_auth_methods_supported": []}),
            serde_json::json!({"token_endpoint_auth_method": "client_secret_basic"}),
            serde_json::json!({
                "token_endpoint_auth_method": "none",
                "token_endpoint_auth_methods_supported": ["private_key_jwt"],
                "jwks_uri": "https://client.example/jwks.json",
            }),
        ] {
            let err = method(extra.clone()).unwrap_err();
            assert!(err.contains("token_endpoint_auth_method"), "{extra}: {err}");
        }
    }

    #[test]
    fn a_plural_listing_none_wins_over_the_singular() {
        assert_eq!(
            method(serde_json::json!({
                "token_endpoint_auth_method": "private_key_jwt",
                "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
                "jwks_uri": "https://client.example/jwks.json",
            })),
            Ok("none".to_string()),
        );
    }

    #[test]
    fn response_types_need_code_among_them() {
        assert!(accept(serde_json::json!({"response_types": ["code", "token"]})).is_ok());
        assert!(accept(serde_json::json!({"response_types": ["token"]})).is_err());
        assert!(accept(serde_json::json!({"response_types": []})).is_err());
    }

    #[test]
    fn claude_code_document_is_accepted_as_published() {
        let raw = include_bytes!("../../tests/fixtures/cimd/claude-code-client-metadata.json");
        let doc = parse_document(raw).unwrap();
        crate::oauth::cimd::validate_doc(
            &doc,
            "https://claude.ai/oauth/claude-code-client-metadata",
        )
        .unwrap();
        assert_eq!(doc.token_endpoint_auth_method, "none");
        assert_eq!(doc.response_types, ["code"]);
        assert_eq!(doc.grant_types, ["authorization_code", "refresh_token"]);
        assert_eq!(
            doc.redirect_uris,
            ["http://localhost/callback", "http://127.0.0.1/callback"]
        );
        assert_eq!(doc.client_name.as_deref(), Some("Claude Code"));
    }

    #[tokio::test]
    async fn private_target_rejected_when_disallowed() {
        let (fresh, stale) = (new_cache(), new_cache());
        for raw in [
            "https://127.0.0.1:9/doc",
            "https://localhost/doc",
            "https://[::1]/doc",
        ] {
            let url = Url::parse(raw).unwrap();
            let err = fetch_with(&fresh, &stale, raw, &url, false, Duration::from_secs(1))
                .await
                .unwrap_err();
            assert!(
                matches!(err, CimdFetchError::UrlRejected(_)),
                "{raw} got: {err}"
            );
        }
    }

    #[tokio::test]
    async fn http_url_rejected_when_disallowed() {
        let (fresh, stale) = (new_cache(), new_cache());
        let raw = "http://client.example/doc";
        let url = Url::parse(raw).unwrap();
        let err = fetch_with(&fresh, &stale, raw, &url, false, Duration::from_secs(1))
            .await
            .unwrap_err();
        match err {
            CimdFetchError::UrlRejected(m) => assert!(m.contains("https"), "got: {m}"),
            other => panic!("expected UrlRejected, got: {other}"),
        }
    }

    #[test]
    fn guard_rejects_shape_violations() {
        let long = format!("https://client.example/{}", "a".repeat(600));
        for raw in [
            long.as_str(),
            "https://user:pass@client.example/doc",
            "https://user@client.example/doc",
            "https://client.example/doc#frag",
        ] {
            let url = Url::parse(raw).unwrap();
            assert!(guard_url(&url, true).is_err(), "should reject: {raw}");
        }
        let ok = Url::parse("https://client.example/doc?v=1").unwrap();
        assert!(guard_url(&ok, false).is_ok());
    }

    #[test]
    fn ttl_from_cache_control_clamps_and_defaults() {
        assert_eq!(ttl_from_cache_control(None), Duration::from_secs(300));
        assert_eq!(
            ttl_from_cache_control(Some("public, max-age=600")),
            Duration::from_secs(600)
        );
        assert_eq!(
            ttl_from_cache_control(Some("max-age=5")),
            Duration::from_secs(60)
        );
        assert_eq!(
            ttl_from_cache_control(Some("Max-Age=999999999")),
            Duration::from_secs(24 * 60 * 60)
        );
        assert_eq!(
            ttl_from_cache_control(Some("no-store")),
            Duration::from_secs(300)
        );
    }

    #[test]
    fn parse_document_applies_rfc7591_defaults() {
        let raw = doc_json(DOC_URL);
        let doc = parse_document(&raw).unwrap();
        assert_eq!(doc.grant_types, vec!["authorization_code"]);
        assert_eq!(doc.response_types, vec!["code"]);
        assert_eq!(doc.token_endpoint_auth_method, "none");
        assert_eq!(doc.raw_hash, <[u8; 32]>::from(sha2::Sha256::digest(&raw)));
        assert!(parse_document(b"[]").is_err());
        assert!(parse_document(b"{\"redirect_uris\":[]}").is_err());
    }

    #[test]
    fn parse_document_cuts_client_name_by_chars() {
        let raw = serde_json::json!({ "client_id": DOC_URL, "client_name": "ä".repeat(300) });
        let doc = parse_document(raw.to_string().as_bytes()).unwrap();
        assert_eq!(doc.client_name, Some("ä".repeat(128)));
    }
}
