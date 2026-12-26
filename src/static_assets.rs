//! `static/` embedded via `include_dir!` so the binary is self-contained.
//! Whole-tree embed (not file-by-file) because logos are referenced
//! dynamically from templates as `/static/logos/{src}`.

use std::collections::HashMap;
use std::path::Path as FsPath;
use std::sync::LazyLock;

use axum::Router;
use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use include_dir::{Dir, include_dir};
use sha2::{Digest, Sha256};

use crate::state::AppState;

static STATIC_DIR: Dir = include_dir!("$CARGO_MANIFEST_DIR/static");

/// Quoted hex SHA-256 ETag per embedded file, keyed by `File::path()`.
static ETAGS: LazyLock<HashMap<&'static FsPath, String>> = LazyLock::new(|| {
    let mut etags = HashMap::new();
    collect_etags(&STATIC_DIR, &mut etags);
    etags
});

fn collect_etags(dir: &'static Dir<'static>, etags: &mut HashMap<&'static FsPath, String>) {
    for file in dir.files() {
        etags.insert(file.path(), etag_of(file.contents()));
    }
    for sub in dir.dirs() {
        collect_etags(sub, etags);
    }
}

fn etag_of(bytes: &[u8]) -> String {
    format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
}

pub(crate) fn router() -> Router<AppState> {
    Router::new().route("/static/{*path}", get(serve)).route(
        "/robots.txt",
        get(|headers| serve(Path("robots.txt".to_string()), headers)),
    )
}

async fn serve(Path(path): Path<String>, headers: HeaderMap) -> Response {
    let Some(file) = STATIC_DIR.get_file(&path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(etag) = ETAGS.get(file.path()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let etag = etag.as_str();

    if let Some(inm) = headers.get(header::IF_NONE_MATCH)
        && inm.as_bytes() == etag.as_bytes()
    {
        return (StatusCode::NOT_MODIFIED, [(header::ETAG, etag)]).into_response();
    }

    // Fonts are filename-versioned (cache forever); css/js/svg sit at stable URLs, so revalidate via ETag.
    let cache_control = if path.starts_with("fonts/") {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=3600"
    };

    let mime = mime_guess::from_path(&path).first_or_octet_stream();
    (
        [
            (header::CONTENT_TYPE, mime.as_ref()),
            (header::ETAG, etag),
            (header::CACHE_CONTROL, cache_control),
        ],
        file.contents(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use axum::http::HeaderValue;

    use super::*;

    async fn get(path: &str, if_none_match: Option<&str>) -> Response {
        let mut headers = HeaderMap::new();
        if let Some(v) = if_none_match {
            headers.insert(header::IF_NONE_MATCH, HeaderValue::from_str(v).unwrap());
        }
        serve(Path(path.to_string()), headers).await
    }

    #[tokio::test]
    async fn etag_is_the_quoted_sha256_and_a_match_is_304() {
        for path in ["theme.js", "logos/gitlab.svg"] {
            let on_disk =
                std::fs::read(format!("{}/static/{path}", env!("CARGO_MANIFEST_DIR"))).unwrap();
            let want = format!("\"{}\"", hex::encode(Sha256::digest(&on_disk)));

            let resp = get(path, None).await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            assert_eq!(resp.headers()[header::ETAG], want.as_str(), "{path}");
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            assert_eq!(body.as_ref(), on_disk.as_slice(), "{path}");

            let resp = get(path, Some(&want)).await;
            assert_eq!(resp.status(), StatusCode::NOT_MODIFIED, "{path}");
            assert_eq!(resp.headers()[header::ETAG], want.as_str(), "{path}");
        }
    }

    #[tokio::test]
    async fn robots_txt_allows_the_legal_and_org_pages_only() {
        use tower::ServiceExt as _;
        let secret: &[u8] = &[0x42; 32];
        let cfg = crate::config::AppConfig::test_fixture();
        let db = crate::db::test_pool().await;
        let secrets = crate::secrets::Secrets::single(secret);
        let identity = crate::backend::build_identity(&cfg, &db, &secrets);
        let app = router().with_state(AppState::for_test(cfg, db, identity, secret));
        let req = axum::http::Request::get("/robots.txt")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "text/plain");
        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            "User-agent: *\nAllow: /privacy\nAllow: /terms\nAllow: /imprint\nAllow: /o/\nDisallow: /\n"
        );
    }

    #[tokio::test]
    async fn unknown_asset_is_404() {
        assert_eq!(get("nope.js", None).await.status(), StatusCode::NOT_FOUND);
    }
}
