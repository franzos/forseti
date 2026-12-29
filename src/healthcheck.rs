//! `forseti healthcheck`: whether this host's Forseti answers on `[self].bind` and its Ory backends are ready.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::Context as _;
use futures_util::future::{FutureExt as _, LocalBoxFuture, join_all};

#[cfg(any(feature = "identity-ory", feature = "oauth-ory"))]
use crate::backend;
#[cfg(feature = "identity-ory")]
use crate::backend::IdentityBackend as _;
#[cfg(feature = "oauth-ory")]
use crate::backend::OAuthBackend as _;
use crate::config::AppConfig;

const TIMEOUT: Duration = Duration::from_secs(5);

/// Prints one line per failure to stderr; 0 when there is none, else 1.
pub async fn cli(cfg: &AppConfig) -> i32 {
    let failures = check(cfg, TIMEOUT).await;
    for failure in &failures {
        eprintln!("healthcheck: {failure}");
    }
    i32::from(!failures.is_empty())
}

/// The probes run concurrently, so `timeout` bounds them all and a hung one hides no other.
async fn check(cfg: &AppConfig, timeout: Duration) -> Vec<String> {
    let probes = [
        probe(
            "Forseti",
            &cfg.self_.bind,
            timeout,
            own_listener(&cfg.self_.bind).boxed_local(),
        ),
        #[cfg(feature = "identity-ory")]
        probe(
            "Kratos",
            &cfg.kratos.admin_url,
            timeout,
            async {
                backend::KratosBackend::from_config(cfg)
                    .health_ready()
                    .await
            }
            .boxed_local(),
        ),
        #[cfg(feature = "oauth-ory")]
        probe(
            "Hydra",
            &cfg.hydra.admin_url,
            timeout,
            async { backend::HydraBackend::from_config(cfg).health_ready().await }.boxed_local(),
        ),
    ];
    join_all(probes).await.into_iter().flatten().collect()
}

/// The failure as one line, `None` when `ready` succeeds in time.
async fn probe(
    name: &str,
    address: &str,
    timeout: Duration,
    ready: LocalBoxFuture<'_, anyhow::Result<()>>,
) -> Option<String> {
    let reason = match tokio::time::timeout(timeout, ready).await {
        Ok(Ok(())) => return None,
        Ok(Err(e)) => format!("{e:#}"),
        Err(_) => format!("no answer within {timeout:?}"),
    };
    let reason = reason.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(format!("{name} ({address}): {reason}"))
}

async fn own_listener(bind: &str) -> anyhow::Result<()> {
    let addr = bind.parse().context("invalid [self].bind value")?;
    let resp = reqwest::Client::builder()
        // Through `HTTP_PROXY`, loopback would mean the proxy's own host.
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()?
        .get(format!("http://{}/healthz", reachable(addr)))
        .send()
        .await?;
    let status = resp.status();
    anyhow::ensure!(status.is_success(), "/healthz returned {status}");
    Ok(())
}

/// A wildcard bind address as the loopback address of its family.
fn reachable(mut addr: SocketAddr) -> SocketAddr {
    if addr.ip().is_unspecified() {
        addr.set_ip(match addr {
            SocketAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            SocketAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    addr
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::StatusCode;
    use tokio::net::TcpListener;

    const AMPLE: Duration = Duration::from_secs(30);

    const CULPRITS: &[&str] = &[
        "Forseti",
        #[cfg(feature = "identity-ory")]
        "Kratos",
        #[cfg(feature = "oauth-ory")]
        "Hydra",
    ];

    async fn answering(status: StatusCode, body: &'static str) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().fallback(move || async move { (status, body) });
        tokio::spawn(async move { axum::serve(listener, app).await });
        addr
    }

    async fn closed() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    }

    /// Every address the check probes set to `addr`.
    fn all_at(addr: SocketAddr) -> AppConfig {
        let mut cfg = AppConfig::test_fixture();
        cfg.self_.bind = addr.to_string();
        #[cfg(feature = "identity-ory")]
        {
            cfg.kratos.admin_url = format!("http://{addr}");
        }
        #[cfg(feature = "oauth-ory")]
        {
            cfg.hydra.admin_url = format!("http://{addr}");
        }
        cfg
    }

    fn assert_names(failures: &[String], culprits: &[&str]) {
        assert_eq!(failures.len(), culprits.len(), "{failures:?}");
        for (failure, culprit) in failures.iter().zip(culprits) {
            assert!(failure.starts_with(&format!("{culprit} (")), "{failure}");
            assert!(!failure.contains('\n'), "{failure}");
        }
    }

    #[test]
    fn only_a_wildcard_bind_is_mapped_to_loopback() {
        for (bind, want) in [
            ("0.0.0.0:3000", "127.0.0.1:3000"),
            ("[::]:3000", "[::1]:3000"),
            ("127.0.0.1:8300", "127.0.0.1:8300"),
            ("10.0.0.5:3000", "10.0.0.5:3000"),
            ("[fd00::5]:3000", "[fd00::5]:3000"),
        ] {
            assert_eq!(reachable(bind.parse().unwrap()).to_string(), want);
        }
    }

    #[tokio::test]
    async fn passes_when_everything_answers() {
        let up = answering(StatusCode::OK, "ok").await;
        assert_names(&check(&all_at(up), AMPLE).await, &[]);
    }

    #[tokio::test]
    async fn names_forseti_when_only_forseti_is_down() {
        let mut cfg = all_at(answering(StatusCode::OK, "ok").await);
        cfg.self_.bind = closed().await.to_string();
        assert_names(&check(&cfg, AMPLE).await, &["Forseti"]);
    }

    #[cfg(feature = "identity-ory")]
    #[tokio::test]
    async fn names_kratos_when_only_kratos_is_down() {
        let mut cfg = all_at(answering(StatusCode::OK, "ok").await);
        cfg.kratos.admin_url = format!("http://{}", closed().await);
        assert_names(&check(&cfg, AMPLE).await, &["Kratos"]);
    }

    #[cfg(feature = "oauth-ory")]
    #[tokio::test]
    async fn names_hydra_when_only_hydra_is_down() {
        let mut cfg = all_at(answering(StatusCode::OK, "ok").await);
        cfg.hydra.admin_url = format!("http://{}", closed().await);
        assert_names(&check(&cfg, AMPLE).await, &["Hydra"]);
    }

    #[tokio::test]
    async fn an_error_status_is_a_one_line_failure() {
        let down = answering(
            StatusCode::SERVICE_UNAVAILABLE,
            "{\n  \"db\": \"down\"\n}\n",
        )
        .await;
        let failures = check(&all_at(down), AMPLE).await;
        assert_names(&failures, CULPRITS);
        assert!(failures.iter().all(|f| f.contains("503")), "{failures:?}");
    }

    #[tokio::test]
    async fn every_hung_service_is_named_within_one_timeout() {
        // Never accepted from: the kernel completes the connect, no answer follows.
        let hung = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = all_at(hung.local_addr().unwrap());
        let started = std::time::Instant::now();
        let failures = check(&cfg, Duration::from_secs(1)).await;
        assert!(started.elapsed() < Duration::from_millis(1900));
        assert_names(&failures, CULPRITS);
        assert!(failures.iter().all(|f| f.ends_with("no answer within 1s")));
    }

    #[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
    #[tokio::test]
    async fn a_hung_service_does_not_hide_the_others() {
        let hung = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = all_at(closed().await);
        cfg.kratos.admin_url = format!("http://{}", hung.local_addr().unwrap());
        let failures = check(&cfg, Duration::from_secs(1)).await;
        assert_names(&failures, CULPRITS);
    }

    #[tokio::test]
    async fn an_invalid_bind_is_a_failure() {
        let mut cfg = all_at(answering(StatusCode::OK, "ok").await);
        cfg.self_.bind = "localhost".into();
        let failures = check(&cfg, AMPLE).await;
        assert_names(&failures, &["Forseti"]);
        assert!(failures[0].contains("invalid [self].bind value"));
    }
}
