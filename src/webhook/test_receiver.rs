//! A loopback HTTP receiver for hook tests: records every request and answers from a script.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Uri};
use axum::response::Response;
use futures_util::future::BoxFuture;

/// One scripted answer.
#[derive(Clone, Debug)]
pub(crate) struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Reply {
    pub(crate) fn status(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: String::new(),
        }
    }

    pub(crate) fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub(crate) fn body(mut self, body: &str) -> Self {
        self.body = body.into();
        self
    }
}

/// One request as it arrived.
#[derive(Clone, Debug)]
pub(crate) struct Received {
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) headers: HeaderMap,
    pub(crate) body: String,
}

/// Work a test runs while a request is held, before it is answered.
type OnRequest = Arc<dyn Fn() -> BoxFuture<'static, ()> + Send + Sync>;

#[derive(Default)]
struct Inner {
    script: VecDeque<Reply>,
    received: Vec<Received>,
    on_request: Option<OnRequest>,
}

type Shared = Arc<Mutex<Inner>>;

/// Axum on `127.0.0.1:0`, any method and path.
pub(crate) struct Receiver {
    base: String,
    inner: Shared,
}

impl Receiver {
    /// Answers with `script` in order, then with an empty 200.
    pub(crate) async fn start(script: Vec<Reply>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        Self::serve(listener, base, script)
    }

    /// [`Receiver::start`] on the first address `localhost` resolves to, with `localhost` URLs, so
    /// a request goes through the client's DNS resolver.
    pub(crate) async fn start_on_localhost(script: Vec<Reply>) -> Self {
        let first = tokio::net::lookup_host("localhost:0")
            .await
            .unwrap()
            .next()
            .expect("localhost resolves");
        let listener = tokio::net::TcpListener::bind(first).await.unwrap();
        let base = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        Self::serve(listener, base, script)
    }

    fn serve(listener: tokio::net::TcpListener, base: String, script: Vec<Reply>) -> Self {
        let inner = Shared::default();
        inner.lock().expect("receiver lock").script = script.into();
        let app = Router::new().fallback(record).with_state(inner.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { base, inner }
    }

    /// The receiver's URL for `path`, which starts with `/`.
    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// Run `f` on every request before it is answered.
    #[cfg(feature = "identity-native")]
    pub(crate) fn on_request(
        &self,
        f: impl Fn() -> BoxFuture<'static, ()> + Send + Sync + 'static,
    ) {
        self.inner.lock().expect("receiver lock").on_request = Some(Arc::new(f));
    }

    pub(crate) fn received(&self) -> Vec<Received> {
        self.inner.lock().expect("receiver lock").received.clone()
    }
}

async fn record(
    State(inner): State<Shared>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (reply, on_request) = {
        let mut inner = inner.lock().expect("receiver lock");
        inner.received.push(Received {
            method,
            path: uri.path().to_string(),
            headers,
            body: String::from_utf8_lossy(&body).into_owned(),
        });
        let reply = inner
            .script
            .pop_front()
            .unwrap_or_else(|| Reply::status(200));
        (reply, inner.on_request.clone())
    };
    if let Some(f) = on_request {
        f().await;
    }
    let mut response = Response::builder().status(reply.status);
    for (name, value) in &reply.headers {
        response = response.header(name, value);
    }
    response.body(Body::from(reply.body)).unwrap()
}
