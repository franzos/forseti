//! Flow webhooks, `[[identity.hooks]]`: config checked at boot, Jsonnet bodies and their ctx.

use std::sync::Arc;

use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method};
use base64::Engine as _;
use serde_json::Value;

use crate::backend::identity::FlowKind;
use crate::config::{ApiKeyIn, HookAuthConfig, HookConfig, HookWhen, IdentityConfig, Redacted};
use crate::identity_native::NativeBackend;

pub(crate) mod body;
pub(crate) mod ctx;
pub(in crate::identity_native) mod deliver;

pub(crate) use body::Rendered;

/// Every configured hook, in config order.
#[derive(Debug, Default)]
pub(crate) struct Hooks(Vec<Hook>);

/// One checked `[[identity.hooks]]` entry.
#[derive(Debug)]
pub(crate) struct Hook {
    flow: FlowKind,
    when: HookWhen,
    methods: Vec<String>,
    url: String,
    method: Method,
    headers: Vec<(String, String)>,
    /// Jsonnet source, parsed again on every send: jrsonnet values are `!Send`.
    body: Option<Arc<str>>,
    auth: Option<Auth>,
    ignore_response: bool,
    can_interrupt: bool,
    hook_ref: String,
}

/// Credentials a hook call carries, resolved at boot.
#[derive(Debug)]
pub(crate) enum Auth {
    Basic {
        user: String,
        password: Redacted,
    },
    ApiKey {
        name: String,
        value: Redacted,
        in_: ApiKeyIn,
    },
}

/// Methods an `after` hook of `flow` may filter on.
fn methods_of(flow: FlowKind) -> &'static [&'static str] {
    match flow {
        FlowKind::Registration => &["password", "passkey", "oidc", "saml"],
        FlowKind::Login => &[
            "password",
            "passkey",
            "oidc",
            "saml",
            "code",
            "totp",
            "lookup_secret",
            "webauthn",
        ],
        FlowKind::Settings => &[
            "profile",
            "password",
            "totp",
            "lookup_secret",
            "webauthn",
            "passkey",
            "oidc",
        ],
        FlowKind::Recovery | FlowKind::Verification => &["code"],
    }
}

impl Hooks {
    /// Check every hook, read `*_env` secrets and evaluate each body against a sample ctx.
    pub(crate) fn load(cfg: &IdentityConfig) -> Result<Self, String> {
        Self::load_with(cfg, &|name| std::env::var(name).ok())
    }

    fn load_with(
        cfg: &IdentityConfig,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        let mut hooks: Vec<Hook> = Vec::with_capacity(cfg.hooks.len());
        for (i, c) in cfg.hooks.iter().enumerate() {
            let hook = Hook::load(c, env).map_err(|e| format!("identity.hooks[{i}]: {e}"))?;
            if let Some(j) = hooks.iter().position(|h| h.hook_ref == hook.hook_ref) {
                return Err(format!(
                    "identity.hooks[{i}]: same flow, when, url, method and methods as identity.hooks[{j}]."
                ));
            }
            hooks.push(hook);
        }
        Ok(Self(hooks))
    }

    /// The `before` hooks of `flow`.
    pub(crate) fn before(&self, flow: FlowKind) -> impl Iterator<Item = &Hook> {
        self.0
            .iter()
            .filter(move |h| h.flow == flow && h.when == HookWhen::Before)
    }

    /// The `after` hooks of `flow` that fire on `method`.
    pub(crate) fn after<'a>(
        &'a self,
        flow: FlowKind,
        method: &'a str,
    ) -> impl Iterator<Item = &'a Hook> {
        self.0.iter().filter(move |h| {
            h.flow == flow
                && h.when == HookWhen::After
                && (h.methods.is_empty() || h.methods.iter().any(|m| m == method))
        })
    }

    /// The hook a queued outbox row was written for.
    pub(crate) fn by_ref(&self, hook_ref: &str) -> Option<&Hook> {
        self.0.iter().find(|h| h.hook_ref == hook_ref)
    }
}

impl Hook {
    fn load(c: &HookConfig, env: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
        if c.response.parse {
            return Err("response.parse is not supported: there are no traits to rewrite.".into());
        }
        if c.can_interrupt && c.response.ignore {
            return Err("can_interrupt needs the response; remove response.ignore.".into());
        }
        if c.when == HookWhen::Before {
            if !c.methods.is_empty() {
                return Err(
                    "a before hook runs when the flow is created and takes no methods.".into(),
                );
            }
            if c.response.ignore {
                return Err("a before hook is always blocking; remove response.ignore.".into());
            }
        }
        let valid = methods_of(c.flow);
        if let Some(m) = c.methods.iter().find(|m| !valid.contains(&m.as_str())) {
            return Err(format!(
                "method {m:?} is not one of the {} methods: {}.",
                c.flow.path_segment(),
                valid.join(", ")
            ));
        }
        let url_ok = url::Url::parse(&c.url).is_ok_and(|u| {
            matches!(u.scheme(), "http" | "https") && u.host_str().is_some_and(|h| !h.is_empty())
        });
        if !url_ok {
            return Err(format!("url {:?} is not an http(s) URL.", c.url));
        }
        let method = Method::from_bytes(c.method.to_ascii_uppercase().as_bytes())
            .map_err(|_| format!("method {:?} is not an HTTP method.", c.method))?;
        for (name, value) in &c.headers {
            if HeaderName::from_bytes(name.as_bytes()).is_err()
                || HeaderValue::from_str(value).is_err()
            {
                return Err(format!("header {name:?} is not a valid HTTP header."));
            }
        }
        let auth = c.auth.as_ref().map(|a| resolve_auth(a, env)).transpose()?;
        let body = c.body.as_deref().map(body::read).transpose()?;
        if let Some(source) = &body {
            body::check(source, ctx::sample(c.flow, c.when))
                .map_err(|e| format!("body fails on a sample ctx: {e}"))?;
        }
        Ok(Self {
            flow: c.flow,
            when: c.when,
            methods: c.methods.clone(),
            hook_ref: hook_ref(c.flow, c.when, &c.url, &method, &c.methods),
            url: c.url.clone(),
            method,
            headers: c.headers.clone().into_iter().collect(),
            body: body.map(Arc::from),
            auth,
            ignore_response: c.response.ignore,
            can_interrupt: c.can_interrupt,
        })
    }
}

impl Hook {
    /// The request body: the template's output, or `ctx` as JSON without a template.
    pub(crate) async fn render(&self, ctx: Value) -> anyhow::Result<Rendered> {
        match &self.body {
            Some(source) => body::render(source.clone(), ctx).await,
            None => Ok(Rendered::Body(ctx.to_string())),
        }
    }

    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    pub(crate) fn method(&self) -> &Method {
        &self.method
    }

    pub(crate) fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    pub(crate) fn auth(&self) -> Option<&Auth> {
        self.auth.as_ref()
    }

    /// `response.ignore`: delivered through the webhook outbox.
    pub(crate) fn ignore_response(&self) -> bool {
        self.ignore_response
    }

    pub(crate) fn can_interrupt(&self) -> bool {
        self.can_interrupt
    }

    /// Stable id of the hook across restarts, kept on its outbox rows.
    pub(crate) fn hook_ref(&self) -> &str {
        &self.hook_ref
    }
}

impl NativeBackend {
    /// Resolves a queued hook row's `hook_ref` to the headers the webhook worker sends.
    pub(crate) fn hook_resolver(&self) -> crate::webhook::HookResolver {
        let hooks = self.hooks.clone();
        Arc::new(move |hook_ref| {
            hooks.by_ref(hook_ref).map(|h| crate::webhook::HookTarget {
                headers: h.headers().to_vec(),
                auth: auth_headers(h.auth()),
            })
        })
    }
}

/// The header `auth` adds, marked sensitive: `Authorization: Basic`, the API key's header, or
/// `Cookie: name=value`.
fn auth_headers(auth: Option<&Auth>) -> HeaderMap {
    let (name, value) = match auth {
        None => return HeaderMap::new(),
        Some(Auth::Basic { user, password }) => {
            let pair = format!("{user}:{}", &**password);
            let encoded = base64::engine::general_purpose::STANDARD.encode(pair);
            (AUTHORIZATION, format!("Basic {encoded}"))
        }
        Some(Auth::ApiKey { name, value, in_ }) => match in_ {
            ApiKeyIn::Header => match HeaderName::from_bytes(name.as_bytes()) {
                Ok(header) => (header, value.0.clone()),
                Err(_) => return HeaderMap::new(),
            },
            ApiKeyIn::Cookie => (COOKIE, format!("{name}={}", &**value)),
        },
    };
    let mut map = HeaderMap::new();
    // Names and values are checked at boot, so this never drops a header.
    if let Ok(mut value) = HeaderValue::from_str(&value) {
        value.set_sensitive(true);
        map.insert(name, value);
    }
    map
}

fn resolve_auth(a: &HookAuthConfig, env: &dyn Fn(&str) -> Option<String>) -> Result<Auth, String> {
    match a {
        HookAuthConfig::BasicAuth(b) => {
            // RFC 7617: the user-id can't contain a colon.
            if b.user.contains(':') || b.user.chars().any(char::is_control) {
                return Err(
                    "auth.config.user must not contain a colon or control characters.".into(),
                );
            }
            let password = secret(
                "password",
                b.password.as_ref(),
                b.password_env.as_deref(),
                env,
            )?;
            if password.chars().any(char::is_control) {
                return Err("auth.config.password must not contain control characters.".into());
            }
            Ok(Auth::Basic {
                user: b.user.clone(),
                password,
            })
        }
        HookAuthConfig::ApiKey(k) => {
            if HeaderName::from_bytes(k.name.as_bytes()).is_err() {
                return Err(format!(
                    "auth.config.name {:?} is not a valid name.",
                    k.name
                ));
            }
            let value = secret("value", k.value.as_ref(), k.value_env.as_deref(), env)?;
            let valid = match k.in_ {
                ApiKeyIn::Header => HeaderValue::from_str(&value).is_ok(),
                ApiKeyIn::Cookie => value.bytes().all(is_cookie_octet),
            };
            if !valid {
                return Err(format!(
                    "auth.config.value is not a valid {} value.",
                    match k.in_ {
                        ApiKeyIn::Header => "header",
                        ApiKeyIn::Cookie => "cookie",
                    }
                ));
            }
            Ok(Auth::ApiKey {
                name: k.name.clone(),
                value,
                in_: k.in_,
            })
        }
    }
}

/// RFC 6265 `cookie-octet`: no whitespace, controls, `"`, `,`, `;` or `\`.
fn is_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)
}

/// `key` inline or from the environment variable `key_env` names, exactly one, not empty.
fn secret(
    key: &str,
    inline: Option<&Redacted>,
    env_name: Option<&str>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Redacted, String> {
    match (inline, env_name) {
        (Some(_), Some(_)) => Err(format!("set auth.config.{key} or {key}_env, not both.")),
        (None, None) => Err(format!("set auth.config.{key} or {key}_env.")),
        (Some(v), None) if v.trim().is_empty() => {
            Err(format!("auth.config.{key} must not be empty."))
        }
        (Some(v), None) => Ok(v.clone()),
        (None, Some(name)) => match env(name) {
            Some(v) if !v.trim().is_empty() => Ok(Redacted(v)),
            _ => Err(format!(
                "auth.config.{key}_env names {name:?}, which is unset or empty."
            )),
        },
    }
}

/// Hex SHA-256 over the method count, then length-prefixed flow, when, url, method, sorted methods.
fn hook_ref(
    flow: FlowKind,
    when: HookWhen,
    url: &str,
    method: &Method,
    methods: &[String],
) -> String {
    use sha2::Digest as _;
    let when = match when {
        HookWhen::After => "after",
        HookWhen::Before => "before",
    };
    let mut hash = sha2::Sha256::new();
    let mut sorted: Vec<&str> = methods.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    let fixed = [flow.path_segment(), when, url, method.as_str()];
    hash.update((sorted.len() as u64).to_be_bytes());
    for part in fixed.into_iter().chain(sorted) {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    hex::encode(hash.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ApiKeyConfig, BasicAuthConfig, HookResponseConfig};

    fn hook(flow: FlowKind) -> HookConfig {
        HookConfig {
            flow,
            when: HookWhen::After,
            methods: Vec::new(),
            url: "https://hooks.example.com/h".into(),
            method: "POST".into(),
            headers: std::collections::BTreeMap::new(),
            body: None,
            auth: None,
            response: HookResponseConfig::default(),
            can_interrupt: false,
        }
    }

    fn load(hooks: Vec<HookConfig>) -> Result<Hooks, String> {
        let cfg = IdentityConfig {
            hooks,
            ..IdentityConfig::default()
        };
        Hooks::load_with(&cfg, &|name| {
            (name == "HOOK_SECRET").then(|| "from-env".into())
        })
    }

    fn base64_body(source: &str) -> Option<String> {
        Some(format!(
            "base64://{}",
            base64::engine::general_purpose::STANDARD.encode(source)
        ))
    }

    fn refused(c: HookConfig) -> String {
        load(vec![hook(FlowKind::Login), c]).unwrap_err()
    }

    #[test]
    fn boot_refuses_each_invalid_hook() {
        let cases: Vec<(HookConfig, &str)> = vec![
            (
                HookConfig {
                    response: HookResponseConfig {
                        ignore: false,
                        parse: true,
                    },
                    ..hook(FlowKind::Registration)
                },
                "response.parse is not supported",
            ),
            (
                HookConfig {
                    when: HookWhen::Before,
                    methods: vec!["password".into()],
                    ..hook(FlowKind::Login)
                },
                "a before hook runs when the flow is created and takes no methods",
            ),
            (
                HookConfig {
                    when: HookWhen::Before,
                    response: HookResponseConfig {
                        ignore: true,
                        parse: false,
                    },
                    ..hook(FlowKind::Login)
                },
                "a before hook is always blocking",
            ),
            (
                HookConfig {
                    methods: vec!["password".into(), "code".into()],
                    ..hook(FlowKind::Registration)
                },
                "method \"code\" is not one of the registration methods: password, passkey, oidc, saml.",
            ),
            (
                HookConfig {
                    methods: vec!["profile".into()],
                    ..hook(FlowKind::Login)
                },
                "method \"profile\" is not one of the login methods",
            ),
            (
                HookConfig {
                    methods: vec!["password".into()],
                    ..hook(FlowKind::Recovery)
                },
                "not one of the recovery methods: code.",
            ),
            (
                HookConfig {
                    url: "ftp://hooks.example.com/h".into(),
                    ..hook(FlowKind::Login)
                },
                "url \"ftp://hooks.example.com/h\" is not an http(s) URL.",
            ),
            (
                HookConfig {
                    url: "/relative".into(),
                    ..hook(FlowKind::Login)
                },
                "is not an http(s) URL",
            ),
            (
                HookConfig {
                    method: "PO ST".into(),
                    ..hook(FlowKind::Login)
                },
                "method \"PO ST\" is not an HTTP method.",
            ),
            (
                HookConfig {
                    headers: [("Bad Name".to_string(), "v".to_string())].into(),
                    ..hook(FlowKind::Login)
                },
                "header \"Bad Name\" is not a valid HTTP header.",
            ),
            (
                HookConfig {
                    body: Some("file:///nonexistent/forseti/body.jsonnet".into()),
                    ..hook(FlowKind::Login)
                },
                "body \"file:///nonexistent/forseti/body.jsonnet\" can't be read",
            ),
            (
                HookConfig {
                    body: Some("base64://not base64".into()),
                    ..hook(FlowKind::Login)
                },
                "body is not valid base64",
            ),
            (
                HookConfig {
                    body: base64_body("function(ctx) {"),
                    ..hook(FlowKind::Login)
                },
                "body fails on a sample ctx: syntax error",
            ),
            (
                HookConfig {
                    body: base64_body("function(ctx) { s: ctx.session.id }"),
                    ..hook(FlowKind::Registration)
                },
                "body fails on a sample ctx: ",
            ),
            (
                HookConfig {
                    body: base64_body("function(ctx) { id: ctx.identity.id }"),
                    when: HookWhen::Before,
                    ..hook(FlowKind::Login)
                },
                "body fails on a sample ctx: ",
            ),
            (
                HookConfig {
                    can_interrupt: true,
                    response: HookResponseConfig {
                        ignore: true,
                        parse: false,
                    },
                    ..hook(FlowKind::Login)
                },
                "can_interrupt needs the response; remove response.ignore.",
            ),
            (
                HookConfig {
                    auth: Some(HookAuthConfig::BasicAuth(BasicAuthConfig {
                        user: "u".into(),
                        password: Some("p".into()),
                        password_env: Some("HOOK_SECRET".into()),
                    })),
                    ..hook(FlowKind::Login)
                },
                "set auth.config.password or password_env, not both.",
            ),
            (
                HookConfig {
                    auth: Some(HookAuthConfig::ApiKey(ApiKeyConfig {
                        name: "X-Key".into(),
                        value: None,
                        value_env: Some("HOOK_UNSET".into()),
                        in_: ApiKeyIn::Header,
                    })),
                    ..hook(FlowKind::Login)
                },
                "auth.config.value_env names \"HOOK_UNSET\", which is unset or empty.",
            ),
            (
                HookConfig {
                    auth: Some(HookAuthConfig::ApiKey(ApiKeyConfig {
                        name: "X-Key".into(),
                        value: Some(" ".into()),
                        value_env: None,
                        in_: ApiKeyIn::Header,
                    })),
                    ..hook(FlowKind::Login)
                },
                "auth.config.value must not be empty.",
            ),
            (
                HookConfig {
                    auth: Some(HookAuthConfig::ApiKey(ApiKeyConfig {
                        name: "X Key".into(),
                        value: Some("v".into()),
                        value_env: None,
                        in_: ApiKeyIn::Header,
                    })),
                    ..hook(FlowKind::Login)
                },
                "auth.config.name \"X Key\" is not a valid name.",
            ),
        ];
        for (c, expected) in cases {
            let err = refused(c);
            assert!(
                err.starts_with("identity.hooks[1]: ") && err.contains(expected),
                "{expected}: {err}"
            );
        }
    }

    #[test]
    fn auth_secrets_are_checked_at_boot_without_echoing_them() {
        let api_key = |value: &str, in_| HookConfig {
            auth: Some(HookAuthConfig::ApiKey(ApiKeyConfig {
                name: "X-Key".into(),
                value: Some(value.into()),
                value_env: None,
                in_,
            })),
            ..hook(FlowKind::Login)
        };
        let basic = |user: &str, password: &str| HookConfig {
            auth: Some(HookAuthConfig::BasicAuth(BasicAuthConfig {
                user: user.into(),
                password: Some(password.into()),
                password_env: None,
            })),
            ..hook(FlowKind::Login)
        };
        for (c, secret, expected) in [
            (
                api_key("sec\nret", ApiKeyIn::Header),
                "sec\nret",
                "auth.config.value is not a valid header value.",
            ),
            (
                api_key("sec;ret", ApiKeyIn::Cookie),
                "sec;ret",
                "auth.config.value is not a valid cookie value.",
            ),
            (
                api_key("sec ret", ApiKeyIn::Cookie),
                "sec ret",
                "auth.config.value is not a valid cookie value.",
            ),
            (
                api_key("sec\u{7f}ret", ApiKeyIn::Cookie),
                "sec\u{7f}ret",
                "auth.config.value is not a valid cookie value.",
            ),
            (
                basic("forseti", "sec\rret"),
                "sec\rret",
                "auth.config.password must not contain control characters.",
            ),
            (
                basic("for\tseti", "secret"),
                "secret",
                "auth.config.user must not contain a colon or control characters.",
            ),
            (
                basic("for:seti", "secret"),
                "secret",
                "auth.config.user must not contain a colon or control characters.",
            ),
        ] {
            let err = refused(c);
            assert_eq!(err, format!("identity.hooks[1]: {expected}"));
            assert!(!err.contains(secret), "{err}");
        }
        assert!(load(vec![api_key("sec ret", ApiKeyIn::Header)]).is_ok());
        assert!(load(vec![api_key("a-b_c.d=e!", ApiKeyIn::Cookie)]).is_ok());
        assert!(load(vec![basic("forseti", "p@ss w:rd")]).is_ok());
    }

    #[test]
    fn boot_refuses_a_second_hook_with_the_same_ref() {
        let err = load(vec![
            HookConfig {
                methods: vec!["password".into(), "totp".into()],
                ..hook(FlowKind::Login)
            },
            HookConfig {
                method: "post".into(),
                methods: vec!["totp".into(), "password".into()],
                body: base64_body("function(ctx) {}"),
                ..hook(FlowKind::Login)
            },
        ])
        .unwrap_err();
        assert_eq!(
            err,
            "identity.hooks[1]: same flow, when, url, method and methods as identity.hooks[0]."
        );
    }

    #[test]
    fn one_endpoint_takes_a_hook_per_methods_filter() {
        let hooks = load(vec![
            HookConfig {
                methods: vec!["password".into()],
                body: base64_body("function(ctx) { via: 'password' }"),
                ..hook(FlowKind::Login)
            },
            HookConfig {
                methods: vec!["oidc".into()],
                body: base64_body("function(ctx) { via: 'oidc' }"),
                ..hook(FlowKind::Login)
            },
            hook(FlowKind::Login),
        ])
        .unwrap();
        let refs: std::collections::HashSet<_> = hooks.0.iter().map(Hook::hook_ref).collect();
        assert_eq!(refs.len(), 3);
        assert_eq!(hooks.after(FlowKind::Login, "oidc").count(), 2);
        let oidc = &hooks.0[1];
        assert!(std::ptr::eq(hooks.by_ref(oidc.hook_ref()).unwrap(), oidc));
    }

    #[test]
    fn a_cancelling_or_ctx_reading_body_passes_boot() {
        let hooks = load(vec![
            HookConfig {
                body: base64_body("function(ctx) error 'cancel'"),
                ..hook(FlowKind::Verification)
            },
            HookConfig {
                body: base64_body(
                    "function(ctx) { id: ctx.identity.id, aal: ctx.session.authenticator_assurance_level }",
                ),
                ..hook(FlowKind::Settings)
            },
            HookConfig {
                body: base64_body("function(ctx) { url: ctx.request_url, flow: ctx.flow.id }"),
                when: HookWhen::Before,
                ..hook(FlowKind::Registration)
            },
        ])
        .unwrap();
        assert_eq!(hooks.0.len(), 3);
    }

    #[test]
    fn hooks_match_on_flow_when_and_method() {
        let hooks = load(vec![
            HookConfig {
                url: "https://h/any".into(),
                ..hook(FlowKind::Login)
            },
            HookConfig {
                url: "https://h/password".into(),
                methods: vec!["password".into(), "totp".into()],
                ..hook(FlowKind::Login)
            },
            HookConfig {
                url: "https://h/before".into(),
                when: HookWhen::Before,
                ..hook(FlowKind::Login)
            },
            HookConfig {
                url: "https://h/settings".into(),
                ..hook(FlowKind::Settings)
            },
        ])
        .unwrap();
        fn urls<'a>(it: impl Iterator<Item = &'a Hook>) -> Vec<&'a str> {
            it.map(Hook::url).collect()
        }
        assert_eq!(
            urls(hooks.after(FlowKind::Login, "password")),
            ["https://h/any", "https://h/password"]
        );
        assert_eq!(
            urls(hooks.after(FlowKind::Login, "code")),
            ["https://h/any"]
        );
        assert_eq!(urls(hooks.before(FlowKind::Login)), ["https://h/before"]);
        assert!(hooks.before(FlowKind::Settings).next().is_none());
        assert!(hooks.after(FlowKind::Recovery, "code").next().is_none());

        let password = &hooks.0[1];
        assert_eq!(
            hooks.by_ref(password.hook_ref()).unwrap().url(),
            "https://h/password"
        );
        assert!(hooks.by_ref("0".repeat(64).as_str()).is_none());
    }

    #[test]
    fn hook_ref_is_a_stable_hash_of_flow_when_url_method_and_methods() {
        let r = |flow, when, url: &str, method: &Method, methods: &[&str]| {
            let methods: Vec<String> = methods.iter().map(|m| m.to_string()).collect();
            hook_ref(flow, when, url, method, &methods)
        };
        let (login, after, post) = (FlowKind::Login, HookWhen::After, &Method::POST);
        let base = r(login, after, "https://h/x", post, &[]);
        assert_eq!(
            base,
            "065984ea70d1fe004ea8354f7074d452c286905f37c3c5cb1004d481d7000ee9"
        );
        assert_eq!(
            r(login, after, "https://h/x", post, &["totp", "password"]),
            "5db72b8029c10c2894e180e994ade824a499468e84c9d8da390742b1ce2e0c2c"
        );
        assert_eq!(
            r(login, after, "https://h/x", post, &["password", "totp"]),
            r(login, after, "https://h/x", post, &["totp", "password"])
        );
        let differs = [
            r(FlowKind::Settings, after, "https://h/x", post, &[]),
            r(login, HookWhen::Before, "https://h/x", post, &[]),
            r(login, after, "https://h/y", post, &[]),
            r(login, after, "https://h/x", &Method::PUT, &[]),
            r(login, after, "https://h/x", post, &["password"]),
            r(login, after, "https://h/x", post, &[""]),
        ];
        assert!(differs.iter().all(|d| *d != base));
        // Length prefixes keep a boundary shift from colliding.
        assert_ne!(
            r(login, after, "https://h/xPOST", &Method::GET, &[]),
            r(
                login,
                after,
                "https://h/x",
                &Method::from_bytes(b"POSTGET").unwrap(),
                &[]
            ),
        );
        assert_ne!(
            r(login, after, "https://h/x", post, &["ab", "c"]),
            r(login, after, "https://h/x", post, &["a", "bc"]),
        );
    }

    #[test]
    fn accessors_carry_the_checked_config() {
        let hooks = load(vec![HookConfig {
            method: "put".into(),
            headers: [
                ("X-B".to_string(), "2".to_string()),
                ("X-A".to_string(), "1".to_string()),
            ]
            .into(),
            auth: Some(HookAuthConfig::BasicAuth(BasicAuthConfig {
                user: "forseti".into(),
                password: None,
                password_env: Some("HOOK_SECRET".into()),
            })),
            can_interrupt: true,
            ..hook(FlowKind::Login)
        }])
        .unwrap();
        let h = &hooks.0[0];
        assert_eq!(h.method(), Method::PUT);
        assert_eq!(
            h.headers(),
            [
                ("X-A".to_string(), "1".to_string()),
                ("X-B".to_string(), "2".to_string())
            ]
        );
        assert!(h.can_interrupt() && !h.ignore_response());
        let Some(Auth::Basic { user, password }) = h.auth() else {
            panic!("basic auth");
        };
        assert_eq!((user.as_str(), &**password), ("forseti", "from-env"));
        assert!(!format!("{h:?}").contains("from-env"));

        let async_hook = load(vec![HookConfig {
            response: HookResponseConfig {
                ignore: true,
                parse: false,
            },
            auth: Some(HookAuthConfig::ApiKey(ApiKeyConfig {
                name: "X-Key".into(),
                value: Some("inline".into()),
                value_env: None,
                in_: ApiKeyIn::Cookie,
            })),
            ..hook(FlowKind::Registration)
        }])
        .unwrap();
        let h = &async_hook.0[0];
        assert!(h.ignore_response());
        let Some(Auth::ApiKey { name, value, in_ }) = h.auth() else {
            panic!("api key");
        };
        assert_eq!(
            (name.as_str(), &**value, *in_),
            ("X-Key", "inline", ApiKeyIn::Cookie)
        );
    }

    #[tokio::test]
    async fn render_sends_ctx_as_json_without_a_body() {
        let hooks = load(vec![
            hook(FlowKind::Login),
            HookConfig {
                url: "https://h/templated".into(),
                body: base64_body("function(ctx) { flow_id: ctx.flow.id }"),
                ..hook(FlowKind::Login)
            },
        ])
        .unwrap();
        let ctx = serde_json::json!({ "flow": { "id": "f" }, "request_url": "u" });
        assert_eq!(
            hooks.0[0].render(ctx.clone()).await.unwrap(),
            Rendered::Body(r#"{"flow":{"id":"f"},"request_url":"u"}"#.into())
        );
        assert_eq!(
            hooks.0[1].render(ctx).await.unwrap(),
            Rendered::Body(r#"{"flow_id": "f"}"#.into())
        );
    }

    /// A hook as loaded, without the boot check, so a template can read any ctx field.
    fn templated(source: &str) -> Hook {
        Hook {
            body: Some(Arc::from(source)),
            ..load(vec![hook(FlowKind::Login)]).unwrap().0.remove(0)
        }
    }

    fn user_agent(ua: &str) -> Value {
        serde_json::json!({ "request_headers": { "User-Agent": [ua] } })
    }

    #[tokio::test]
    async fn parse_json_never_evaluates_ctx_strings() {
        let h = templated("function(ctx) std.parseJson(ctx.request_headers['User-Agent'][0])");
        let err = h
            .render(user_agent("local x = 2; x * x"))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("std.parseJson: invalid JSON"),
            "{err}"
        );
        let err = h.render(user_agent("error 'cancel'")).await.unwrap_err();
        assert!(
            err.to_string().contains("std.parseJson: invalid JSON"),
            "{err}"
        );
        assert_eq!(
            h.render(user_agent(r#"{"a": [1, "x"], "b": null}"#))
                .await
                .unwrap(),
            Rendered::Body(r#"{"a": [1,"x"],"b": null}"#.into())
        );
        let deep = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
        let err = h.render(user_agent(&deep)).await.unwrap_err();
        assert!(
            err.to_string().contains("recursion limit exceeded"),
            "{err}"
        );

        let nested = templated(
            "local f(x) = std.parseJson(x); function(ctx) { v: f(ctx.request_headers['User-Agent'][0]) }",
        );
        let err = nested.render(user_agent("1 + 1")).await.unwrap_err();
        assert!(
            err.to_string().contains("std.parseJson: invalid JSON"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn render_cancels_and_refuses_oversized_bodies() {
        let cancel = templated("function(ctx) if ctx.flow.id == 'f' then error 'cancel' else {}");
        let ctx = serde_json::json!({ "flow": { "id": "f" } });
        assert_eq!(cancel.render(ctx).await.unwrap(), Rendered::Cancel);
        let big = templated("function(ctx) std.repeat('a', 300000)");
        let err = big.render(serde_json::json!({})).await.unwrap_err();
        assert!(
            err.to_string().contains("more than the 262144 allowed"),
            "{err}"
        );
    }
}
