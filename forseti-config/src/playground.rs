//! The playground's Kratos and Hydra files carry everything `init` writes.

use serde_json::Value;
use url::Url;

use crate::init::fixtures::rendered;
use crate::yamlutil::load_yaml;

/// Paths that may deviate; each matches from the end.
struct Allowed {
    /// Required in the playground, with its own value.
    dev_value: &'static [&'static str],
    /// Not required in the playground.
    init_only: &'static [&'static str],
}

const KRATOS: Allowed = Allowed {
    dev_value: &[
        "dsn",
        "secrets.cookie",
        "secrets.cipher",
        "secrets.pagination",
        "hashers.bcrypt.cost",
        "courier.smtp.connection_uri",
        "hooks[web_hook].config.auth.config.value",
    ],
    init_only: &[
        "session.cookie.name",
        // Would hide a dead audit webhook, which ends the other sessions too.
        "settings.after.password.hooks[revoke_active_sessions]",
    ],
};

const HYDRA: Allowed = Allowed {
    dev_value: &[
        "secrets.system",
        "oidc.subject_identifiers.pairwise.salt",
        "oauth2.expose_internal_errors",
    ],
    init_only: &["dsn", "secrets.cookie", "serve.cookies.names.session"],
};

/// The playground's own addresses, over https for the settings `init` adds then.
const PLAYGROUND_FLAGS: &[&str] = &[
    "--forseti-url=https://localhost:3000",
    "--kratos-public-url=https://localhost:4433",
    "--kratos-admin-url=http://kratos:4434",
    "--hydra-public-url=https://localhost:3000/hydra",
    "--hydra-admin-url=http://hydra:4445",
];

fn listed(paths: &[&str], path: &str) -> bool {
    paths.iter().any(|p| {
        path.strip_suffix(p)
            .is_some_and(|head| head.is_empty() || head.ends_with('.'))
    })
}

/// A scalar as compared: URLs without scheme and host.
fn normalized(v: &Value) -> Value {
    match v.as_str().and_then(|s| Url::parse(s).ok()) {
        Some(url) if url.has_authority() => {
            Value::from([url.path(), url.query().unwrap_or_default()].join("?"))
        }
        _ => v.clone(),
    }
}

fn item_path(path: &str, item: &Value) -> String {
    let name = ["hook", "id"].iter().find_map(|key| item[key].as_str());
    format!("{path}[{}]", name.unwrap_or_default())
}

/// What `init` writes and the playground lacks or sets differently; extra entries are fine.
fn deviations(
    init: &Value,
    playground: Option<&Value>,
    path: &str,
    allowed: &Allowed,
) -> Vec<String> {
    if listed(allowed.init_only, path) {
        return Vec::new();
    }
    match (init, playground) {
        (Value::Object(map), _) => map
            .iter()
            .flat_map(|(key, value)| {
                let path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                deviations(value, playground.and_then(|p| p.get(key)), &path, allowed)
            })
            .collect(),
        (_, None) => vec![format!("{path}: missing")],
        (_, Some(_)) if listed(allowed.dev_value, path) => Vec::new(),
        (Value::Array(items), Some(Value::Array(other))) if items.iter().any(Value::is_object) => {
            let mut rest = other.as_slice();
            items
                .iter()
                .map(|item| (item, item_path(path, item)))
                .filter(|(item, path)| {
                    if listed(allowed.init_only, path) {
                        return false;
                    }
                    let same = |o| deviations(item, Some(o), path, allowed).is_empty();
                    let Some(at) = rest.iter().position(same) else {
                        return true;
                    };
                    rest = &rest[at + 1..];
                    false
                })
                .map(|(item, path)| format!("{path}: missing, different or out of order: {item}"))
                .collect()
        }
        (Value::Array(items), Some(Value::Array(other))) => {
            let set = |items: &[Value]| {
                let mut all: Vec<_> = items.iter().map(|v| normalized(v).to_string()).collect();
                all.sort();
                all.dedup();
                all
            };
            let (ours, theirs) = (set(items), set(other));
            if ours == theirs {
                Vec::new()
            } else {
                vec![format!("{path}: {theirs:?}, init writes {ours:?}")]
            }
        }
        (_, Some(other)) if normalized(init) == normalized(other) => Vec::new(),
        (_, Some(other)) => vec![format!("{path}: {other}, init writes {init}")],
    }
}

fn load(rel: &str) -> Value {
    load_yaml(&crate::repo_file(rel)).unwrap()
}

/// `kratos.yml` and `hydra.yml` as `init` writes them for the playground.
fn written() -> (Value, Value) {
    let (kratos, hydra) = rendered(PLAYGROUND_FLAGS);
    let parse = |yaml: &str| crate::parse_yaml(yaml).unwrap();
    (parse(&kratos), parse(&hydra))
}

#[test]
fn the_playground_has_everything_init_writes() {
    let (kratos, hydra) = written();
    for (file, init, allowed) in [
        ("infra/kratos/kratos.yml", kratos, KRATOS),
        ("infra/hydra/hydra.yml", hydra, HYDRA),
    ] {
        let found = deviations(&init, Some(&load(file)), "", &allowed);
        assert!(found.is_empty(), "{file}:\n{}", found.join("\n"));
    }
}

#[test]
fn a_deviating_playground_is_noticed() {
    let (kratos, hydra) = written();
    let playground = (
        load("infra/kratos/kratos.yml"),
        load("infra/hydra/hydra.yml"),
    );
    let kratos_with = |edit: &dyn Fn(&mut Value)| {
        let mut copy = playground.0.clone();
        edit(&mut copy["selfservice"]);
        deviations(&kratos, Some(&copy), "", &KRATOS)
    };
    let hooks = |s: &mut Value, flow: &str, method: &str| -> Vec<Value> {
        let hooks = &mut s["flows"][flow]["after"][method]["hooks"];
        std::mem::take(hooks.as_array_mut().unwrap())
    };

    let only = |edit: &dyn Fn(&mut Value), path: &str| {
        let found = kratos_with(edit);
        assert!(
            found.len() == 1 && found[0].starts_with(path),
            "{path}: {found:?}"
        );
    };
    for (flow, method, index, name) in [
        ("settings", "totp", 0, "web_hook"),
        ("login", "password", 0, "require_verified_address"),
        ("registration", "code", 1, "show_verification_ui"),
    ] {
        only(
            &|s| {
                let mut left = hooks(s, flow, method);
                left.remove(index);
                s["flows"][flow]["after"][method]["hooks"] = left.into();
            },
            &format!("selfservice.flows.{flow}.after.{method}.hooks[{name}]"),
        );
    }
    only(
        &|s| {
            let mut swapped = hooks(s, "login", "passkey");
            swapped.reverse();
            s["flows"]["login"]["after"]["passkey"]["hooks"] = swapped.into();
        },
        "selfservice.flows.login.after.passkey.hooks[web_hook]",
    );
    for (pointer, value) in [
        ("/methods/passkey/enabled", Value::from(false)),
        ("/methods/link/config/lifespan", "1h".into()),
        ("/flows/settings/required_aal", "aal1".into()),
        ("/flows/recovery/ui_url", "http://localhost:3000/x".into()),
    ] {
        let path = format!("selfservice{}", pointer.replace('/', "."));
        only(&|s| *s.pointer_mut(pointer).unwrap() = value.clone(), &path);
    }
    let action = "/flows/verification/after/hooks/0/config/url";
    let url = "http://h/internal/audit/kratos?action=auth.login";
    only(
        &|s| *s.pointer_mut(action).unwrap() = url.into(),
        "selfservice.flows.verification.after.hooks[web_hook]",
    );

    let mut copy = playground.1;
    copy["urls"].as_object_mut().unwrap().remove("device");
    copy["ttl"]["access_token"] = "1h".into();
    copy["webfinger"]["oidc_discovery"]["supported_scope"] = serde_json::json!(["email"]);
    let found = deviations(&hydra, Some(&copy), "", &HYDRA);
    for path in [
        "urls.device.verification: missing",
        "urls.device.success: missing",
        "webfinger.oidc_discovery.supported_scope: ",
        "ttl.access_token: ",
    ] {
        assert!(
            found.iter().any(|d| d.starts_with(path)),
            "{path}: {found:?}"
        );
    }
}
