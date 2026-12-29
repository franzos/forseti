//! The identity schemas and audit templates `kratos.yml` points at, compared
//! with the bodies in `pinned.rs`.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::check::{
    Finding, PASSWORD_CHANGE_HOOKS, collect_audit_hooks, password_change_audit_hooks,
    reports_action, sends_bearer_token,
};
use super::pinned::{PinnedFile, PinnedStatus, decode_base64_url, sends_session_id};
use super::yamlutil::{dig, dig_str};

enum Body {
    Read(String),
    Missing(PathBuf),
    Unreadable(String),
    /// Kratos can't use it either.
    Invalid(String),
    /// Not a `file://` or `base64://` URL, so nothing to read offline.
    Elsewhere,
}

/// The file behind a path as Kratos sees it: its longest tail that exists under
/// `config_dir`, else the plain file name there.
pub(crate) fn locate(kratos_path: &str, config_dir: &Path) -> PathBuf {
    let parts: Vec<&str> = kratos_path.split('/').filter(|p| !p.is_empty()).collect();
    let after_dotdot = parts.iter().rposition(|p| *p == "..").map_or(0, |i| i + 1);
    let tails: Vec<PathBuf> = (after_dotdot..parts.len())
        .map(|i| config_dir.join(parts[i..].iter().collect::<PathBuf>()))
        .collect();
    let denied = |p: &&PathBuf| {
        p.metadata()
            .is_err_and(|e| e.kind() == ErrorKind::PermissionDenied)
    };
    tails
        .iter()
        .find(|p| p.exists())
        .or_else(|| tails.iter().find(denied))
        .or(tails.last())
        .map_or_else(|| config_dir.to_path_buf(), PathBuf::clone)
}

fn read_body(url: &str, config_dir: &Path) -> Body {
    if url.starts_with("base64://") {
        return decode_base64_url(url).map_or_else(|e| Body::Invalid(format!("{e:#}")), Body::Read);
    }
    let Some(rest) = url.strip_prefix("file://") else {
        return Body::Elsewhere;
    };
    let path = locate(rest, config_dir);
    match std::fs::read_to_string(&path) {
        Ok(body) => Body::Read(body),
        Err(e) if e.kind() == ErrorKind::NotFound => Body::Missing(path),
        Err(e) => Body::Unreadable(format!("{}: {e}", path.display())),
    }
}

/// `init` over an existing install would replace its secrets, so only a fresh
/// directory is safe advice.
fn how_to_get(name: &str) -> String {
    format!(
        "run `forseti-config init` with --kratos-out and --hydra-out in an empty directory and copy only {name} over"
    )
}

/// `needed` is false for a template no `password.changed` hook uses.
fn check_body(
    file: PinnedFile,
    needed: bool,
    key: &str,
    url: &str,
    config_dir: &Path,
) -> Option<Finding> {
    let name = file.name();
    let invalid = |error: String| {
        Finding::warn(
            key,
            format!("<invalid: {error}>"),
            &format!("a valid body, such as this release's {name}"),
            "Kratos can't use it either.",
        )
    };
    let body = match read_body(url, config_dir) {
        Body::Read(body) => body,
        Body::Elsewhere => return None,
        Body::Invalid(error) => return Some(invalid(error)),
        Body::Unreadable(error) => {
            return Some(Finding::warn(
                key,
                format!("<unreadable: {error}>"),
                "a file the user running `check` can read",
                "it exists, but couldn't be compared with the one this release ships.",
            ));
        }
        Body::Missing(path) => {
            return Some(Finding::warn(
                key,
                format!("<missing: {}>", path.display()),
                &format!(
                    "the file, in or below kratos.yml's directory; for the shipped one, {}",
                    how_to_get(name)
                ),
                match file {
                    PinnedFile::IdentitySchema => "Kratos doesn't start without it.",
                    PinnedFile::AuditTemplate => {
                        "Kratos can't send the audit events of the hooks that use it."
                    }
                },
            ));
        }
    };
    if file == PinnedFile::IdentitySchema
        && let Err(e) = serde_json::from_str::<Value>(&body)
    {
        return Some(invalid(format!("not JSON: {e}")));
    }

    Some(match file.classify(&body) {
        PinnedStatus::Current => Finding::ok(key, "<matches this release>"),
        PinnedStatus::Superseded { lacks } => Finding::warn(
            key,
            "<from an earlier release>",
            &format!("this release's {name}: {}", how_to_get(name)),
            &format!("it lacks {lacks}."),
        ),
        PinnedStatus::Custom => match file.custom_lacks(&body).filter(|_| needed) {
            None => Finding::ok(key, "<customized>"),
            Some(lacks) => Finding::warn(
                key,
                "<customized>",
                &format!("add what it lacks, as in this release's {name}"),
                &format!("it lacks {lacks}."),
            ),
        },
    })
}

/// The first key of each distinct URL.
fn distinct<'a>(urls: impl Iterator<Item = (String, &'a str)>) -> Vec<(String, &'a str)> {
    let mut out: Vec<(String, &str)> = Vec::new();
    for (key, url) in urls {
        if !out.iter().any(|(_, seen)| *seen == url) {
            out.push((key, url));
        }
    }
    out
}

pub(crate) fn schema_urls(root: &Value) -> Vec<(String, &str)> {
    let schemas = dig(root, &["identity", "schemas"]).and_then(Value::as_array);
    distinct(
        schemas
            .into_iter()
            .flatten()
            .enumerate()
            .filter_map(|(i, s)| {
                Some((format!("identity.schemas[{i}].url"), dig_str(s, &["url"])?))
            }),
    )
}

pub(crate) fn check_schemas(root: &Value, config_dir: &Path) -> Vec<Finding> {
    schema_urls(root)
        .iter()
        .filter_map(|(key, url)| check_body(PinnedFile::IdentitySchema, true, key, url, config_dir))
        .collect()
}

/// An audit hook's template URL; Kratos sends an empty body without one.
fn template_url(config: &Value) -> Option<&str> {
    dig_str(config, &["body"]).filter(|url| !url.is_empty())
}

pub(crate) fn check_audit_templates(root: &Value, config_dir: &Path) -> Vec<Finding> {
    let hooks = collect_audit_hooks(root);
    let mut findings: Vec<Finding> = hooks
        .iter()
        .filter(|(_, config)| template_url(config).is_none())
        .map(|(path, _)| {
            Finding::warn(
                &format!("{path}.body"),
                "<unset>",
                "the audit template's URL, as on the other audit web_hooks",
                "Forseti drops the empty body Kratos sends: no audit row is written, and a `password.changed` hook ends no sessions.",
            )
        })
        .collect();
    let urls = hooks
        .iter()
        .filter_map(|(path, config)| Some((format!("{path}.body"), template_url(config)?)));
    findings.extend(distinct(urls).iter().filter_map(|(key, url)| {
        let needed = hooks.iter().any(|(_, config)| {
            template_url(config) == Some(url) && reports_action(config, "password.changed")
        });
        check_body(PinnedFile::AuditTemplate, needed, key, url, config_dir)
    }));
    findings
}

/// Whether the audit hook ends the other sessions, where no
/// `revoke_active_sessions` hook does.
pub(crate) fn check_password_change_template(root: &Value, config_dir: &Path) -> Option<Finding> {
    let mut hooks = password_change_audit_hooks(root);
    if hooks.is_empty() {
        return None;
    }
    hooks.retain(|config| sends_bearer_token(config));
    if hooks.is_empty() {
        return Some(Finding::warn(
            PASSWORD_CHANGE_HOOKS,
            "<audit web_hook without a bearer token>",
            "`revoke_active_sessions`, or an `Authorization: Bearer` value from [audit].webhook_token on the hook",
            "Forseti answers the hook with 401, so a password change leaves the user's other sessions signed in, including those of whoever knew the old password.",
        ));
    }
    let bodies: Vec<Option<Body>> = hooks
        .iter()
        .map(|config| template_url(config).map(|url| read_body(url, config_dir)))
        .collect();
    let any = |test: fn(&Body) -> bool| bodies.iter().flatten().any(test);

    if any(|b| matches!(b, Body::Read(body) if sends_session_id(body))) {
        return Some(Finding::ok(PASSWORD_CHANGE_HOOKS, "<ends other sessions>"));
    }
    if any(|b| matches!(b, Body::Elsewhere)) {
        return Some(Finding::ok(
            PASSWORD_CHANGE_HOOKS,
            "<audit web_hook; its template is remote and wasn't checked>",
        ));
    }
    let recommended =
        "`revoke_active_sessions`, or an audit template that sends `kratos_session_id`";
    Some(
        if any(|b| matches!(b, Body::Missing(_) | Body::Unreadable(_) | Body::Invalid(_))) {
            Finding::warn(
                PASSWORD_CHANGE_HOOKS,
                "<audit web_hook; its template couldn't be read>",
                recommended,
                "without the template `check` can't tell whether a password change ends the user's other sessions.",
            )
        } else {
            Finding::warn(
                PASSWORD_CHANGE_HOOKS,
                "<audit web_hook that sends no `kratos_session_id`>",
                recommended,
                "a password change leaves the user's other sessions signed in, including those of whoever knew the old password.",
            )
        },
    )
}

/// The checks that read files beside `kratos.yml`. An edit doesn't run them:
/// the file being edited may be the only one on this host.
pub(crate) fn check_kratos_files(root: &Value, config_dir: &Path) -> Vec<Finding> {
    let mut findings = check_schemas(root, config_dir);
    findings.extend(check_audit_templates(root, config_dir));
    findings.extend(check_password_change_template(root, config_dir));
    findings
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    use super::*;
    use crate::check::{Severity, check, check_hydra, check_kratos};
    use crate::cli::{CheckArgs, PathArgs};
    use crate::init::fixtures::generate;
    use crate::yamlutil::{load_yaml, parse_yaml};

    const SCHEMA: &str = "identity.schemas[0].url";
    const OLD_TEMPLATE: &str = include_str!("../tests/fixtures/audit_event-0.1.6.jsonnet");
    const CHANGED: &str = "http://forseti:8081/internal/audit/kratos?action=password.changed";

    struct TmpDir(PathBuf);

    impl TmpDir {
        fn new(label: &str) -> Self {
            let name = format!("forseti-kratos-files-{}-{label}", std::process::id());
            let dir = std::env::temp_dir().join(name);
            std::fs::remove_dir_all(&dir).ok();
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn write(&self, name: &str, body: &str) {
            std::fs::write(self.0.join(name), body).unwrap();
        }

        fn kratos(&self) -> Value {
            load_yaml(&self.0.join("kratos.yml")).unwrap()
        }

        fn warnings(&self) -> Vec<String> {
            described(&check_kratos_files(&self.kratos(), &self.0))
        }
    }

    impl Drop for TmpDir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    /// Every finding that isn't OK, as `key: current: impact`.
    fn described(findings: &[Finding]) -> Vec<String> {
        findings
            .iter()
            .filter(|f| f.severity != Severity::Ok)
            .inspect(|f| assert_eq!(f.severity, Severity::Warn, "{f:?}"))
            .map(|f| format!("{}: {}: {}", f.key, f.current, f.impact))
            .collect()
    }

    fn assert_all(found: &[String], expected: &[&[&str]]) {
        assert_eq!(found.len(), expected.len(), "{found:#?}");
        for (line, parts) in found.iter().zip(expected) {
            assert!(parts.iter().all(|p| line.contains(p)), "{parts:?}: {line}");
        }
    }

    const TOKEN: &str = ", headers: {Authorization: Bearer t}";

    /// A `password.changed` hook with `extra` in its config.
    fn audited(extra: &str) -> Value {
        parse_yaml(&format!(
            "selfservice: {{flows: {{settings: {{after: {{password: {{hooks: [{{hook: web_hook, config: {{url: '{CHANGED}'{extra}}}}}]}}}}}}}}}}"
        ))
        .unwrap()
    }

    /// `init` in place, or with --force, replaces the secrets of an install.
    fn assert_safe_advice(text: &str) {
        assert!(!text.contains("--force"), "{text}");
        if text.contains("forseti-config init") {
            for part in [
                "--kratos-out and --hydra-out in an empty directory",
                "copy only",
            ] {
                assert!(text.contains(part), "{text}");
            }
        }
    }

    #[test]
    fn a_generated_set_has_only_ok_findings() {
        let dir = TmpDir::new("generated");
        generate(&dir.0, &[]);
        let findings = check_kratos_files(&dir.kratos(), &dir.0);
        let keys: Vec<_> = findings.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(keys.len(), 2, "one schema, one template: {keys:?}");
        assert_all(&dir.warnings(), &[]);
    }

    #[test]
    fn init_output_of_0_2_52_warns_about_hooks_and_device_urls() {
        let dir = TmpDir::new("0.2.52");
        dir.write("identity.schema.json", PinnedFile::IdentitySchema.body());
        dir.write(
            "kratos.yml",
            include_str!("../tests/fixtures/init-0.2.52.kratos.yml"),
        );
        assert_all(&dir.warnings(), &[]);
        assert_all(
            &described(&check_kratos(&dir.kratos())),
            &[&["selfservice.flows: <no audit web_hook>"]],
        );
        let hydra = parse_yaml(include_str!("../tests/fixtures/init-0.2.52.hydra.yml")).unwrap();
        std::fs::remove_file(dir.0.join("identity.schema.json")).unwrap();
        for f in check_kratos(&dir.kratos())
            .iter()
            .chain(&check_hydra(&hydra))
            .chain(&check_kratos_files(&dir.kratos(), &dir.0))
        {
            assert_safe_advice(&format!("{} {}", f.recommended, f.impact));
        }
        assert_all(
            &described(&check_hydra(&hydra)),
            &[
                &["urls.device.verification: <unset>"],
                &["urls.device.success: <unset>"],
            ],
        );
    }

    #[test]
    fn a_lone_kratos_yml_warns_and_exits_0() {
        let dir = TmpDir::new("lone");
        generate(&dir.0, &[]);
        for name in [
            "identity.schema.json",
            "audit_event.jsonnet",
            "hydra.yml",
            "config.toml",
        ] {
            std::fs::remove_file(dir.0.join(name)).unwrap();
        }
        assert_all(
            &dir.warnings(),
            &[
                &[SCHEMA, "<missing: ", "identity.schema.json"],
                &["config.body", "<missing: ", "audit_event.jsonnet"],
            ],
        );
        let args = |strict| CheckArgs {
            paths: PathArgs {
                kratos: Some(dir.0.join("kratos.yml")),
                hydra: None,
                forseti_config: None,
                dry_run: false,
                yes: false,
                follow_symlink: false,
            },
            standalone: false,
            env_file: Vec::new(),
            strict,
        };
        assert_eq!(check(&args(false)), 0);
        assert_eq!(check(&args(true)), 1);
    }

    #[test]
    fn a_template_without_the_session_id_warns_with_and_without_revoke_active_sessions() {
        let dir = TmpDir::new("old-template");
        generate(&dir.0, &[]);
        // The other body has edited comments, so it counts as customized.
        let edited = OLD_TEMPLATE.replace("freshness signal", "freshness lower bound");
        for (body, current) in [
            (OLD_TEMPLATE, "<from an earlier release>"),
            (&edited, "<customized>"),
        ] {
            dir.write("audit_event.jsonnet", body);
            let expected: &[&str] = &[
                "config.body",
                current,
                "`kratos_session_id`",
                "where no `revoke_active_sessions` hook does",
            ];
            assert_all(&dir.warnings(), &[expected]);
            for f in check_kratos_files(&dir.kratos(), &dir.0) {
                assert_safe_advice(&format!("{} {}", f.recommended, f.impact));
            }

            let mut root = dir.kratos();
            let hooks = "/selfservice/flows/settings/after/password/hooks";
            root.pointer_mut(hooks)
                .and_then(Value::as_array_mut)
                .unwrap()
                .retain(|h| h["hook"] != "revoke_active_sessions");
            assert_all(
                &described(&check_kratos_files(&root, &dir.0)),
                &[
                    expected,
                    &[PASSWORD_CHANGE_HOOKS, "leaves the user's other sessions"],
                ],
            );
        }
    }

    #[test]
    fn an_old_or_restrictive_schema_warns() {
        let dir = TmpDir::new("schema");
        generate(&dir.0, &[]);
        let own = r#"{"properties": {"traits": {"additionalProperties": false}}}"#;
        for (body, parts) in [
            (
                include_str!("../tests/fixtures/identity.schema-0.1.9.json"),
                ["<from an earlier release>", "languages fr"],
            ),
            (own, ["<customized>", "`preferred_language`"]),
            ("{", ["<invalid: not JSON", "Kratos can't use it"]),
        ] {
            dir.write("identity.schema.json", body);
            assert_all(&dir.warnings(), &[&[SCHEMA, parts[0], parts[1]]]);
        }
        dir.write("identity.schema.json", "{}");
        assert_all(&dir.warnings(), &[]);
    }

    #[test]
    fn an_unreadable_file_is_not_called_missing() {
        let dir = TmpDir::new("unreadable");
        generate(&dir.0, &[]);
        let schema = dir.0.join("identity.schema.json");
        std::fs::remove_file(&schema).unwrap();
        std::fs::create_dir(&schema).unwrap();
        assert_all(&dir.warnings(), &[&[SCHEMA, "<unreadable: ", "it exists"]]);
    }

    #[test]
    fn names_come_from_the_urls_and_each_url_is_reported_once() {
        let dir = TmpDir::new("names");
        dir.write("staff.json", "{}");
        let root = parse_yaml(
            "identity:
  schemas:
    - {id: staff, url: file:///srv/k/staff.json}
    - {id: guest, url: file:///srv/k/guest.json}
    - {id: guest2, url: file:///srv/k/guest.json}
hooks:
  - {hook: web_hook, config: {url: http://f/internal/audit/kratos?action=a, body: file:///srv/k/a.jsonnet}}
  - {hook: web_hook, config: {url: http://f/internal/audit/kratos?action=b, body: file:///srv/k/b.jsonnet}}
  - {hook: web_hook, config: {url: http://f/internal/audit/kratos?action=c, body: file:///srv/k/a.jsonnet}}
  - {hook: web_hook, config: {url: http://crm/hook, body: file:///srv/k/crm.jsonnet}}
",
        )
        .unwrap();
        assert_all(
            &described(&check_kratos_files(&root, &dir.0)),
            &[
                &["identity.schemas[1].url", "guest.json"],
                &["hooks[0].config.body", "a.jsonnet"],
                &["hooks[1].config.body", "b.jsonnet"],
            ],
        );
    }

    #[test]
    fn catalog_descriptions_give_safe_advice() {
        for setting in crate::catalog::SETTINGS {
            assert_safe_advice(setting.description);
        }
    }

    #[test]
    fn only_a_password_changed_template_needs_the_session_id() {
        let dir = TmpDir::new("needed");
        dir.write("own.jsonnet", "function(ctx) {}");
        dir.write("old.jsonnet", OLD_TEMPLATE);
        let warnings = |action: &str, template: &str| {
            let root = parse_yaml(&format!(
                "[{{hook: web_hook, config: {{url: 'http://f/internal/audit/kratos?action={action}', body: 'file:///k/{template}'}}}}]"
            ))
            .unwrap();
            check_audit_templates(&root, &dir.0)
                .iter()
                .filter(|f| f.severity == Severity::Warn)
                .count()
        };
        assert_eq!(warnings("auth.login", "own.jsonnet"), 0);
        assert_eq!(warnings("password.changed", "own.jsonnet"), 1);
        assert_eq!(warnings("auth.login", "old.jsonnet"), 1);
    }

    #[test]
    fn every_audit_hook_without_a_body_warns() {
        let hook =
            "{hook: web_hook, config: {url: 'http://f/internal/audit/kratos?action=auth.login'}}";
        let root = parse_yaml(&format!("[{hook}, {hook}]")).unwrap();
        assert_all(
            &described(&check_audit_templates(&root, Path::new("/nonexistent"))),
            &[
                &["[0].config.body: <unset>", "no audit row"],
                &["[1].config.body: <unset>", "no audit row"],
            ],
        );
    }

    #[test]
    fn a_hook_the_receiver_rejects_ends_no_sessions() {
        let template = STANDARD.encode(PinnedFile::AuditTemplate.body());
        let api_key = |rest: &str| {
            format!(", auth: {{type: api_key, config: {{name: Authorization, {rest}}}}}")
        };
        for (auth, accepted) in [
            (TOKEN.to_string(), true),
            (api_key("value: Bearer t, in: header"), true),
            (api_key("value: Bearer t, in: cookie"), false),
            (api_key("value: t, in: header"), false),
            (", headers: {X-Token: Bearer t}".to_string(), false),
            (String::new(), false),
        ] {
            let root = audited(&format!(", body: 'base64://{template}'{auth}"));
            let found = check_password_change_template(&root, Path::new("/nonexistent")).unwrap();
            assert_eq!(
                found.severity == Severity::Ok,
                accepted,
                "{auth}: {found:?}"
            );
            assert_eq!(
                found.current.contains("bearer token"),
                !accepted,
                "{found:?}"
            );
        }
    }

    #[test]
    fn the_longest_existing_tail_of_a_path_is_the_file() {
        let dir = TmpDir::new("locate");
        std::fs::create_dir(dir.0.join("schemas")).unwrap();
        for name in ["user.json", "schemas/user.json", "lone.json"] {
            dir.write(name, "{}");
        }
        for (path, expected) in [
            ("/etc/config/kratos/schemas/user.json", "schemas/user.json"),
            ("/etc/config/kratos/user.json", "user.json"),
            ("/etc/config/kratos/schemas/lone.json", "lone.json"),
            ("/etc/config/kratos/schemas/none.json", "none.json"),
            ("/etc/schemas/../user.json", "user.json"),
            ("/etc/config/kratos/..", ""),
        ] {
            assert_eq!(locate(path, &dir.0), dir.0.join(expected), "{path}");
        }
        let outside = dir.0.join("schemas");
        assert_eq!(
            locate("/k/../lone.json", &outside),
            outside.join("lone.json")
        );
    }

    #[test]
    fn base64_bodies_are_read_and_other_schemes_are_not() {
        let nowhere = Path::new("/nonexistent");
        let inline = |body: &str| format!(", body: 'base64://{}'", STANDARD.encode(body));
        let severities = |body: &str| -> Vec<(bool, Severity)> {
            check_kratos_files(&audited(&format!("{TOKEN}{body}")), nowhere)
                .iter()
                .map(|f| (f.key == PASSWORD_CHANGE_HOOKS, f.severity))
                .collect()
        };
        let (template, hooks) = (false, true);
        for (body, expected) in [
            (
                inline(PinnedFile::AuditTemplate.body()),
                vec![(template, Severity::Ok), (hooks, Severity::Ok)],
            ),
            (
                inline(OLD_TEMPLATE),
                vec![(template, Severity::Warn), (hooks, Severity::Warn)],
            ),
            (
                ", body: 'base64://%%%'".to_string(),
                vec![(template, Severity::Warn), (hooks, Severity::Warn)],
            ),
            (
                ", body: 'https://cdn.example.com/a.jsonnet'".to_string(),
                vec![(hooks, Severity::Ok)],
            ),
            (
                String::new(),
                vec![(template, Severity::Warn), (hooks, Severity::Warn)],
            ),
        ] {
            assert_eq!(severities(&body), expected, "{body}");
        }

        let remote = check_password_change_template(
            &audited(&format!(
                "{TOKEN}, body: 'https://cdn.example.com/a.jsonnet'"
            )),
            nowhere,
        )
        .unwrap();
        assert!(remote.current.contains("wasn't checked"), "{remote:?}");
    }
}
