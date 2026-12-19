//! Mail rendered from minijinja templates: built-in defaults whose strings come from
//! `locales/<lang>/mail.ftl`, overridden per kind and locale from `[identity].mail_template_dir`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Path;

use fluent_templates::fluent_bundle::FluentValue;
use include_dir::{Dir, include_dir};
use minijinja::value::{Kwargs, Value, ValueKind};
use minijinja::{
    AutoEscape, Environment, Error, ErrorKind, HtmlEscape, State, UndefinedBehavior, context,
};

use super::mail::{Notice, changed_at};
use crate::config::{BrandConfig, IdentityConfig};
use crate::locale::{LanguageIdentifier, SUPPORTED};

static BUILT_IN: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/templates/mail");

const SUBJECT: &str = "email.subject.j2";
const TEXT: &str = "email.body.txt.j2";
const HTML: &str = "email.body.html.j2";

/// One mail template directory: `<kind>/` under the built-ins and under `mail_template_dir`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum MailKind {
    VerificationCode,
    RecoveryCode,
    LoginCode,
    Notice(Notice),
}

impl MailKind {
    const ALL: [MailKind; 3 + Notice::ALL.len()] = {
        let mut all = [MailKind::VerificationCode; 3 + Notice::ALL.len()];
        all[1] = MailKind::RecoveryCode;
        all[2] = MailKind::LoginCode;
        let mut i = 0;
        while i < Notice::ALL.len() {
            all[3 + i] = MailKind::Notice(Notice::ALL[i]);
            i += 1;
        }
        all
    };

    fn as_str(self) -> &'static str {
        match self {
            MailKind::VerificationCode => "verification_code",
            MailKind::RecoveryCode => "recovery_code",
            MailKind::LoginCode => "login_code",
            MailKind::Notice(notice) => notice.as_str(),
        }
    }
}

/// A mail to render, with the values only its kind has.
#[derive(Debug)]
pub(super) enum Mail<'a> {
    VerificationCode {
        code: &'a str,
        link: &'a str,
    },
    RecoveryCode {
        code: &'a str,
    },
    LoginCode {
        code: &'a str,
    },
    /// `created_at` is RFC 3339; `recovery_url` is `<[self].url>/recovery`.
    Notice {
        notice: Notice,
        created_at: &'a str,
        recovery_url: &'a str,
    },
}

impl Mail<'_> {
    fn kind(&self) -> MailKind {
        match self {
            Mail::VerificationCode { .. } => MailKind::VerificationCode,
            Mail::RecoveryCode { .. } => MailKind::RecoveryCode,
            Mail::LoginCode { .. } => MailKind::LoginCode,
            Mail::Notice { notice, .. } => MailKind::Notice(*notice),
        }
    }

    /// What every template is rendered against once at boot.
    fn fixture(kind: MailKind) -> Mail<'static> {
        const CODE: &str = "7K3M9QXA";
        match kind {
            MailKind::VerificationCode => Mail::VerificationCode {
                code: CODE,
                link: "https://id.example.com/self-service/verification?flow=f&code=7K3M9QXA",
            },
            MailKind::RecoveryCode => Mail::RecoveryCode { code: CODE },
            MailKind::LoginCode => Mail::LoginCode { code: CODE },
            MailKind::Notice(notice) => Mail::Notice {
                notice,
                created_at: "2026-01-01T12:00:00Z",
                recovery_url: "https://id.example.com/recovery",
            },
        }
    }
}

/// A rendered mail; without `html` it goes out as text only.
#[derive(Debug)]
pub(super) struct Rendered {
    pub(super) subject: String,
    pub(super) text: String,
    pub(super) html: Option<String>,
}

/// Template names of one level: subject, text and the optional HTML part.
#[derive(Clone, Debug)]
struct Level {
    subject: String,
    text: String,
    html: Option<String>,
}

impl Level {
    fn named(prefix: &str, html: bool) -> Self {
        Self {
            subject: format!("{prefix}/{SUBJECT}"),
            text: format!("{prefix}/{TEXT}"),
            html: html.then(|| format!("{prefix}/{HTML}")),
        }
    }
}

pub(crate) struct MailTemplates {
    env: Environment<'static>,
    /// The level each kind uses in each of [`SUPPORTED`].
    chosen: HashMap<(MailKind, &'static str), Level>,
    site_name: String,
    support_email: Option<String>,
    logo_url: Option<String>,
    brand_primary: String,
}

impl MailTemplates {
    /// Compile the built-in templates and the overrides under `[identity].mail_template_dir`, then
    /// render every kind in every locale once.
    pub(crate) fn load(identity: &IdentityConfig, brand: &BrandConfig) -> Result<Self, String> {
        let brand_primary = brand_primary(brand)?;
        let mut env = Environment::new();
        env.set_undefined_behavior(UndefinedBehavior::Strict);
        env.set_auto_escape_callback(|name| {
            if name.ends_with(".html.j2") {
                AutoEscape::Html
            } else {
                AutoEscape::None
            }
        });
        env.add_function("t", t);
        add_built_in(&mut env, &BUILT_IN)?;
        let dir = identity
            .mail_template_dir
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty());
        let overrides = match dir {
            Some(dir) => read_overrides(&mut env, Path::new(dir))?,
            None => HashMap::new(),
        };
        let origin = if dir.is_some() {
            "[identity].mail_template_dir: "
        } else {
            ""
        };

        let mut chosen = HashMap::new();
        for kind in MailKind::ALL {
            for &lang in SUPPORTED {
                let level = overrides
                    .get(&(kind, Some(lang)))
                    .or_else(|| overrides.get(&(kind, None)))
                    .cloned()
                    .unwrap_or_else(|| Level::named(&format!("builtin/{}", kind.as_str()), true));
                chosen.insert((kind, lang), level);
            }
        }
        let templates = Self {
            env,
            chosen,
            site_name: super::site_name(brand).to_string(),
            support_email: super::support_email(brand).map(str::to_string),
            logo_url: brand
                .logo_url
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .map(str::to_string),
            brand_primary,
        };
        for kind in MailKind::ALL {
            for &lang in SUPPORTED {
                let tag: LanguageIdentifier = lang.parse().expect("SUPPORTED is valid");
                // Strict undefined only fires on executed branches, so both brand states render.
                for brand in [
                    (None, None),
                    (
                        Some("support@example.com"),
                        Some("https://id.example.com/logo.png"),
                    ),
                ] {
                    templates
                        .render_with(&Mail::fixture(kind), &tag, brand.0, brand.1)
                        .map_err(|e| {
                            format!(
                                "{origin}the {} mail in {lang} does not render: {e}",
                                kind.as_str()
                            )
                        })?;
                }
            }
        }
        Ok(templates)
    }

    /// Render `mail` in `lang`, or in English when `lang` is not one of [`SUPPORTED`].
    pub(super) fn render(
        &self,
        mail: &Mail<'_>,
        lang: &LanguageIdentifier,
    ) -> Result<Rendered, Error> {
        self.render_with(
            mail,
            lang,
            self.support_email.as_deref(),
            self.logo_url.as_deref(),
        )
    }

    fn render_with(
        &self,
        mail: &Mail<'_>,
        lang: &LanguageIdentifier,
        support_email: Option<&str>,
        logo_url: Option<&str>,
    ) -> Result<Rendered, Error> {
        let lang = SUPPORTED
            .iter()
            .copied()
            .find(|s| *s == lang.language.as_str())
            .unwrap_or("en");
        let kind = mail.kind();
        let level = self.chosen.get(&(kind, lang)).ok_or_else(|| {
            Error::new(
                ErrorKind::TemplateNotFound,
                format!("no {} mail for {lang}", kind.as_str()),
            )
        })?;
        let tag: LanguageIdentifier = lang.parse().expect("SUPPORTED is valid");
        let base = context! {
            lang,
            dir => crate::locale::dir_for(&tag),
            site_name => &self.site_name,
            support_email,
            logo_url,
            brand_primary => &self.brand_primary,
        };
        let vars = match *mail {
            Mail::VerificationCode { code, link } => context! { code, link, ..base },
            Mail::RecoveryCode { code } | Mail::LoginCode { code } => context! { code, ..base },
            Mail::Notice {
                created_at,
                recovery_url,
                ..
            } => context! {
                changed_at => changed_at(created_at),
                recovery_url,
                ..base
            },
        };
        let render = |name: &str| self.env.get_template(name)?.render(&vars);
        let subject = crate::mailer::sanitize_line(render(&level.subject)?.trim());
        let mut text = render(&level.text)?;
        if !text.ends_with('\n') {
            text.push('\n');
        }
        let html = level.html.as_deref().map(render).transpose()?;
        Ok(Rendered {
            subject,
            text,
            html,
        })
    }
}

/// `[brand].brand_primary` lands in a `style` attribute of HTML mail, so only hex is accepted;
/// unset, the theme preset's primary colour.
fn brand_primary(brand: &BrandConfig) -> Result<String, String> {
    match brand
        .brand_primary
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        Some(c) if crate::theming::color::is_hex(c) => Ok(c.to_string()),
        Some(c) => Err(format!(
            "[brand].brand_primary must be a hex colour such as #3057e1 on this build, which \
             uses it in HTML mail; got {c:?}."
        )),
        None => Ok(crate::theming::preset::lookup(
            brand.theme_preset.as_deref().unwrap_or("default"),
        )
        .primary
        .as_str()
        .to_string()),
    }
}

/// Every embedded template, named `builtin/<path>`.
fn add_built_in(env: &mut Environment<'static>, dir: &'static Dir<'static>) -> Result<(), String> {
    for file in dir.files() {
        let name = format!("builtin/{}", file.path().display());
        let source = file
            .contents_utf8()
            .ok_or_else(|| format!("built-in mail template {name} is not UTF-8"))?;
        env.add_template_owned(name, source)
            .map_err(|e| format!("built-in mail template: {e}"))?;
    }
    for sub in dir.dirs() {
        add_built_in(env, sub)?;
    }
    Ok(())
}

/// The override levels under `root`, keyed by kind and locale (`None` for `<kind>/` itself).
fn read_overrides(
    env: &mut Environment<'static>,
    root: &Path,
) -> Result<HashMap<(MailKind, Option<&'static str>), Level>, String> {
    let mut levels = HashMap::new();
    for entry in subdirs(root)? {
        let name = entry.file_name().unwrap_or_default().to_string_lossy();
        let kind = MailKind::ALL
            .into_iter()
            .find(|k| k.as_str() == name)
            .ok_or_else(|| {
                format!(
                    "[identity].mail_template_dir: {} is not a mail kind; expected one of {}.",
                    entry.display(),
                    MailKind::ALL.map(MailKind::as_str).join(", ")
                )
            })?;
        if let Some(level) = read_level(env, &entry, kind.as_str())? {
            levels.insert((kind, None), level);
        }
        for sub in subdirs(&entry)? {
            let name = sub.file_name().unwrap_or_default().to_string_lossy();
            let lang = SUPPORTED
                .iter()
                .copied()
                .find(|l| *l == name)
                .ok_or_else(|| {
                    format!(
                        "[identity].mail_template_dir: {} is not a supported locale; expected one \
                         of {}.",
                        sub.display(),
                        SUPPORTED.join(", ")
                    )
                })?;
            if let Some(level) = read_level(env, &sub, &format!("{}/{lang}", kind.as_str()))? {
                levels.insert((kind, Some(lang)), level);
            }
        }
    }
    Ok(levels)
}

fn subdirs(dir: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    let unreadable = |e: std::io::Error| {
        format!(
            "[identity].mail_template_dir: {} is not readable: {e}",
            dir.display()
        )
    };
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(unreadable)? {
        let path = entry.map_err(unreadable)?.path();
        if path.is_dir() {
            out.push(path);
        }
    }
    Ok(out)
}

/// The templates in `dir`, compiled as `<prefix>/<file>`; `None` when it holds none of them.
fn read_level(
    env: &mut Environment<'static>,
    dir: &Path,
    prefix: &str,
) -> Result<Option<Level>, String> {
    let read = |file: &str| {
        let path = dir.join(file);
        match std::fs::read_to_string(&path) {
            Ok(source) => Ok(Some(source)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!(
                "[identity].mail_template_dir: {} is not readable: {e}",
                path.display()
            )),
        }
    };
    let (subject, text, html) = (read(SUBJECT)?, read(TEXT)?, read(HTML)?);
    if subject.is_none() && text.is_none() && html.is_none() {
        return Ok(None);
    }
    let (Some(subject), Some(text)) = (subject, text) else {
        return Err(format!(
            "[identity].mail_template_dir: {} needs both {SUBJECT} and {TEXT}.",
            dir.display()
        ));
    };
    let level = Level::named(prefix, html.is_some());
    let mut add = |name: &str, source: String| {
        env.add_template_owned(name.to_string(), source)
            .map_err(|e| format!("[identity].mail_template_dir: {e}"))
    };
    add(&level.subject, subject)?;
    add(&level.text, text)?;
    if let (Some(name), Some(source)) = (&level.html, html) {
        add(name, source)?;
    }
    Ok(Some(level))
}

/// `t(key, name=value, ...)`: the `mail.ftl` string `key` in the mail's locale. In HTML the
/// catalogue text counts as markup and every argument not already marked safe is escaped.
fn t(state: &State, key: &str, args: Kwargs) -> Result<Value, Error> {
    let lang: LanguageIdentifier = state
        .lookup("lang")
        .and_then(|v| v.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or_else(crate::locale::default_locale);
    let html = matches!(state.auto_escape(), AutoEscape::Html);
    let names: Vec<String> = args.args().map(str::to_string).collect();
    let mut fluent: HashMap<Cow<'static, str>, FluentValue<'_>> = HashMap::new();
    for name in names {
        let value: Value = args.get(&name)?;
        let arg = match value.as_i64() {
            Some(n) if value.kind() == ValueKind::Number => FluentValue::from(n),
            _ if html && !value.is_safe() => {
                FluentValue::from(HtmlEscape(&value.to_string()).to_string())
            }
            _ => FluentValue::from(value.to_string()),
        };
        fluent.insert(Cow::Owned(name), arg);
    }
    let out = crate::i18n::try_lookup_args(&lang, key, &fluent).ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidOperation,
            format!("no mail string {key:?} in {lang}, or an argument it needs is missing"),
        )
    })?;
    Ok(if html {
        Value::from_safe_string(out)
    } else {
        Value::from(out)
    })
}

/// A fresh directory under the system temp dir, removed on drop.
#[cfg(test)]
pub(crate) struct Scratch(pub(crate) std::path::PathBuf);

#[cfg(test)]
impl Scratch {
    pub(crate) fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("forseti-mail-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

#[cfg(test)]
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lang(tag: &str) -> LanguageIdentifier {
        tag.parse().unwrap()
    }

    fn built_in() -> MailTemplates {
        MailTemplates::load(&IdentityConfig::default(), &brand()).unwrap()
    }

    fn brand() -> BrandConfig {
        crate::config::AppConfig::test_fixture().brand
    }

    fn with_dir(dir: &Path) -> Result<MailTemplates, String> {
        let identity = IdentityConfig {
            mail_template_dir: Some(dir.display().to_string()),
            ..IdentityConfig::default()
        };
        MailTemplates::load(&identity, &brand())
    }

    fn write(root: &Path, rel: &str, source: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, source).unwrap();
    }

    const VERIFY: Mail<'static> = Mail::VerificationCode {
        code: "7K3M9QXA",
        link: "http://localhost:3000/self-service/verification?flow=f&code=7K3M9QXA",
    };

    #[test]
    fn kind_names_match_the_notice_serde_names() {
        for notice in Notice::ALL {
            assert_eq!(
                serde_json::to_value(notice).unwrap(),
                MailKind::Notice(notice).as_str()
            );
        }
        let mut names: Vec<_> = MailKind::ALL.map(MailKind::as_str).to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), MailKind::ALL.len());
    }

    #[test]
    fn built_in_mail_renders_in_every_locale_with_the_code_first() {
        let mail = built_in();
        let mut subjects = std::collections::HashSet::new();
        for tag in SUPPORTED {
            for kind in MailKind::ALL {
                let out = mail.render(&Mail::fixture(kind), &lang(tag)).unwrap();
                assert!(!out.subject.is_empty() && !out.subject.contains('\n'));
                for part in [&out.subject, &out.text, out.html.as_ref().unwrap()] {
                    assert!(!part.contains("Unknown localization key"), "{part}");
                }
                if !matches!(kind, MailKind::Notice(_)) {
                    assert_eq!(out.text.lines().next(), Some("7K3M9QXA"), "{tag} {kind:?}");
                    assert!(out.html.unwrap().contains("<bdi>7K3M9QXA</bdi>"));
                }
                assert!(subjects.insert((*tag, out.subject)), "one subject per kind");
            }
        }
    }

    #[test]
    fn built_in_english_mail_keeps_its_wording() {
        let mail = built_in();
        let en = lang("en");
        let out = mail.render(&VERIFY, &en).unwrap();
        assert_eq!(out.subject, "Use code 7K3M9QXA to verify your account");
        assert_eq!(
            out.text,
            "7K3M9QXA\n\nhttp://localhost:3000/self-service/verification?flow=f&code=7K3M9QXA\n"
        );
        let html = out.html.unwrap();
        assert!(
            html.contains(
                "<bdi><a href=\"http:&#x2f;&#x2f;localhost:3000&#x2f;self-service&#x2f;verification?flow=f&amp;code=7K3M9QXA\">"
            ),
            "{html}"
        );
        let out = mail
            .render(&Mail::RecoveryCode { code: "R4ND0MZ9" }, &en)
            .unwrap();
        assert_eq!(
            (out.subject.as_str(), out.text.as_str()),
            (
                "Use code R4ND0MZ9 to recover access to your account",
                "R4ND0MZ9\n"
            )
        );
        let notice = |notice| Mail::Notice {
            notice,
            created_at: "2026-12-09T14:03:27.123456+00:00",
            recovery_url: "http://localhost:3000/recovery",
        };
        let out = mail.render(&notice(Notice::PasswordChanged), &en).unwrap();
        assert_eq!(out.subject, "Your password was changed");
        assert_eq!(
            out.text,
            "The password of your Test account was changed at 2026-12-09 14:03 UTC.\n\nIf this was not you, recover your account at http://localhost:3000/recovery\n"
        );
        let out = mail.render(&notice(Notice::AddressChanged), &en).unwrap();
        assert!(
            out.text
                .ends_with("If this was not you, contact the administrator of Test.\n"),
            "{}",
            out.text
        );
    }

    #[test]
    fn support_email_changes_the_notice_closing() {
        let mut brand = brand();
        brand.support_email = Some("help@x.test".into());
        let mail = MailTemplates::load(&IdentityConfig::default(), &brand).unwrap();
        let notice = |notice| Mail::Notice {
            notice,
            created_at: "2026-12-09T14:03:27Z",
            recovery_url: "http://localhost:3000/recovery",
        };
        let out = mail
            .render(&notice(Notice::PasskeyRemoved), &lang("en"))
            .unwrap();
        assert!(out.text.ends_with(
            "If this was not you, recover your account at http://localhost:3000/recovery, or contact help@x.test.\n"
        ));
        let out = mail
            .render(&notice(Notice::AddressChanged), &lang("en"))
            .unwrap();
        assert!(
            out.text
                .ends_with("If this was not you, contact help@x.test.\n")
        );
    }

    #[test]
    fn a_locale_level_beats_the_kind_level_which_beats_the_built_in() {
        let root = Scratch::new();
        write(
            &root.0,
            "verification_code/email.subject.j2",
            "kind {{ code }}",
        );
        write(
            &root.0,
            "verification_code/email.body.txt.j2",
            "{{ code }} kind",
        );
        write(
            &root.0,
            "verification_code/de/email.subject.j2",
            "de {{ code }}",
        );
        write(
            &root.0,
            "verification_code/de/email.body.txt.j2",
            "{{ code }} de",
        );
        write(
            &root.0,
            "verification_code/de/email.body.html.j2",
            "<p>{{ t(\"mail-verification-code-intro\", site=site_name) }}</p>",
        );
        let mail = with_dir(&root.0).unwrap();

        let de = mail.render(&VERIFY, &lang("de")).unwrap();
        assert_eq!(
            (de.subject.as_str(), de.text.as_str()),
            ("de 7K3M9QXA", "7K3M9QXA de\n")
        );
        assert!(de.html.unwrap().contains("Test"));
        let fr = mail.render(&VERIFY, &lang("fr")).unwrap();
        assert_eq!(fr.subject, "kind 7K3M9QXA");
        assert!(fr.html.is_none(), "a level without HTML sends text only");
        let recovery = mail
            .render(&Mail::RecoveryCode { code: "R4ND0MZ9" }, &lang("de"))
            .unwrap();
        assert!(recovery.subject.contains("R4ND0MZ9") && recovery.html.is_some());
        assert_eq!(
            mail.render(&VERIFY, &lang("ja")).unwrap().subject,
            "kind 7K3M9QXA",
            "an unsupported locale falls back to en"
        );
    }

    #[test]
    fn an_unknown_variable_fails_the_load() {
        let root = Scratch::new();
        write(&root.0, "recovery_code/email.subject.j2", "{{ code }}");
        write(
            &root.0,
            "recovery_code/email.body.txt.j2",
            "{{ code }}\n{{ link }}",
        );
        let err = with_dir(&root.0).err().unwrap();
        assert!(
            err.contains("recovery_code") && err.contains("undefined"),
            "{err}"
        );

        let root = Scratch::new();
        write(
            &root.0,
            "login_code/th/email.subject.j2",
            "{{ t(\"no-such-key\") }}",
        );
        write(&root.0, "login_code/th/email.body.txt.j2", "{{ code }}");
        let err = with_dir(&root.0).err().unwrap();
        assert!(
            err.contains("login_code mail in th") && err.contains("no-such-key"),
            "{err}"
        );

        let root = Scratch::new();
        write(&root.0, "login_code/email.subject.j2", "{{ code }}");
        write(
            &root.0,
            "login_code/email.body.txt.j2",
            "{{ code }}{% if support_email %}{{ suport_email }}{% endif %}",
        );
        let err = with_dir(&root.0).err().unwrap();
        assert!(
            err.contains("login_code") && err.contains("undefined"),
            "{err}"
        );
    }

    #[test]
    fn a_bad_override_directory_fails_the_load() {
        let root = Scratch::new();
        let missing = root.0.join("absent");
        let err = with_dir(&missing).err().unwrap();
        assert!(err.contains("is not readable"), "{err}");

        write(&root.0, "password_changed/ja/email.subject.j2", "x");
        let err = with_dir(&root.0).err().unwrap();
        assert!(err.contains("ja is not a supported locale"), "{err}");

        let root = Scratch::new();
        write(&root.0, "verification/email.subject.j2", "x");
        let err = with_dir(&root.0).err().unwrap();
        assert!(err.contains("is not a mail kind"), "{err}");

        let root = Scratch::new();
        write(&root.0, "login_code/email.subject.j2", "{{ code }}");
        let err = with_dir(&root.0).err().unwrap();
        assert!(err.contains("needs both"), "{err}");

        let root = Scratch::new();
        write(&root.0, "login_code/email.subject.j2", "{{ code }");
        write(&root.0, "login_code/email.body.txt.j2", "{{ code }}");
        let err = with_dir(&root.0).err().unwrap();
        assert!(
            err.contains("syntax error") && err.contains("login_code/email.subject.j2"),
            "{err}"
        );
    }

    #[test]
    fn an_unreadable_template_fails_the_load() {
        let root = Scratch::new();
        write(&root.0, "login_code/email.subject.j2", "{{ code }}");
        std::fs::write(root.0.join("login_code/email.body.txt.j2"), [0xff, 0xfe]).unwrap();
        let err = with_dir(&root.0).err().unwrap();
        assert!(err.contains("email.body.txt.j2 is not readable"), "{err}");
    }

    #[test]
    fn html_escapes_every_value() {
        let mut brand = brand();
        brand.name = "<script>alert(1)</script>".into();
        brand.support_email = Some("a\"<b>@x.test".into());
        let mail = MailTemplates::load(&IdentityConfig::default(), &brand).unwrap();
        for kind in MailKind::ALL {
            let html = mail
                .render(&Mail::fixture(kind), &lang("en"))
                .unwrap()
                .html
                .unwrap();
            assert!(
                !html.contains("<script>") && !html.contains("<b>"),
                "{html}"
            );
            assert!(html.contains("&lt;script&gt;"), "{html}");
        }
        let text = mail.render(&VERIFY, &lang("en")).unwrap().text;
        assert!(!text.contains("&lt;"), "text is not escaped");
    }

    #[test]
    fn html_is_right_to_left_for_arabic_and_carries_the_brand() {
        let mut brand = brand();
        brand.logo_url = Some("https://cdn.example.com/logo.png".into());
        brand.brand_primary = Some("#3057e1".into());
        let mail = MailTemplates::load(&IdentityConfig::default(), &brand).unwrap();
        let ar = mail.render(&VERIFY, &lang("ar")).unwrap().html.unwrap();
        assert!(
            ar.contains("dir=\"rtl\"") && ar.contains("lang=\"ar\""),
            "{ar}"
        );
        assert!(ar.contains("logo.png") && ar.contains("#3057e1"), "{ar}");
        assert!(ar.contains("<bdi>7K3M9QXA</bdi>"), "{ar}");
        let en = mail.render(&VERIFY, &lang("en")).unwrap().html.unwrap();
        assert!(en.contains("dir=\"ltr\""), "{en}");
    }

    #[test]
    fn a_newline_never_reaches_the_subject() {
        let root = Scratch::new();
        write(
            &root.0,
            "login_code/email.subject.j2",
            "{{ site_name }}\n{{ code }}\n",
        );
        write(&root.0, "login_code/email.body.txt.j2", "{{ code }}");
        let mut brand = brand();
        brand.name = "Acme\r\nBcc: x@evil.test".into();
        let identity = IdentityConfig {
            mail_template_dir: Some(root.0.display().to_string()),
            ..IdentityConfig::default()
        };
        let mail = MailTemplates::load(&identity, &brand).unwrap();
        let out = mail
            .render(&Mail::LoginCode { code: "7K3M9QXA" }, &lang("en"))
            .unwrap();
        assert_eq!(out.subject, "Acme  Bcc: x@evil.test 7K3M9QXA");
    }

    #[test]
    fn brand_primary_must_be_hex() {
        let mut brand = brand();
        for (value, accepted) in [
            (None, true),
            (Some("  "), true),
            (Some("#3057e1"), true),
            (Some("#fff"), true),
            (Some("rgb(1,2,3)"), false),
            (Some("red"), false),
            (Some("#3057e1\" onload=\"x"), false),
        ] {
            brand.brand_primary = value.map(str::to_string);
            let loaded = MailTemplates::load(&IdentityConfig::default(), &brand);
            assert_eq!(loaded.is_ok(), accepted, "{value:?}");
            if !accepted {
                assert!(loaded.err().unwrap().contains("[brand].brand_primary"));
            }
        }
        brand.brand_primary = None;
        brand.theme_preset = Some("midnight".into());
        let mail = MailTemplates::load(&IdentityConfig::default(), &brand).unwrap();
        let html = mail.render(&VERIFY, &lang("en")).unwrap().html.unwrap();
        assert!(html.contains("#3b4a6b"), "the preset's primary when unset");
    }
}
