//! Keeps secrets out of everything the tool prints.

use serde_json::Value;

use super::check::{walk_toml, walk_yaml};
use super::io::fingerprint;
use super::yamlutil::{parse_toml, parse_yaml, yaml_scalar};

#[derive(Clone, Copy)]
pub(crate) enum Format {
    Yaml,
    Toml,
}

const SECRET_KEYS: &[&str] = &[
    "authorization_header",
    "client_secret_verifier",
    "pass",
    "scrape_token",
    "secret_access_key",
    "token",
    "webhook_token",
];
const SECRET_KEY_SUFFIXES: &[&str] = &["api_key", "password", "private_key", "salt", "secret"];
const CREDENTIAL_PARAMS: &[&str] = &["key=", "password=", "secret=", "sig=", "token="];

/// Stands in for a secret when the redacted text is parsed again.
const MASK: &str = "REDACTED";

/// Whether the scalar at `path` (as built by `walk_yaml`/`walk_toml`) is a credential.
pub(crate) fn is_secret(path: &str, value: &str) -> bool {
    let names: Vec<String> = path
        .split('.')
        .map(|s| s.split('[').next().unwrap_or(s).to_ascii_lowercase())
        .collect();
    let Some((key, parents)) = names.split_last() else {
        return false;
    };
    let key = key.as_str();
    let within = |name: &str| parents.iter().any(|p| p == name);

    SECRET_KEYS.contains(&key)
        || SECRET_KEY_SUFFIXES.iter().any(|s| key.ends_with(s))
        || within("secrets")
        || (key == "value" && within("auth"))
        || within("headers")
        || (key == "base64" && parents.last().is_some_and(|p| p.ends_with("key")))
        || (key == "jwks_url" && value.starts_with("base64://"))
        || (matches!(key, "dsn" | "connection_uri")
            && (value.contains('@') || value.to_ascii_lowercase().contains("pass")))
        || value
            .split_once("://")
            .is_some_and(|(_, rest)| rest.contains('@') || has_credential_param(rest))
}

fn has_credential_param(uri: &str) -> bool {
    uri.split_once('?').is_some_and(|(_, query)| {
        let query = query.to_ascii_lowercase();
        CREDENTIAL_PARAMS.iter().any(|p| query.contains(p))
    })
}

/// Hide userinfo and credential-bearing query strings of a URI.
pub(crate) fn redact_uri(uri: &str) -> String {
    let (scheme, rest) = match uri.split_once("://") {
        Some((scheme, rest)) => (format!("{scheme}://"), rest),
        None => (String::new(), uri),
    };
    match (rest.rsplit_once('@'), has_credential_param(rest)) {
        (None, false) => uri.to_string(),
        (Some((_, host)), false) => format!("{scheme}***@{host}"),
        (None, true) => format!("{scheme}{}?***", rest.split('?').next().unwrap_or_default()),
        (Some(_), true) => format!("{scheme}***"),
    }
}

struct Needle {
    find: String,
    secret: String,
    /// False for a short or word-like secret: replaced only where it is a whole value.
    anywhere: bool,
}

fn is_distinctive(s: &str) -> bool {
    s.len() >= 16
        || (s.len() >= 8
            && !s
                .chars()
                .all(|c| c.is_ascii_lowercase() || "-_.".contains(c)))
}

fn is_pem_armor(line: &str) -> bool {
    line.strip_prefix("-----BEGIN ")
        .or_else(|| line.strip_prefix("-----END "))
        .and_then(|l| l.strip_suffix("-----"))
        .is_some_and(|label| label.chars().all(|c| c.is_ascii_uppercase() || c == ' '))
}

fn strip_auth_scheme(value: &str) -> &str {
    match value.split_once(' ') {
        Some((scheme, rest))
            if ["basic", "bearer", "token"].contains(&scheme.to_ascii_lowercase().as_str()) =>
        {
            rest
        }
        _ => value,
    }
}

fn double_quoted(s: &str) -> String {
    let quoted = yaml_scalar(s);
    quoted[1..quoted.len() - 1].to_string()
}

fn add_needles(out: &mut Vec<Needle>, secret: &str) {
    let mut forms = Vec::new();
    for line in secret.lines().map(str::trim).filter(|l| !is_pem_armor(l)) {
        forms.extend([
            line.to_string(),
            double_quoted(line),
            line.replace('\'', "''"),
        ]);
    }
    if secret.contains('\n') {
        forms.push(double_quoted(secret));
    }
    out.extend(
        forms
            .into_iter()
            .filter(|f| !f.is_empty())
            .map(|find| Needle {
                anywhere: is_distinctive(&find),
                find,
                secret: secret.to_string(),
            }),
    );
}

/// Percent-decode one URI component.
pub(crate) fn percent_decode(component: &str) -> String {
    // `form_urlencoded` gives these three a meaning a URI component doesn't.
    let literal = component
        .replace('+', "%2B")
        .replace('&', "%26")
        .replace('=', "%3D");
    url::form_urlencoded::parse(literal.as_bytes())
        .map(|(k, _)| k.into_owned())
        .next()
        .unwrap_or_default()
}

/// The password of a URI or `user:pass@host` string, as written and percent-decoded.
fn uri_passwords(value: &str) -> Vec<String> {
    let rest = value.split_once("://").map_or(value, |(_, rest)| rest);
    let Some((_, password)) = rest
        .rsplit_once('@')
        .and_then(|(userinfo, _)| userinfo.split_once(':'))
    else {
        return Vec::new();
    };
    vec![password.to_string(), percent_decode(password)]
}

fn needles(leaves: &[(String, String)]) -> Vec<Needle> {
    let mut out = Vec::new();
    for (path, value) in leaves {
        if !is_secret(path, value) {
            continue;
        }
        add_needles(&mut out, strip_auth_scheme(value));
        for password in uri_passwords(value) {
            add_needles(&mut out, &password);
        }
    }
    // Longest first, or a secret inside another leaves the rest of it readable.
    out.sort_by(|a, b| (b.find.len(), &b.find).cmp(&(a.find.len(), &a.find)));
    out.dedup_by(|a, b| a.find == b.find);
    out
}

/// A short secret or a URI's password could be guessed from a hash, so those get a number.
fn marker(needles: &[Needle], secret: &str) -> String {
    if secret.len() >= 16 && !secret.contains('@') && !secret.contains("://") {
        return format!(
            "<redacted sha256[:8]={}, len={}>",
            fingerprint(secret),
            secret.len()
        );
    }
    let n = needles.iter().position(|n| n.secret == secret).unwrap_or(0) + 1;
    format!("<redacted value {n}>")
}

fn replace(text: &str, needles: &[Needle], mark: impl Fn(&Needle) -> String) -> String {
    let edge = |c: Option<char>| c.is_none_or(|c| c.is_whitespace() || "\"'[]{},".contains(c));
    let mut out = String::with_capacity(text.len());
    let mut prev = None;
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let hit = needles.iter().find(|n| {
            rest.strip_prefix(n.find.as_str()).is_some_and(|after| {
                n.anywhere
                    || (edge(prev)
                        && edge(after.chars().next())
                        && !after.trim_start_matches(' ').starts_with('='))
            })
        });
        let len = match hit {
            Some(n) => {
                out.push_str(&mark(n));
                n.find.len()
            }
            None => {
                out.push(c);
                c.len_utf8()
            }
        };
        prev = rest[..len].chars().next_back();
        rest = &rest[len..];
    }
    out
}

fn leaves(text: &str, format: Format) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    if text.trim().is_empty() {
        return Some(out);
    }
    let mut emit = |path: &str, value: &str| out.push((path.to_string(), value.to_string()));
    match format {
        Format::Yaml => {
            let root: Value = parse_yaml(text).ok()?;
            walk_yaml(&root, &mut String::new(), &mut emit);
        }
        Format::Toml => {
            let doc = parse_toml(text).ok()?;
            walk_toml(doc.as_item(), &mut String::new(), &mut emit);
        }
    }
    Some(out)
}

fn is_masked(value: &str) -> bool {
    value
        .lines()
        .map(str::trim)
        .all(|l| l.is_empty() || strip_auth_scheme(l) == MASK || is_pem_armor(l))
}

/// Comments can hold retired secrets no key points at.
fn mask_comments(text: &str, format: Format) -> String {
    let toml = matches!(format, Format::Toml);
    let mut out = String::with_capacity(text.len());
    let mut quote = "";
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let mut len = c.len_utf8();
        if !quote.is_empty() {
            if quote.starts_with('"') && c == '\\' {
                len += rest[1..].chars().next().map_or(0, char::len_utf8);
            } else if rest.starts_with(quote) {
                // A multi-line string may end in quotes of its own.
                if quote.len() > 1 {
                    len = rest.len() - rest.trim_start_matches(c).len();
                }
                quote = "";
            }
        } else if c == '#' && (toml || out.chars().next_back().is_none_or(char::is_whitespace)) {
            out.push_str("# <comment>");
            rest = &rest[rest.find('\n').unwrap_or(rest.len())..];
            continue;
        } else if toml
            && let Some(open) = ["\"\"\"", "'''", "\"", "'"]
                .into_iter()
                .find(|q| rest.starts_with(q))
        {
            quote = open;
            len = open.len();
        }
        out.push_str(&rest[..len]);
        rest = &rest[len..];
    }
    out
}

/// `text` without its secrets and comments; `None` when one can't be masked.
fn redact(text: &str, needles: &[Needle], format: Format) -> Option<String> {
    let masked = leaves(&replace(text, needles, |_| MASK.to_string()), format)?;
    let leaked = masked.iter().any(|(path, value)| {
        (is_secret(path, value) && !is_masked(value))
            || needles
                .iter()
                .any(|n| n.anywhere && value.contains(&n.find))
    });
    if leaked {
        return None;
    }
    let marked = replace(text, needles, |n| marker(needles, &n.secret));
    Some(mask_comments(&marked, format))
}

/// Unified diff with every secret of either side replaced, or a line saying why it is withheld.
pub(crate) fn redacted_diff(label: &str, old: &str, new: &str, format: Format) -> String {
    let (Some(mut all), Some(new_leaves)) = (leaves(old, format), leaves(new, format)) else {
        return format!(
            "(diff of {label} withheld: one side doesn't parse, so its secrets can't be found)\n"
        );
    };
    all.extend(new_leaves);
    let needles = needles(&all);
    let (Some(old), Some(new)) = (redact(old, &needles, format), redact(new, &needles, format))
    else {
        return format!(
            "(diff of {label} withheld: a secret is written in a form that can't be redacted)\n"
        );
    };
    let diff = similar::TextDiff::from_lines(&old, &new);
    let mut unified = diff.unified_diff();
    unified.header(label, label);
    unified.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yaml_diff(old: &str, new: &str) -> String {
        redacted_diff("f.yml", old, new, Format::Yaml)
    }

    #[test]
    fn a_changed_secret_shows_as_two_markers() {
        for (old, new) in [
            ("0123456789abcdefghij", "abcdefghij0123456789"),
            ("abc", "abd"),
            ("password", "secret"),
        ] {
            let diff = yaml_diff(
                &format!("password: {old}\nother: line\n"),
                &format!("password: {new}\nother: line\n"),
            );
            assert!(diff.contains("-password: <redacted"), "{diff}");
            assert!(diff.contains("+password: <redacted"), "{diff}");
            assert!(diff.contains(" other: line"), "{diff}");
        }
    }

    #[test]
    fn a_word_like_secret_is_masked_only_as_a_whole_value() {
        let text = |secret: &str| {
            format!(
                "selfservice:\n  methods:\n    password:\n      enabled: true\n  hooks: [{{hook: session}}]\nurl: https://x/password/secret\nauth: {{config: {{user: u, password: {secret}}}}}\nn: 1\n"
            )
        };
        let diff = yaml_diff("", &text("password"));
        assert!(diff.contains("+    password:\n"), "{diff}");
        assert!(diff.contains("https://x/password/secret"), "{diff}");
        assert!(diff.contains("password: <redacted value 1>}"), "{diff}");
    }

    #[test]
    fn a_short_secret_gets_no_hash() {
        let diff = yaml_diff("", "dsn: postgres://u:hunter2@db/x\npassword: hunter2\n");
        assert!(!diff.contains("sha256"), "{diff}");
        assert!(!diff.contains("hunter2"), "{diff}");
    }

    #[test]
    fn every_spelling_is_masked_or_the_diff_is_withheld() {
        let pem = "-----BEGIN PRIVATE KEY-----\\npl4ntedAAAA/BBBBBBBBBBBB\\npl4nt==\\n-----END PRIVATE KEY-----\\n";
        for (yaml, withheld) in [
            ("password: 'pl4nted''q\"x'\n".to_string(), false),
            ("password: \"pl4nted'q\\\"x\\\\y\"\n".to_string(), false),
            (format!("apple_private_key: \"{pem}\"\n"), false),
            (
                "password: |-\n  pl4nted-one\n  pl4nted-two\n".to_string(),
                false,
            ),
            (
                "password: >-\n  pl4nted one\n  pl4nted two\n".to_string(),
                true,
            ),
            ("password: \"pl4nted\\x41\\/tail\"\n".to_string(), true),
            ("password: \"pl4nted-\\\n  folded\"\n".to_string(), true),
            (
                "secrets: {cookie: [pl4nted-1, pl4nted-2]}\n".to_string(),
                false,
            ),
            ("a: &s pl4nted-anchor\nsalt: *s\n".to_string(), false),
            ("password: 1234567890123456 # pl4nted\n".to_string(), false),
            (
                "dsn: postgres://u:pl4nted%2Fp%40w@db/x\nnote: pl4nted/p@w\n".to_string(),
                false,
            ),
            ("dsn: user:pl4nted@tcp(db:3306)/x\n".to_string(), false),
            ("url: https://x/hook?token=pl4nted\n".to_string(), false),
            (
                "headers: {Authorization: Bearer pl4nt}\n".to_string(),
                false,
            ),
        ] {
            let diff = yaml_diff("", &yaml);
            assert_eq!(diff.contains("withheld"), withheld, "{yaml}{diff}");
            for needle in ["pl4nt", "1234567890123456"] {
                assert!(!diff.contains(needle), "{yaml}{diff}");
            }
        }
    }

    #[test]
    fn ordinary_values_stay_readable() {
        let yaml = "strategies:\n  access_token: opaque\nttl:\n  refresh_token: 720h\ndsn: memory\nmapper_url: file:///etc/oidc.google.jsonnet\n";
        let diff = yaml_diff("", yaml);
        for line in yaml.lines() {
            assert!(diff.contains(&format!("+{line}\n")), "{diff}");
        }
    }

    #[test]
    fn every_header_value_is_masked() {
        for yaml in [
            "config:\n  headers:\n    X-Source: pl4nt\n",
            "authorization_header: Bearer pl4nt\n",
        ] {
            let diff = yaml_diff("", yaml);
            assert!(diff.contains("<redacted"), "{diff}");
            assert!(!diff.contains("pl4nt"), "{diff}");
        }
    }

    #[test]
    fn toml_comments_are_masked_and_strings_are_not() {
        let toml = r##"color = "#3b82f6"
# cookie_secret = "pl4nted"
port = 8080# pl4nted
a = "it's"# pl4nted
b = '"'# pl4nted
c = "\"#kept"# pl4nted
d = """
#kept too"""" # pl4nted
"##;
        let diff = redacted_diff("c.toml", "", toml, Format::Toml);
        assert!(!diff.contains("pl4nted"), "{diff}");
        for kept in ["\"#3b82f6\"", "\"\\\"#kept\"", "#kept too"] {
            assert!(diff.contains(kept), "{diff}");
        }
    }

    #[test]
    fn redact_uri_hides_every_credential_form() {
        for (uri, shown) in [
            (
                "smtp://mail:1025/?disable_starttls=true",
                "smtp://mail:1025/?disable_starttls=true",
            ),
            ("smtps://u:p@ss@mail:465", "smtps://***@mail:465"),
            ("u:pass@mail:465", "***@mail:465"),
            (
                "postgres://db/kratos?user=u&password=pw",
                "postgres://db/kratos?***",
            ),
            ("smtp://u:p?key=x@mail", "smtp://***"),
        ] {
            assert_eq!(redact_uri(uri), shown);
        }
    }
}
