//! `FORSETI_*` variables from env files, laid over `config.toml` the way the
//! server's figment setup does at boot.

use std::path::PathBuf;

use anyhow::Context as _;
use figment::value::{Num, Value};
use toml_edit::{DocumentMut, InlineTable, Item};

const PREFIX: &str = "FORSETI_";

pub(crate) type Vars = Vec<(String, String)>;

/// The variables of every file in order; a later one replaces an earlier one
/// of the same name.
pub(crate) fn load(paths: &[PathBuf]) -> anyhow::Result<Vars> {
    let mut vars = Vars::new();
    for path in paths {
        let text = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
        let file = parse(&text)
            .map_err(|line| anyhow::anyhow!("{}:{line}: expected KEY=VALUE", path.display()))?;
        for (name, value) in file {
            vars.retain(|(seen, _)| *seen != name);
            vars.push((name, value));
        }
    }
    Ok(vars)
}

/// Docker takes a bare name from its own environment, so nothing is known about its value.
fn is_pass_through(line: &str) -> bool {
    line.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Fails with the number of the first line that is no assignment, name or comment.
fn parse(text: &str) -> Result<Vars, usize> {
    text.lines()
        .enumerate()
        .map(|(i, line)| (i + 1, line.trim()))
        .filter(|(_, line)| !line.starts_with(['#', ';']) && !is_pass_through(line))
        .map(|(number, line)| {
            let (name, value) = line.split_once('=').ok_or(number)?;
            let name = name.strip_prefix("export ").unwrap_or(name).trim();
            Ok((name.to_string(), unquote(value.trim()).to_string()))
        })
        .collect()
}

fn unquote(value: &str) -> &str {
    ['"', '\'']
        .into_iter()
        .find_map(|quote| value.strip_prefix(quote)?.strip_suffix(quote))
        .unwrap_or(value)
}

/// `audit.webhook_token` for `FORSETI_AUDIT__WEBHOOK_TOKEN`; `None` for a
/// variable the server doesn't read.
fn config_key(name: &str) -> Option<String> {
    let (prefix, key) = name.split_at_checked(PREFIX.len())?;
    let key = key.replace("__", ".").to_ascii_lowercase();
    (prefix.eq_ignore_ascii_case(PREFIX) && key.split('.').all(|part| !part.is_empty()))
        .then_some(key)
}

fn to_toml(value: Value) -> toml_edit::Value {
    match value {
        Value::String(_, s) => s.into(),
        Value::Char(_, c) => c.to_string().into(),
        Value::Bool(_, b) => b.into(),
        // Beyond i64 it only has to stay a number.
        Value::Num(_, Num::USize(n)) => {
            i64::try_from(n).map_or_else(|_| (n as f64).into(), Into::into)
        }
        Value::Num(_, Num::ISize(n)) => (n as i64).into(),
        Value::Num(_, n) => n.to_f64().unwrap_or_default().into(),
        Value::Empty(..) => "".into(),
        Value::Dict(_, dict) => dict
            .into_iter()
            .map(|(key, value)| (key, to_toml(value)))
            .collect::<InlineTable>()
            .into(),
        Value::Array(_, items) => items
            .into_iter()
            .map(to_toml)
            .collect::<toml_edit::Array>()
            .into(),
    }
}

/// Tables merge key by key; anything else is replaced.
fn merge(base: &mut Item, over: toml_edit::Value) {
    let toml_edit::Value::InlineTable(over) = over else {
        *base = Item::Value(over);
        return;
    };
    if !base.is_table_like() {
        *base = Item::Value(InlineTable::new().into());
    }
    if let Some(table) = base.as_table_like_mut() {
        for (key, value) in over {
            merge(table.entry(&key).or_insert(Item::None), value);
        }
    }
}

/// Lay the `FORSETI_*` ones of `vars` over `doc`.
pub(crate) fn overlay(doc: &mut DocumentMut, vars: &Vars) {
    // figment merges the variables with each other before the file sees them.
    let mut env = Item::Value(InlineTable::new().into());
    for (name, value) in vars {
        if let Some(key) = config_key(name) {
            let Ok(value) = value.parse::<Value>();
            merge(&mut env, to_toml(figment::util::nest(&key, value)));
        }
    }
    if let Ok(env) = env.into_value() {
        merge(doc.as_item_mut(), env);
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use figment::Figment;
    use figment::providers::{Env, Format as _, Toml};
    use serde_json::Value as Json;

    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> Vars {
        pairs
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn the_common_subset_of_the_env_file_formats_parses() {
        let text = "# comment\n\n  FORSETI_A=plain\r\nexport FORSETI_B=\"dou ble\"\nFORSETI_C='it\"s'\nFORSETI_D=a=b#c # d\nFORSETI_E=\nFORSETI_F = spaced \nFORSETI_G=\"open\nFORSETI_H=\"\"\nFORSETI_I=\"\nOTHER=$FORSETI_A\n";
        assert_eq!(
            parse(text),
            Ok(vars(&[
                ("FORSETI_A", "plain"),
                ("FORSETI_B", "dou ble"),
                ("FORSETI_C", "it\"s"),
                ("FORSETI_D", "a=b#c # d"),
                ("FORSETI_E", ""),
                ("FORSETI_F", "spaced"),
                ("FORSETI_G", "\"open"),
                ("FORSETI_H", ""),
                ("FORSETI_I", "\""),
                ("OTHER", "$FORSETI_A"),
            ]))
        );
    }

    #[test]
    fn errors_name_file_and_line_but_not_the_content() {
        let path = std::env::temp_dir().join(format!("forseti-envfile-{}", std::process::id()));
        std::fs::write(&path, "# x\n; y\nHTTP_PROXY\nA=1\npl4nted-secret\n").unwrap();
        let err = format!("{:#}", load(std::slice::from_ref(&path)).unwrap_err());
        assert_eq!(err, format!("{}:5: expected KEY=VALUE", path.display()));
        std::fs::remove_file(&path).unwrap();
        let err = format!("{:#}", load(std::slice::from_ref(&path)).unwrap_err());
        assert!(err.starts_with(&path.display().to_string()), "{err}");
    }

    #[test]
    fn a_later_file_wins() {
        let paths = ["a", "b"].map(|n| {
            std::env::temp_dir().join(format!("forseti-envfile-{}-{n}", std::process::id()))
        });
        std::fs::write(&paths[0], "FORSETI_AUDIT={a=1}\nK=1\n").unwrap();
        std::fs::write(&paths[1], "FORSETI_AUDIT={b=2}\n").unwrap();
        let loaded = load(&paths).unwrap();
        assert_eq!(loaded, vars(&[("K", "1"), ("FORSETI_AUDIT", "{b=2}")]));
        for path in paths {
            std::fs::remove_file(path).ok();
        }
    }

    const BASE: &str = "[self]\nurl = \"http://file\"\n[audit]\nwebhook_token = \"file\"\nip_salt = \"s\"\n[oauth.scope_descriptions]\nopenid = \"o\"\n[email]\nport = 25\n[[apps]]\nname = \"a\"\n";

    const CASES: &[&[(&str, &str)]] = &[
        &[],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "plain")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "\"0123\"")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "\"a\\u0041\\n\"")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "\"bad\\q\"")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "\"a\" tail")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "'x'")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "'xy'")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "a=b&c==")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "a#b # c")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "a,b")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "  padded  ")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "trueish")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "p{w}")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "[\"new\", old, 12, true]")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "[\"a\",]")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "[\"unclosed\"")],
        &[("FORSETI_AUDIT__WEBHOOK_TOKEN", "[]")],
        &[("FORSETI_EMAIL__PORT", "587")],
        &[("FORSETI_EMAIL__PORT", "-1")],
        &[("FORSETI_EMAIL__PORT", "007")],
        &[("FORSETI_EMAIL__PORT", "1.5")],
        &[("FORSETI_EMAIL__PORT", "1.2.3")],
        &[("FORSETI_EMAIL__PORT", "1e5")],
        &[("FORSETI_EMAIL__PORT", "99999999999999999999999")],
        &[("FORSETI_EMAIL__ENABLED", "true")],
        &[("FORSETI_EMAIL__ENABLED", "False")],
        &[("forseti_email__Host", "lower")],
        &[("FORSETI_BRAND__SUPPORT_EMAIL", "a@b")],
        &[("FORSETI_NO_SUCH__KEY", "v")],
        &[("FORSETI_CONFIG_PATH", "/etc/forseti/config.toml")],
        &[("FORSETI_AUDIT_WEBHOOK_TOKEN", "single underscore")],
        &[("FORSETI_AUDIT___X", "three")],
        &[("FORSETI_AUDIT____X", "four")],
        &[("FORSETI___X", "leading"), ("FORSETI_X__", "trailing")],
        &[("FORSETI_", "nothing"), ("OTHER_AUDIT__X", "v")],
        &[("FORSETI_AUDIT", "table replaced")],
        &[("FORSETI_SELF__URL__DEEPER", "string replaced")],
        &[("FORSETI_APPS__X", "list replaced")],
        &[("FORSETI_APPS", "[{name=n, url=\"http://x\"}, {}]")],
        &[("FORSETI_OAUTH__SCOPE_DESCRIPTIONS", "{email=e, \"a:b\"=1}")],
        &[("FORSETI_AUDIT", "{webhook_token=[t], nested={x={y=z}}}")],
        &[("FORSETI_AUDIT", "{}"), ("FORSETI_NEW", "{}")],
        &[
            ("FORSETI_AUDIT", "x"),
            ("FORSETI_AUDIT__WEBHOOK_TOKEN", "t"),
        ],
        &[("FORSETI_AUDIT", "{a=1}"), ("FORSETI_AUDIT__B__C", "2")],
        &[("FORSETI_DATABASE__URL", "postgres://f:p%40w@db:5432/f?x=y")],
    ];

    const CHILD: &str = "ENVFILE_TEST_TOML";
    const MARK: &str = "figment: ";

    fn json(figment: Figment) -> Json {
        figment.extract().unwrap()
    }

    /// figment reads only the real process environment, so a child process has it.
    #[test]
    fn the_overlay_matches_figment() {
        if let Ok(toml) = std::env::var(CHILD) {
            let env = Env::prefixed("FORSETI_").split("__");
            let read = json(Figment::from(Toml::string(&toml)).merge(env));
            println!("\n{MARK}{read}");
            return;
        }
        for case in CASES {
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "--nocapture"])
                .arg("envfile::tests::the_overlay_matches_figment")
                .env_clear()
                .env(CHILD, BASE)
                .envs(case.iter().copied())
                .output()
                .unwrap();
            let out = String::from_utf8(out.stdout).unwrap();
            let expected = out.lines().find_map(|l| l.strip_prefix(MARK)).expect(&out);
            let expected: Json = serde_json::from_str(expected).unwrap();

            let mut doc: DocumentMut = BASE.parse().unwrap();
            overlay(&mut doc, &vars(case));
            let ours = json(Figment::from(Toml::string(&doc.to_string())));
            assert_eq!(ours, expected, "{case:?}");
        }
    }

    #[test]
    fn a_number_beyond_i64_stays_a_number() {
        let mut doc = DocumentMut::new();
        overlay(&mut doc, &vars(&[("FORSETI_A__B", "18446744073709551615")]));
        assert!(doc["a"]["b"].is_float());
    }
}
