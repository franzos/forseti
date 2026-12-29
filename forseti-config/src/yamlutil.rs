use std::path::Path;

use rand::{RngExt, distr::Alphanumeric};
use serde_json::Map;
use serde_json::Value;
use toml_edit::DocumentMut;

// ---------------------------------------------------------------------------
// YAML navigation helpers (mirror how the codebase walks serde_json::Value).
// ---------------------------------------------------------------------------

pub(crate) fn dig<'a>(root: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut cur = root;
    for key in path {
        cur = cur.get(*key)?;
    }
    Some(cur)
}

pub(crate) fn dig_str<'a>(root: &'a Value, path: &[&str]) -> Option<&'a str> {
    dig(root, path).and_then(Value::as_str)
}

pub(crate) fn dig_bool(root: &Value, path: &[&str]) -> Option<bool> {
    dig(root, path).and_then(Value::as_bool)
}

/// Mutable sibling of `dig`: walk `path` through nested mappings, returning the
/// leaf slot. `None` if any segment is missing or not a mapping.
pub(crate) fn dig_mut<'a>(root: &'a mut Value, path: &[&str]) -> Option<&'a mut Value> {
    let mut cur = root;
    for key in path {
        cur = cur.as_object_mut()?.get_mut(*key)?;
    }
    Some(cur)
}

/// Like `dig_mut`, but creates intermediate mappings (replacing any non-mapping
/// segment) as it descends, so the leaf slot always exists. Fresh leaves start
/// as `Value::Null` for the caller to overwrite.
pub(crate) fn dig_mut_or_insert<'a>(root: &'a mut Value, path: &[&str]) -> &'a mut Value {
    let mut cur = root;
    for key in path {
        if !cur.is_object() {
            *cur = Value::Object(Map::new());
        }
        let map = cur.as_object_mut().expect("just ensured a mapping");
        cur = map.entry((*key).to_string()).or_insert(Value::Null);
    }
    cur
}

pub(crate) use forseti_common::is_placeholder;

/// Every entry of a `secrets.*`-shaped node, in document order. Accepts
/// either the normal sequence form or a bare string (treated as a
/// single-entry list) so callers don't need to special-case malformed input.
pub(crate) fn secret_entries<'a>(root: &'a Value, path: &[&str]) -> Vec<&'a str> {
    match dig(root, path) {
        Some(Value::Array(seq)) => seq.iter().filter_map(Value::as_str).collect(),
        Some(Value::String(s)) => vec![s.as_str()],
        _ => Vec::new(),
    }
}

/// Strict booleans keep YAML 1.1 spellings like `yes`/`on` as strings, which
/// is how Kratos and Hydra (YAML 1.2) read them. Errors carry a position and
/// no snippet: the quoted lines could hold secrets.
pub fn parse_yaml(text: &str) -> Result<Value, serde_saphyr::DeserializeError> {
    serde_saphyr::from_str_with_options(
        text,
        serde_saphyr::options! { strict_booleans: true, with_snippet: false },
    )
}

/// Long single-line scalars (DSNs, webhook URLs) stay plain instead of being
/// folded into `>-` blocks; multi-line ones still get `|`.
pub fn to_yaml(value: &Value) -> Result<String, serde_saphyr::SerializeError> {
    let options = serde_saphyr::ser_options! { folded_wrap_chars: usize::MAX };
    serde_saphyr::to_string_with_options(value, options)
}

/// `TomlError`'s own `Display` quotes the offending line, which could hold a secret.
pub(crate) fn parse_toml(text: &str) -> anyhow::Result<DocumentMut> {
    text.parse().map_err(|e: toml_edit::TomlError| {
        let at = e.span().map_or(0, |s| s.start);
        let line = text.bytes().take(at).filter(|b| *b == b'\n').count() + 1;
        anyhow::anyhow!("invalid TOML at line {line}: {}", e.message())
    })
}

pub(crate) fn load_yaml(path: &Path) -> anyhow::Result<Value> {
    let display = path.display();
    let text = std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("{display}: {e}"))?;
    let value = parse_yaml(&text).map_err(|e| anyhow::anyhow!("{display}: invalid YAML: {e}"))?;
    Ok(value)
}

/// Quote an operator value as a safe single-line YAML double-quoted scalar so
/// it can't break out of scalar position and inject sibling keys. Hand-rolled
/// because the serializer emits a multi-line block scalar for newline-bearing
/// strings, which would be invalid inline; `init` rejects those
/// anyway, but the escaping keeps this robust on its own.
pub fn yaml_scalar(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}') => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Reject operator values carrying control chars or newlines before they reach
/// the templated YAML (single-line URLs/DSNs/SMTP URIs never need them), and
/// they're the vector for scalar-breakout key injection.
pub(crate) fn reject_control_chars(label: &str, value: &str) -> Result<(), String> {
    if value.chars().any(char::is_control) {
        return Err(format!(
            "invalid value for {label}: control characters not allowed"
        ));
    }
    Ok(())
}

/// CSPRNG-backed alphanumeric secret of exactly `len` chars. `rand::rng()` is
/// `ThreadRng`, seeded from the OS RNG, the same source the rest of the crate
/// uses for tokens (`csrf.rs`, `admin/hosts.rs`).
pub(crate) fn random_secret(len: usize) -> String {
    rand::rng()
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

/// 256 CSPRNG bits as hex, the form `[security].cookie_secret` takes.
pub(crate) fn random_hex_secret() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quoted_scalar_with_characters_yaml_forbids_reads_back() {
        for s in ["a\u{fffe}b", "\u{ffff}", "\u{0}\u{1b}\u{85}"] {
            let doc = parse_yaml(&format!("k: {}\n", yaml_scalar(s))).expect(s);
            assert_eq!(dig_str(&doc, &["k"]), Some(s));
        }
    }
}
