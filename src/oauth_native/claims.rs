//! Parsing of the `claims` request parameter (OIDC Core 5.5). Members, names and specs Forseti
//! does not understand are ignored, as 5.5 requires.

use std::collections::BTreeMap;

use forseti_common::SUPPORTED_CLAIMS;
use serde_json::Value;

use crate::oauth::claims_request::{ClaimNames, ClaimSpec, ClaimsRequest, covering_scope};

/// Names kept under `id_token` that no scope covers.
const ID_TOKEN_ONLY: [&str; 2] = ["sub", "acr"];
/// The stored flow row nests the request further and is read back under serde_json's limit.
const MAX_VALUE_DEPTH: usize = 4;

/// `None` when `raw` is not a JSON object.
pub(super) fn parse(raw: &str) -> Option<ClaimsRequest> {
    let Ok(Value::Object(top)) = serde_json::from_str::<Value>(raw) else {
        return None;
    };
    Some(ClaimsRequest {
        id_token: target(top.get("id_token"), true),
        userinfo: target(top.get("userinfo"), false),
    })
}

fn target(members: Option<&Value>, id_token: bool) -> BTreeMap<String, ClaimSpec> {
    let Some(Value::Object(members)) = members else {
        return BTreeMap::new();
    };
    members
        .iter()
        .filter(|(name, _)| served(name, id_token))
        .filter_map(|(name, spec)| Some((name.clone(), spec_of(spec)?)))
        .collect()
}

fn served(name: &str, id_token: bool) -> bool {
    (id_token && ID_TOKEN_ONLY.contains(&name))
        || (SUPPORTED_CLAIMS.contains(&name) && covering_scope(name).is_some())
}

fn spec_of(spec: &Value) -> Option<ClaimSpec> {
    match spec {
        Value::Null => Some(ClaimSpec::default()),
        Value::Object(o)
            if ["value", "values"]
                .iter()
                .any(|k| o.get(*k).is_some_and(|v| depth(v) > MAX_VALUE_DEPTH)) =>
        {
            None
        }
        Value::Object(o) => Some(ClaimSpec {
            essential: o.get("essential").and_then(Value::as_bool).unwrap_or(false),
            value: o.get("value").filter(|v| !v.is_null()).cloned(),
            values: o
                .get("values")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        }),
        _ => None,
    }
}

fn depth(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Object(o) => 1 + o.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

impl ClaimsRequest {
    /// Without the names whose covering scope `client_scope` lacks; `sub` and `acr` have none.
    pub(super) fn restricted_to(mut self, client_scope: &[String]) -> Self {
        let allowed =
            |name: &str| covering_scope(name).is_none_or(|s| client_scope.iter().any(|c| c == s));
        self.id_token.retain(|name, _| allowed(name));
        self.userinfo.retain(|name, _| allowed(name));
        self
    }

    /// Whether every requested name is covered by a scope in `scope` or listed in `granted`,
    /// under either target; `sub` and `acr` need no consent.
    pub(super) fn covered_by(&self, scope: &[String], granted: &ClaimNames) -> bool {
        let id_token = self
            .id_token
            .keys()
            .filter(|name| !ID_TOKEN_ONLY.contains(&name.as_str()));
        id_token.chain(self.userinfo.keys()).all(|name| {
            covering_scope(name).is_some_and(|s| scope.iter().any(|g| g == s))
                || granted.id_token.contains(name)
                || granted.userinfo.contains(name)
        })
    }

    /// `requested` with the `id_token.acr` values: an essential list replaces it, a voluntary one
    /// is appended.
    pub(super) fn acr_values(&self, requested: &[String]) -> Vec<String> {
        let Some((essential, listed)) = self.acr() else {
            return requested.to_vec();
        };
        let mut out = if essential {
            Vec::new()
        } else {
            requested.to_vec()
        };
        for v in listed {
            if !out.iter().any(|o| o == v) {
                out.push(v.to_string());
            }
        }
        out
    }

    /// Whether an `id_token.sub` with `value` or `values` names `subject` (OIDC Core 5.5.1).
    pub(super) fn admits_sub(&self, subject: &str) -> bool {
        self.id_token
            .get("sub")
            .is_none_or(|spec| spec.admits(&Value::String(subject.to_string())))
    }

    /// Whether the session's `acr` meets an essential `id_token.acr` list: a listed level is met
    /// by a session at that level or above, as the login handler's step-up rule counts it.
    pub(super) fn admits_acr(&self, acr: Option<&str>) -> bool {
        let Some((true, listed)) = self.acr() else {
            return true;
        };
        let session = acr.and_then(aal_level);
        listed
            .iter()
            .any(|v| aal_level(v).is_some_and(|l| session.is_some_and(|s| s >= l)))
    }

    /// Whether `id_token.acr` is essential, and its `value` and `values` that are strings.
    fn acr(&self) -> Option<(bool, Vec<&str>)> {
        let spec = self.id_token.get("acr")?;
        let mut listed = Vec::new();
        for v in spec
            .value
            .iter()
            .chain(&spec.values)
            .filter_map(Value::as_str)
        {
            if !listed.contains(&v) {
                listed.push(v);
            }
        }
        (!listed.is_empty()).then_some((spec.essential, listed))
    }
}

fn aal_level(acr: &str) -> Option<u8> {
    match acr {
        "aal1" => Some(1),
        "aal2" => Some(2),
        "aal3" => Some(3),
        _ => None,
    }
}
