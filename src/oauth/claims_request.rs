//! The `claims` request parameter (OIDC Core 5.5) as an authorization request carries it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::consent::{SCOPE_CLAIMS, claims_for_scope};

/// The claims a request names per target, reduced to the names Forseti serves.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct ClaimsRequest {
    pub(crate) id_token: BTreeMap<String, ClaimSpec>,
    pub(crate) userinfo: BTreeMap<String, ClaimSpec>,
}

/// One requested claim (OIDC Core 5.5.1).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct ClaimSpec {
    pub(crate) essential: bool,
    pub(crate) value: Option<Value>,
    pub(crate) values: Vec<Value>,
}

/// Claim names per target.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct ClaimNames {
    pub(crate) id_token: Vec<String>,
    pub(crate) userinfo: Vec<String>,
}

/// What a consent grants through the `claims` parameter, beyond what its scope releases.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct GrantedClaims {
    /// The names the user agreed to.
    pub(crate) names: ClaimNames,
    /// The values `/userinfo` adds to what the token's scope releases.
    pub(crate) userinfo: Map<String, Value>,
}

/// The scope whose [`SCOPE_CLAIMS`] entry releases `name`.
pub(crate) fn covering_scope(name: &str) -> Option<&'static str> {
    SCOPE_CLAIMS
        .iter()
        .find(|(_, claims)| claims.contains(&name))
        .map(|(scope, _)| *scope)
}

/// `grant_scope` plus the covering scope of each name in `granted` it lacks.
pub(crate) fn effective_scope(grant_scope: &[String], granted: &ClaimNames) -> Vec<String> {
    let mut scope = grant_scope.to_vec();
    for name in granted.id_token.iter().chain(&granted.userinfo) {
        if let Some(s) = covering_scope(name)
            && !scope.iter().any(|g| g == s)
        {
            scope.push(s.to_string());
        }
    }
    scope
}

impl ClaimSpec {
    /// Whether `v` meets the spec's `value` and `values`; a spec without either admits anything.
    pub(crate) fn admits(&self, v: &Value) -> bool {
        self.value.as_ref().is_none_or(|x| x == v)
            && (self.values.is_empty() || self.values.contains(v))
    }
}

impl ClaimNames {
    pub(crate) fn is_empty(&self) -> bool {
        self.id_token.is_empty() && self.userinfo.is_empty()
    }

    /// The names whose covering scope is in `scopes`.
    pub(crate) fn within(&self, scopes: &[String]) -> Self {
        let keep = |names: &[String]| {
            names
                .iter()
                .filter(|n| covering_scope(n).is_some_and(|s| scopes.iter().any(|t| t == s)))
                .cloned()
                .collect()
        };
        Self {
            id_token: keep(&self.id_token),
            userinfo: keep(&self.userinfo),
        }
    }
}

impl ClaimsRequest {
    /// The requested names, per target, whose covering scope `requested_scope` lacks.
    pub(crate) fn extra_names(&self, requested_scope: &[String]) -> ClaimNames {
        let extra = |target: &BTreeMap<String, ClaimSpec>| {
            target
                .keys()
                .filter(|n| {
                    covering_scope(n).is_some_and(|s| !requested_scope.iter().any(|r| r == s))
                })
                .cloned()
                .collect()
        };
        ClaimNames {
            id_token: extra(&self.id_token),
            userinfo: extra(&self.userinfo),
        }
    }

    /// The ID token snapshot and the `/userinfo` additions out of `all`: what `grant_scope`
    /// releases, plus each `granted` name that is present and admitted by its spec.
    pub(crate) fn release(
        &self,
        all: Value,
        grant_scope: &[String],
        granted: &ClaimNames,
    ) -> (Value, Map<String, Value>) {
        let Value::Object(all) = all else {
            return (all, Map::new());
        };
        let mut id_token = claims_for_scope(all.clone(), grant_scope.iter().map(String::as_str));
        let extra = |names: &[String], target: &BTreeMap<String, ClaimSpec>, scoped: &Map<_, _>| {
            names
                .iter()
                .filter(|n| !scoped.contains_key(*n))
                .filter_map(|n| {
                    let v = all.get(n)?;
                    target.get(n)?.admits(v).then(|| (n.clone(), v.clone()))
                })
                .collect::<Map<_, _>>()
        };
        let userinfo = extra(&granted.userinfo, &self.userinfo, &id_token);
        let id_token_extra = extra(&granted.id_token, &self.id_token, &id_token);
        id_token.extend(id_token_extra);
        (Value::Object(id_token), userinfo)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{ClaimNames, ClaimSpec, ClaimsRequest, effective_scope};
    use crate::oauth::consent::claims_for_scope;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    fn request(id_token: &[(&str, ClaimSpec)], userinfo: &[(&str, ClaimSpec)]) -> ClaimsRequest {
        let target = |specs: &[(&str, ClaimSpec)]| {
            specs
                .iter()
                .map(|(n, s)| ((*n).to_string(), s.clone()))
                .collect()
        };
        ClaimsRequest {
            id_token: target(id_token),
            userinfo: target(userinfo),
        }
    }

    fn all() -> Value {
        json!({
            "email": "x@example.com",
            "email_verified": true,
            "name": "Jo Doe",
            "given_name": "Jo",
            "locale": "de",
            "orgs": [],
        })
    }

    #[test]
    fn release_names_one_claim_of_a_scope_not_granted() {
        let names = ClaimNames {
            id_token: strings(&["email"]),
            userinfo: strings(&["name"]),
        };
        let req = request(
            &[("email", ClaimSpec::default())],
            &[("name", ClaimSpec::default())],
        );
        let (id_token, userinfo) = req.release(all(), &strings(&["openid"]), &names);
        assert_eq!(id_token, json!({"email": "x@example.com"}));
        assert_eq!(Value::Object(userinfo), json!({"name": "Jo Doe"}));
    }

    #[test]
    fn release_applies_value_and_values_to_extra_claims_only() {
        let value = |v: Value| ClaimSpec {
            value: Some(v),
            ..ClaimSpec::default()
        };
        let values = |v: &[Value]| ClaimSpec {
            values: v.to_vec(),
            ..ClaimSpec::default()
        };
        let req = request(
            &[
                ("email", value(json!("x@example.com"))),
                ("given_name", values(&[json!("Al"), json!("Bo")])),
            ],
            &[
                ("name", value(json!("Someone Else"))),
                ("locale", values(&[json!("en"), json!("de")])),
            ],
        );
        let names = ClaimNames {
            id_token: strings(&["email", "given_name"]),
            userinfo: strings(&["name", "locale"]),
        };
        let (id_token, userinfo) = req.release(all(), &strings(&["openid"]), &names);
        assert_eq!(id_token, json!({"email": "x@example.com"}));
        assert_eq!(Value::Object(userinfo), json!({"locale": "de"}));

        // A claim a granted scope releases passes whatever its spec asks for.
        let (id_token, userinfo) = req.release(all(), &strings(&["openid", "profile"]), &names);
        assert_eq!(id_token["name"], json!("Jo Doe"));
        assert_eq!(id_token["given_name"], json!("Jo"));
        assert_eq!(id_token["email"], json!("x@example.com"));
        assert!(userinfo.is_empty());
    }

    #[test]
    fn spec_admits_by_value_and_values() {
        let spec = ClaimSpec {
            value: Some(json!("a")),
            values: vec![json!("a"), json!("b")],
            ..ClaimSpec::default()
        };
        assert!(spec.admits(&json!("a")));
        assert!(!spec.admits(&json!("b")));
        assert!(ClaimSpec::default().admits(&json!(null)));
    }

    #[test]
    fn release_omits_a_claim_the_identity_lacks() {
        let req = request(
            &[("picture", ClaimSpec::default())],
            &[
                ("website", ClaimSpec::default()),
                ("orgs", ClaimSpec::default()),
            ],
        );
        let names = ClaimNames {
            id_token: strings(&["picture"]),
            userinfo: strings(&["website", "orgs"]),
        };
        let (id_token, userinfo) = req.release(all(), &strings(&["openid", "email"]), &names);
        assert_eq!(
            id_token,
            json!({"email": "x@example.com", "email_verified": true})
        );
        assert_eq!(Value::Object(userinfo), json!({"orgs": []}));
    }

    #[test]
    fn release_without_a_request_equals_claims_for_scope() {
        for scope in [
            &["openid"][..],
            &["openid", "email"],
            &["openid", "profile", "orgs"],
        ] {
            let scope = strings(scope);
            let (id_token, userinfo) =
                ClaimsRequest::default().release(all(), &scope, &ClaimNames::default());
            let Value::Object(m) = all() else {
                unreachable!()
            };
            assert_eq!(
                id_token,
                Value::Object(claims_for_scope(m, scope.iter().map(String::as_str)))
            );
            assert!(userinfo.is_empty());
        }
    }

    #[test]
    fn effective_scope_adds_each_covering_scope_once() {
        let names = ClaimNames {
            id_token: strings(&["email", "name", "sub"]),
            userinfo: strings(&["given_name", "email_verified", "groups"]),
        };
        assert_eq!(
            effective_scope(&strings(&["openid", "groups"]), &names),
            strings(&["openid", "groups", "email", "profile"])
        );
        assert_eq!(
            effective_scope(&strings(&["openid"]), &ClaimNames::default()),
            strings(&["openid"])
        );
    }

    #[test]
    fn extra_names_skip_what_a_requested_scope_covers() {
        let req = request(
            &[
                ("sub", ClaimSpec::default()),
                ("acr", ClaimSpec::default()),
                ("email", ClaimSpec::default()),
                ("name", ClaimSpec::default()),
            ],
            &[
                ("email_verified", ClaimSpec::default()),
                ("orgs", ClaimSpec::default()),
            ],
        );
        let extra = req.extra_names(&strings(&["openid", "profile"]));
        assert_eq!(extra.id_token, strings(&["email"]));
        assert_eq!(extra.userinfo, strings(&["email_verified", "orgs"]));
        let extra = req.extra_names(&strings(&["openid", "email", "profile", "orgs"]));
        assert_eq!(extra, ClaimNames::default());
    }
}
