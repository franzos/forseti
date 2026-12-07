//! One event in the body of `POST /posix/v1/offline_audit`
//! (`{"events": [OfflineAuditEvent, ...]}`). The daemon queues and sends it,
//! Forseti decodes it, both with this type.
//!
//! Decoding accepts the rows hosts queued before this type existed:
//! `result` as `ok`/`deny` and `occurred_at` as a number of seconds.

use std::fmt;

use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineAuditEvent {
    pub username: String,
    #[serde(default)]
    pub result: OfflineAuditResult,
    /// Coarse refusal tag (`no_cred`, `locked_out`, ...); never the passphrase.
    #[serde(default)]
    pub reason: String,
    /// Unix seconds; 0 when unknown.
    #[serde(default, deserialize_with = "secs_or_text")]
    pub occurred_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum OfflineAuditResult {
    #[serde(rename = "success", alias = "ok")]
    Success,
    #[serde(rename = "denied", alias = "deny")]
    Denied,
    #[default]
    #[serde(rename = "unknown", other)]
    Unknown,
}

/// An integer or a numeric string; anything else is 0.
fn secs_or_text<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    struct Secs;

    impl<'de> Visitor<'de> for Secs {
        type Value = i64;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("unix seconds")
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<i64, E> {
            Ok(v)
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<i64, E> {
            Ok(i64::try_from(v).unwrap_or(0))
        }

        fn visit_f64<E: de::Error>(self, _: f64) -> Result<i64, E> {
            Ok(0)
        }

        fn visit_bool<E: de::Error>(self, _: bool) -> Result<i64, E> {
            Ok(0)
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<i64, E> {
            Ok(v.trim().parse().unwrap_or(0))
        }

        fn visit_unit<E: de::Error>(self) -> Result<i64, E> {
            Ok(0)
        }

        fn visit_none<E: de::Error>(self) -> Result<i64, E> {
            Ok(0)
        }

        fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<i64, D2::Error> {
            d.deserialize_any(self)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<i64, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(0)
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<i64, A::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(0)
        }
    }

    d.deserialize_any(Secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_row_with_numeric_time_and_ok_deserialises() {
        // Exactly what the daemon queued before this type: `serde_json::json!` with `now_secs()`.
        let ok: OfflineAuditEvent = serde_json::from_str(
            r#"{"occurred_at":1767225600,"reason":"ok","result":"ok","username":"alice"}"#,
        )
        .unwrap();
        assert_eq!(
            ok,
            OfflineAuditEvent {
                username: "alice".into(),
                result: OfflineAuditResult::Success,
                reason: "ok".into(),
                occurred_at: 1_767_225_600,
            }
        );
        let deny: OfflineAuditEvent = serde_json::from_str(
            r#"{"occurred_at":1767225601,"reason":"no_cred","result":"deny","username":"bob"}"#,
        )
        .unwrap();
        assert_eq!(deny.result, OfflineAuditResult::Denied);
        assert_eq!(deny.occurred_at, 1_767_225_601);
    }

    #[test]
    fn canonical_round_trip() {
        let ev = OfflineAuditEvent {
            username: "alice".into(),
            result: OfflineAuditResult::Denied,
            reason: "locked_out".into(),
            occurred_at: 1_767_225_600,
        };
        let json = serde_json::to_value(&ev).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "username": "alice",
                "result": "denied",
                "reason": "locked_out",
                "occurred_at": 1_767_225_600,
            })
        );
        let back: OfflineAuditEvent = serde_json::from_value(json).unwrap();
        assert_eq!(back, ev);
    }

    #[test]
    fn unknown_result_is_not_an_error() {
        let ev: OfflineAuditEvent =
            serde_json::from_str(r#"{"username":"alice","result":"failure"}"#).unwrap();
        assert_eq!(ev.result, OfflineAuditResult::Unknown);
        assert_eq!(ev.occurred_at, 0);
        let ev: OfflineAuditEvent = serde_json::from_str(r#"{"username":"alice"}"#).unwrap();
        assert_eq!(ev.result, OfflineAuditResult::Unknown);
    }

    #[test]
    fn occurred_at_takes_numeric_text_and_zeroes_the_rest() {
        let at = |v: &str| {
            serde_json::from_str::<OfflineAuditEvent>(&format!(
                r#"{{"username":"a","occurred_at":{v}}}"#
            ))
            .unwrap()
            .occurred_at
        };
        assert_eq!(at(r#""1767225600""#), 1_767_225_600);
        assert_eq!(at(r#""2026-01-01T00:00:00Z""#), 0);
        assert_eq!(at("null"), 0);
        assert_eq!(at("1.5"), 0);
        assert_eq!(at("[1,[2]]"), 0);
        assert_eq!(at(r#"{"s":1}"#), 0);
        assert_eq!(at("18446744073709551615"), 0);
    }
}
