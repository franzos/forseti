//! Self-service errors the `/error?id=` page explains, keyed by Kratos's error ids.

use crate::backend::identity::SelfServiceError;

pub(super) const FLOW_EXPIRED: &str = "self_service_flow_expired";
pub(super) const CSRF_VIOLATION: &str = "security_csrf_violation";
pub(super) const REGISTRATION_DISABLED: &str = "self_service_flow_disabled";
/// A blocking flow hook failed. Kratos answers with a generic 502 here; it has no error id for it.
pub(super) const WEBHOOK_REQUEST_FAILED: &str = "webhook_request_failed";

/// (id, message, reason) in Kratos's wording.
const ERRORS: &[(&str, &str, &str)] = &[
    (
        FLOW_EXPIRED,
        "self-service flow expired",
        "The self-service flow expired, initialize a new one.",
    ),
    (
        CSRF_VIOLATION,
        "the request was rejected to protect you from Cross-Site-Request-Forgery",
        "Please retry the flow and optionally clear your cookies. The request was rejected to protect you from Cross-Site-Request-Forgery (CSRF) which could cause account takeover, leaking personal information, and other serious security issues.",
    ),
    (
        REGISTRATION_DISABLED,
        "registration flow disabled",
        "Registration is not allowed because it was disabled.",
    ),
    (
        WEBHOOK_REQUEST_FAILED,
        "a third-party upstream service responded improperly",
        "A third-party upstream service responded improperly. Please try again later.",
    ),
];

pub(super) fn lookup(id: &str) -> Option<SelfServiceError> {
    ERRORS
        .iter()
        .find(|(known, _, _)| *known == id)
        .map(|(id, message, reason)| SelfServiceError {
            id: Some((*id).to_string()),
            message: Some((*message).to_string()),
            reason: Some((*reason).to_string()),
        })
}

/// The `/error` URL for one of the ids above.
pub(super) fn url(id: &str) -> String {
    format!("/error?id={id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_ids_resolve_and_others_do_not() {
        for id in [
            FLOW_EXPIRED,
            CSRF_VIOLATION,
            REGISTRATION_DISABLED,
            WEBHOOK_REQUEST_FAILED,
        ] {
            let e = lookup(id).expect("listed");
            assert_eq!(e.id.as_deref(), Some(id));
            assert!(e.message.is_some_and(|m| !m.is_empty()));
            assert!(e.reason.is_some_and(|r| !r.is_empty()));
        }
        assert_eq!(lookup("00000000-0000-4000-8000-000000000000"), None);
        assert_eq!(url(FLOW_EXPIRED), "/error?id=self_service_flow_expired");
        let disabled = lookup("self_service_flow_disabled").expect("listed");
        assert_eq!(
            (disabled.message.as_deref(), disabled.reason.as_deref()),
            (
                Some("registration flow disabled"),
                Some("Registration is not allowed because it was disabled.")
            )
        );
        assert_eq!(
            url(WEBHOOK_REQUEST_FAILED),
            "/error?id=webhook_request_failed"
        );
        let failed = lookup("webhook_request_failed").expect("listed");
        assert_eq!(
            failed.reason.as_deref(),
            Some("A third-party upstream service responded improperly. Please try again later.")
        );
    }
}
