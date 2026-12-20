//! App-wide keyed quotas, built from config at boot and held in [`crate::state::AppState`].

use std::time::Duration;

use crate::config::AppConfig;
use crate::oauth::cimd::{CimdGlobalLimit, REFETCH_WINDOW};
use crate::rate_limit::{KeyedQuota, MAX_KEYS};

const HOUR: Duration = Duration::from_secs(3600);
const RESOURCE_CLAIM_START_WINDOW: Duration = Duration::from_secs(600);
const RESOURCE_CLAIM_STARTS: usize = 10;

pub(crate) struct AppLimits {
    /// Claim emails per address, on top of the route's per-IP limit, which can't bound one address.
    pub(crate) claim_recipient: KeyedQuota,
    pub(crate) invite_recipient: KeyedQuota,
    pub(crate) invite_org: KeyedQuota,
    /// First sightings of a CIMD `client_id`, shared by all callers.
    pub(crate) cimd_global: CimdGlobalLimit,
    /// One RFC 9728 re-fetch per registry resource per [`REFETCH_WINDOW`].
    pub(crate) cimd_refetch: KeyedQuota,
    /// Resource-claim link starts per identity, on top of the route's per-IP limit.
    pub(crate) resource_claim_start: KeyedQuota,
}

impl AppLimits {
    pub(crate) fn new(cfg: &AppConfig) -> Self {
        Self {
            claim_recipient: KeyedQuota::bounded(
                HOUR,
                cfg.claim_email.sends_per_recipient_per_hour,
                MAX_KEYS,
            ),
            invite_recipient: KeyedQuota::bounded(
                HOUR,
                cfg.orgs.invites_per_recipient_per_hour,
                MAX_KEYS,
            ),
            invite_org: KeyedQuota::bounded(HOUR, cfg.orgs.invites_per_org_per_hour, MAX_KEYS),
            cimd_global: CimdGlobalLimit::from_config(&cfg.oauth.cimd),
            cimd_refetch: KeyedQuota::bounded(REFETCH_WINDOW, 1, MAX_KEYS),
            resource_claim_start: KeyedQuota::bounded(
                RESOURCE_CLAIM_START_WINDOW,
                RESOURCE_CLAIM_STARTS,
                MAX_KEYS,
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AppLimits;
    use crate::config::AppConfig;

    #[test]
    fn limits_follow_each_config() {
        let mut one = AppConfig::test_fixture();
        one.orgs.invites_per_org_per_hour = 1;
        one.oauth.cimd.global_rate_per_minute = Some(1);
        let mut two = AppConfig::test_fixture();
        two.orgs.invites_per_org_per_hour = 2;
        two.oauth.cimd.global_rate_per_minute = Some(2);
        let (one, two) = (AppLimits::new(&one), AppLimits::new(&two));

        assert!(one.invite_org.admit("org"));
        assert!(!one.invite_org.admit("org"));
        assert!(two.invite_org.admit("org"));
        assert!(two.invite_org.admit("org"));
        assert!(!two.invite_org.admit("org"));

        assert!(one.cimd_global.try_admit().is_ok());
        assert!(one.cimd_global.try_admit().is_err());
        assert!(two.cimd_global.try_admit().is_ok());
        assert!(two.cimd_global.try_admit().is_ok());
        assert!(two.cimd_global.try_admit().is_err());
    }
}
