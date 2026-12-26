//! App-wide keyed quotas, built from config at boot and held in [`crate::state::AppState`].

use std::net::IpAddr;
use std::time::Duration;

use axum::response::Response;

use crate::config::{AppConfig, CimdConfig};
use crate::oauth::cimd::{
    CimdGlobalLimit, DEFAULT_CIMD_IP_RATE_PER_HOUR, DEFAULT_CIMD_IP_RATE_PER_MINUTE, LoopbackAges,
    REFETCH_WINDOW,
};
use crate::rate_limit::{self, KeyedQuota, MAX_KEYS};

const HOUR: Duration = Duration::from_secs(3600);
const RESOURCE_CLAIM_START_WINDOW: Duration = Duration::from_secs(600);
const RESOURCE_CLAIM_STARTS: usize = 10;

pub(crate) struct AppLimits {
    /// Claim emails per address, on top of the route's per-IP limit, which can't bound one address.
    pub(crate) claim_recipient: KeyedQuota,
    pub(crate) invite_recipient: KeyedQuota,
    /// Invites per org id, and invites plus domain mails per sender's identity id.
    pub(crate) invite_org: KeyedQuota,
    /// Authorization requests per IP naming a CIMD `client_id` not seen before, rejected, or
    /// evicting another requester's live `localhost` literal.
    pub(crate) cimd_ip: CimdIpLimit,
    /// First sightings of a CIMD `client_id`, shared by all callers.
    pub(crate) cimd_global: CimdGlobalLimit,
    /// Who last requested each `localhost` literal on a CIMD client's Hydra row, and when.
    pub(crate) cimd_loopback: LoopbackAges,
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
            cimd_ip: CimdIpLimit::new(&cfg.oauth.cimd),
            cimd_global: CimdGlobalLimit::from_config(&cfg.oauth.cimd),
            cimd_loopback: LoopbackAges::from_config(&cfg.oauth.cimd),
            cimd_refetch: KeyedQuota::bounded(REFETCH_WINDOW, 1, MAX_KEYS),
            resource_claim_start: KeyedQuota::bounded(
                RESOURCE_CLAIM_START_WINDOW,
                RESOURCE_CLAIM_STARTS,
                MAX_KEYS,
            ),
        }
    }
}

/// Per-IP limit from `[oauth.cimd].ip_rate_per_*`. A zero window is off.
pub(crate) struct CimdIpLimit {
    minute: KeyedQuota,
    hour: KeyedQuota,
    enabled: bool,
}

impl CimdIpLimit {
    fn new(cfg: &CimdConfig) -> Self {
        let per_minute = cfg
            .ip_rate_per_minute
            .unwrap_or(DEFAULT_CIMD_IP_RATE_PER_MINUTE);
        let per_hour = cfg
            .ip_rate_per_hour
            .unwrap_or(DEFAULT_CIMD_IP_RATE_PER_HOUR);
        let quota = |secs, limit: u32| {
            KeyedQuota::bounded(Duration::from_secs(secs), limit as usize, MAX_KEYS)
        };
        Self {
            minute: quota(60, per_minute),
            hour: quota(3600, per_hour),
            enabled: per_minute > 0 || per_hour > 0,
        }
    }

    /// `Err` is the 429. Without a client address the request is refused, as the governor
    /// layers refuse a request whose key cannot be extracted.
    pub(crate) fn admit(&self, ip: Option<IpAddr>) -> Result<(), Response> {
        if !self.enabled {
            return Ok(());
        }
        let Some(ip) = ip else {
            return Err(rate_limit::too_many_requests(None));
        };
        let key = crate::client_ip::limiter_key(ip).to_string();
        self.minute
            .try_admit(&key)
            .and_then(|()| self.hour.try_admit(&key))
            .map_err(|wait| {
                tracing::trace!("cimd: per-IP authorization limit triggered");
                rate_limit::too_many_requests(Some(rate_limit::retry_after_secs(wait)))
            })
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::{AppLimits, CimdIpLimit};
    use crate::config::{AppConfig, CimdConfig};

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

    #[test]
    fn the_cimd_limit_refuses_a_request_without_an_address() {
        let limit = CimdIpLimit::new(&CimdConfig::default());
        let refused = limit.admit(None).unwrap_err();
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(limit.admit(Some("192.0.2.7".parse().unwrap())).is_ok());

        let off = CimdIpLimit::new(&CimdConfig {
            ip_rate_per_minute: Some(0),
            ip_rate_per_hour: Some(0),
            ..Default::default()
        });
        assert!(off.admit(None).is_ok());
    }

    #[test]
    fn the_cimd_limit_admits_a_10_001st_address() {
        let limit = CimdIpLimit::new(&CimdConfig {
            ip_rate_per_minute: Some(1),
            ..Default::default()
        });
        let base = u32::from(std::net::Ipv4Addr::new(10, 0, 0, 0));
        for n in 0..10_000 {
            let ip = std::net::Ipv4Addr::from(base + n);
            assert!(limit.admit(Some(ip.into())).is_ok(), "{ip}");
        }
        let next = std::net::Ipv4Addr::from(base + 10_000);
        assert!(limit.admit(Some(next.into())).is_ok());
    }
}
