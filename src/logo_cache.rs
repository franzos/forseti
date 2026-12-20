//! In-process cache for served logo blobs, bounded by total bytes and a TTL.
//!
//! Shared by org logos and OAuth-client logos; keys are namespaced by
//! [`org_key`] / [`client_key`] so the two id spaces can't collide.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;

pub(crate) const DEFAULT_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Bounds how long another instance can serve a logo that was replaced or removed.
pub(crate) const DEFAULT_TTL: Duration = Duration::from_secs(60);

pub(crate) fn org_key(org_id: &str) -> String {
    format!("org:{org_id}")
}

pub(crate) fn client_key(client_id: &str) -> String {
    format!("client:{client_id}")
}

pub(crate) struct CachedLogo {
    pub(crate) etag: String,
    pub(crate) content_type: String,
    pub(crate) bytes: Bytes,
}

impl CachedLogo {
    fn weight(&self) -> u32 {
        let total = self.bytes.len() + self.etag.len() + self.content_type.len() + 64;
        u32::try_from(total).unwrap_or(u32::MAX)
    }
}

#[derive(Clone)]
pub(crate) struct LogoCache(moka::sync::Cache<String, Arc<CachedLogo>>);

impl LogoCache {
    fn new(max_total_bytes: u64, ttl: Duration) -> Self {
        Self(
            moka::sync::Cache::builder()
                .weigher(|_key: &String, logo: &Arc<CachedLogo>| logo.weight())
                .max_capacity(max_total_bytes)
                .time_to_live(ttl)
                .build(),
        )
    }

    pub(crate) fn get(&self, key: &str) -> Option<Arc<CachedLogo>> {
        self.0.get(key)
    }

    pub(crate) fn insert(&self, key: String, logo: Arc<CachedLogo>) {
        self.0.insert(key, logo);
    }

    pub(crate) fn remove(&self, key: &str) {
        self.0.invalidate(key);
    }
}

impl Default for LogoCache {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_TOTAL_BYTES, DEFAULT_TTL)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn logo(bytes: usize) -> Arc<CachedLogo> {
        Arc::new(CachedLogo {
            etag: "\"e\"".to_string(),
            content_type: "image/png".to_string(),
            bytes: Bytes::from(vec![0u8; bytes]),
        })
    }

    #[test]
    fn key_namespaces_dont_collide() {
        assert_ne!(org_key("x"), client_key("x"));
    }

    #[test]
    fn get_hits_after_insert() {
        let cache = LogoCache::default();
        cache.insert("o1".to_string(), logo(4));
        let hit = cache.get("o1").expect("cache hit");
        assert_eq!(hit.bytes.len(), 4);
    }

    #[test]
    fn get_misses_unknown_key() {
        let cache = LogoCache::default();
        assert!(cache.get("nope").is_none());
    }

    #[test]
    fn weight_counts_body_and_metadata() {
        assert_eq!(logo(100).weight(), 100 + 3 + 9 + 64);
    }

    #[test]
    fn total_byte_ceiling_is_enforced() {
        let per_entry = u64::from(logo(1_000).weight());
        let cache = LogoCache::new(per_entry * 3, DEFAULT_TTL);
        for i in 0..10 {
            cache.insert(format!("o{i}"), logo(1_000));
        }
        cache.0.run_pending_tasks();

        assert!(cache.0.weighted_size() <= per_entry * 3);
        assert!(cache.0.entry_count() <= 3);
    }

    #[test]
    fn entries_expire_after_ttl() {
        let cache = LogoCache::new(DEFAULT_MAX_TOTAL_BYTES, Duration::from_secs(1));
        cache.insert("o1".to_string(), logo(4));
        assert!(cache.get("o1").is_some());

        std::thread::sleep(Duration::from_millis(1_500));
        assert!(cache.get("o1").is_none());
    }

    #[test]
    fn remove_invalidates_entry() {
        let cache = LogoCache::default();
        cache.insert(org_key("o1"), logo(4));
        cache.insert(client_key("o1"), logo(4));
        cache.remove(&org_key("o1"));

        assert!(cache.get(&org_key("o1")).is_none());
        assert!(cache.get(&client_key("o1")).is_some());
    }
}
