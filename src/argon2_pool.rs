//! Argon2id hashing of passwords and client secrets, off the async runtime and bounded by a
//! semaphore of permits. Inputs are hashed byte for byte; callers normalise them first.

use std::sync::Arc;
use std::time::Duration;

use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

// OWASP Password Storage Cheat Sheet, first Argon2id configuration.
const M_KIB: u32 = 19_456;
const T: u32 = 2;
const P: u32 = 1;

/// Verified when there is no usable hash, so a refusal costs as long as a real verify.
const DUMMY_PHC: &str = "$argon2id$v=19$m=19456,t=2,p=1$c1NSVVc4ODVMSk9RdGZJOGgxdmduZw$7NbJXi95HFEt7hF767fIYjodMRP3AW8Zzccp8Ropi7c";

/// Longest wait for a hashing permit before the request is answered as busy.
pub(crate) const PERMIT_WAIT: Duration = Duration::from_secs(3);

/// Why a hash or verify did not produce an answer.
#[derive(Debug)]
pub(crate) enum HashError {
    /// No permit freed up within [`PERMIT_WAIT`]; the caller answers "busy, try again".
    Busy,
    Failed(anyhow::Error),
}

impl std::fmt::Display for HashError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => f.write_str("Argon2 hashing is at capacity"),
            Self::Failed(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for HashError {}

/// One permit per available CPU.
pub(crate) fn permits() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(
        std::thread::available_parallelism().map_or(1, usize::from),
    ))
}

fn hasher() -> Argon2<'static> {
    let params = Params::new(M_KIB, T, P, None).expect("static Argon2 params are valid");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// A permit for one Argon2 run, waiting at most [`PERMIT_WAIT`]. Owned so it travels into the
/// blocking task and is released only when the hash finishes, not when the request is dropped.
async fn permit(permits: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, HashError> {
    match tokio::time::timeout(PERMIT_WAIT, permits.clone().acquire_owned()).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(_)) => Err(HashError::Failed(anyhow::anyhow!("hash semaphore closed"))),
        Err(_) => Err(HashError::Busy),
    }
}

/// Argon2id PHC string for `secret`, on the calling thread.
pub(crate) fn hash_blocking(secret: &[u8]) -> anyhow::Result<String> {
    hasher()
        .hash_password(secret)
        .map(|h| h.to_string())
        .map_err(|e| anyhow::anyhow!("argon2 hash: {e}"))
}

/// Argon2id PHC string for `secret`, hashed on the blocking pool once a permit is free.
pub(crate) async fn hash(permits: &Arc<Semaphore>, secret: String) -> Result<String, HashError> {
    let permit = permit(permits).await?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        hash_blocking(secret.as_bytes()).map_err(HashError::Failed)
    })
    .await
    .map_err(|e| HashError::Failed(anyhow::anyhow!("argon2 hash task: {e}")))?
}

/// An Argon2 PHC string with salt, hash and usable parameters; anything else fails
/// `verify_password` before any hashing work.
fn verifiable(phc: &PasswordHash) -> bool {
    Algorithm::try_from(phc.algorithm.as_str()).is_ok()
        && phc.salt.is_some()
        && phc.hash.is_some()
        && Params::try_from(phc).is_ok()
}

/// Whether `secret` matches `phc`, on the blocking pool once a permit is free. A missing,
/// unreadable, incomplete or non-Argon2 `phc` costs one verify of [`DUMMY_PHC`] and answers `false`.
pub(crate) async fn verify(
    permits: &Arc<Semaphore>,
    secret: String,
    phc: Option<String>,
) -> Result<bool, HashError> {
    let permit = permit(permits).await?;
    #[cfg(test)]
    let counted = Arc::clone(permits);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let matched = verify_blocking(secret.as_bytes(), phc.as_deref());
        #[cfg(test)]
        argon2_runs::record(&counted);
        matched
    })
    .await
    .map_err(|e| HashError::Failed(anyhow::anyhow!("argon2 verify task: {e}")))
}

fn verify_blocking(secret: &[u8], phc: Option<&str>) -> bool {
    let dummy = || {
        let parsed = PasswordHash::new(DUMMY_PHC).expect("DUMMY_PHC is a valid PHC string");
        let _ = hasher().verify_password(b"", &parsed);
        false
    };
    let Some(phc) = phc else {
        return dummy();
    };
    let parsed = match PasswordHash::new(phc) {
        Ok(p) if verifiable(&p) => p,
        Ok(p) => {
            tracing::error!(
                algorithm = %p.algorithm,
                "stored hash is not a complete Argon2 hash"
            );
            return dummy();
        }
        Err(e) => {
            tracing::error!(error = %e, "stored hash is not a PHC string");
            return dummy();
        }
    };
    hasher().verify_password(secret, &parsed).is_ok()
}

/// Argon2 verifies finished per semaphore, so a test can see that a path did the work.
#[cfg(test)]
pub(crate) mod argon2_runs {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use tokio::sync::Semaphore;

    static RUNS: Mutex<Option<HashMap<usize, usize>>> = Mutex::new(None);

    fn key(permits: &Arc<Semaphore>) -> usize {
        Arc::as_ptr(permits) as usize
    }

    pub(super) fn record(permits: &Arc<Semaphore>) {
        let mut runs = RUNS.lock().unwrap();
        *runs
            .get_or_insert_with(HashMap::new)
            .entry(key(permits))
            .or_default() += 1;
    }

    pub(crate) fn count(permits: &Arc<Semaphore>) -> usize {
        RUNS.lock()
            .unwrap()
            .as_ref()
            .and_then(|m| m.get(&key(permits)).copied())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn permits(n: usize) -> Arc<Semaphore> {
        Arc::new(Semaphore::new(n))
    }

    #[tokio::test]
    async fn phc_carries_owasp_parameters() {
        let permits = permits(1);
        let phc = hash(&permits, "correct horse".into()).await.unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{phc}");
        assert!(
            verify(&permits, "correct horse".into(), Some(phc.clone()))
                .await
                .unwrap()
        );
        assert!(
            !verify(&permits, "wrong horse".into(), Some(phc))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn hash_minted_by_argon2_0_5_still_verifies() {
        // Minted by argon2 0.5.3 through `hash_blocking`.
        let stored = "$argon2id$v=19$m=19456,t=2,p=1$N72Q7+zKBw4A95imD1s0SQ$usM4ni0EqER4QRpoA2mBtR8iV3jFwZcNbMI1a+t/esE";
        let permits = permits(1);
        assert!(
            verify(
                &permits,
                "correct horse battery staple".into(),
                Some(stored.into())
            )
            .await
            .unwrap()
        );
        assert!(
            !verify(
                &permits,
                "correct horse battery".into(),
                Some(stored.into())
            )
            .await
            .unwrap()
        );
    }

    #[test]
    fn new_hashes_keep_salt_and_output_length() {
        let phc = hash_blocking(b"correct horse").unwrap();
        let parsed = PasswordHash::new(&phc).unwrap();
        assert_eq!(parsed.salt.unwrap().len(), 16);
        assert_eq!(parsed.hash.unwrap().len(), 32);
    }

    #[tokio::test]
    async fn inputs_are_hashed_byte_for_byte() {
        let permits = permits(1);
        let composed = "caf\u{e9}";
        let decomposed = "cafe\u{301}";
        let phc = hash(&permits, composed.into()).await.unwrap();
        assert!(
            verify(&permits, composed.into(), Some(phc.clone()))
                .await
                .unwrap()
        );
        assert!(
            !verify(&permits, decomposed.into(), Some(phc))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn incomplete_argon2_hashes_cost_a_dummy_verify_and_never_match() {
        let permits = permits(1);
        let incomplete = [
            "$argon2id$v=19$m=19456,t=2,p=1",
            "$argon2id$v=19$m=19456,t=2,p=1$c1NSVVc4ODVMSk9RdGZJOGgxdmduZw",
            "$argon2id$v=19$m=1,t=2,p=1$c1NSVVc4ODVMSk9RdGZJOGgxdmduZw$7NbJXi95HFEt7hF767fIYjodMRP3AW8Zzccp8Ropi7c",
        ];
        for stored in incomplete {
            let parsed = PasswordHash::new(stored).expect("parses as PHC");
            assert!(!verifiable(&parsed), "{stored}");
            let started = std::time::Instant::now();
            assert!(
                !verify(&permits, "x".into(), Some(stored.into()))
                    .await
                    .unwrap(),
                "{stored}"
            );
            assert!(
                started.elapsed() >= Duration::from_millis(5),
                "{stored} answered without Argon2 work"
            );
        }
        assert!(verifiable(&PasswordHash::new(DUMMY_PHC).unwrap()));
    }

    #[tokio::test]
    async fn unusable_stored_hashes_never_verify() {
        let permits = permits(1);
        let md5 = "$md5$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA";
        assert!(PasswordHash::new(md5).is_ok(), "parses, but is not Argon2");
        for stored in ["not a phc", "", md5] {
            assert!(
                !verify(&permits, "x".into(), Some(stored.into()))
                    .await
                    .unwrap(),
                "{stored:?}"
            );
        }
    }

    #[tokio::test]
    async fn waiting_for_a_permit_is_bounded() {
        let permits = permits(0);
        let started = std::time::Instant::now();
        assert!(matches!(
            hash(&permits, "correct horse".into()).await,
            Err(HashError::Busy)
        ));
        assert!(matches!(
            verify(&permits, "correct horse".into(), None).await,
            Err(HashError::Busy)
        ));
        assert!(started.elapsed() >= PERMIT_WAIT * 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_abandoned_request_keeps_its_permit_until_the_hash_ends() {
        let permits = permits(1);
        let task = tokio::spawn({
            let permits = permits.clone();
            async move { hash(&permits, "correct horse".into()).await }
        });
        while permits.available_permits() > 0 {
            tokio::task::yield_now().await;
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(permits.available_permits(), 0, "hash still running");
        tokio::time::timeout(Duration::from_secs(60), async {
            while permits.available_permits() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the permit comes back once the hash finishes");
    }

    #[test]
    fn dummy_hash_has_live_parameters_and_never_matches() {
        assert!(DUMMY_PHC.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        let parsed = PasswordHash::new(DUMMY_PHC).unwrap();
        let (dummy, live) = (
            Params::try_from(&parsed).unwrap(),
            hasher().params().clone(),
        );
        assert_eq!(
            (dummy.m_cost(), dummy.t_cost(), dummy.p_cost()),
            (live.m_cost(), live.t_cost(), live.p_cost())
        );
        assert_eq!(parsed.hash.unwrap().len(), Params::DEFAULT_OUTPUT_LEN);
        assert!(!verify_blocking(b"", None));
        assert!(!verify_blocking(b"anything", None));
    }
}
