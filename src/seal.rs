//! AES-256-GCM sealing of secrets stored at rest, as `v1.<nonce>.<ciphertext+tag>` (URL-safe base64).

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};

use crate::secrets::Secrets;
use crate::signed_cookie::derive_subkey;

const VERSION: &str = "v1";

/// One AES key per operator secret: the first seals, any opens.
pub(crate) struct SealKey(Vec<LessSafeKey>);

impl std::fmt::Debug for SealKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SealKey(..)")
    }
}

/// `purpose` names what is sealed; `binding` ties it to one row (e.g. an identity id), and may be empty.
fn aad(purpose: &str, binding: &str) -> Vec<u8> {
    // Length prefix so no (purpose, binding) pair aliases another.
    let mut out = Vec::with_capacity(8 + purpose.len() + binding.len());
    out.extend_from_slice(&(purpose.len() as u64).to_be_bytes());
    out.extend_from_slice(purpose.as_bytes());
    out.extend_from_slice(binding.as_bytes());
    out
}

fn aes_key(key: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("32 bytes is an AES-256 key"))
}

impl SealKey {
    /// The `label` subkey of each of `secrets`.
    pub(crate) fn from_secrets(secrets: &Secrets, label: &[u8]) -> Self {
        Self(
            secrets
                .all()
                .map(|secret| aes_key(&derive_subkey(secret, label)))
                .collect(),
        )
    }

    #[cfg(test)]
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self(vec![aes_key(key)])
    }

    pub(crate) fn seal(&self, purpose: &str, binding: &str, plaintext: &[u8]) -> String {
        self.seal_with_nonce(random_bytes(), purpose, binding, plaintext)
    }

    fn seal_with_nonce(
        &self,
        nonce: [u8; NONCE_LEN],
        purpose: &str,
        binding: &str,
        plaintext: &[u8],
    ) -> String {
        let mut buf = plaintext.to_vec();
        self.0[0]
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad(purpose, binding)),
                &mut buf,
            )
            // AES-GCM refuses only inputs above 64 GiB.
            .expect("AES-GCM seal of an in-memory value");
        format!(
            "{VERSION}.{}.{}",
            URL_SAFE_NO_PAD.encode(nonce),
            URL_SAFE_NO_PAD.encode(&buf)
        )
    }

    /// The plaintext under the first key that authenticates it, or `None` on any version, format,
    /// key, purpose or binding mismatch.
    pub(crate) fn open(&self, purpose: &str, binding: &str, sealed: &str) -> Option<Vec<u8>> {
        self.open_indexed(purpose, binding, sealed)
            .map(|(_, plain)| plain)
    }

    /// `sealed` sealed under the first key, unless it already is.
    pub(crate) fn reseal(&self, purpose: &str, binding: &str, sealed: &str) -> Resealed {
        match self.open_indexed(purpose, binding, sealed) {
            None => Resealed::Unreadable,
            Some((0, _)) => Resealed::Unchanged,
            Some((_, plain)) => Resealed::New(self.seal(purpose, binding, &plain)),
        }
    }

    /// The index of the key that opens `sealed`, and the plaintext.
    fn open_indexed(&self, purpose: &str, binding: &str, sealed: &str) -> Option<(usize, Vec<u8>)> {
        let mut parts = sealed.split('.');
        let (Some(VERSION), Some(nonce), Some(body), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        let nonce: [u8; NONCE_LEN] = URL_SAFE_NO_PAD.decode(nonce).ok()?.try_into().ok()?;
        let body = URL_SAFE_NO_PAD.decode(body).ok()?;
        self.0.iter().enumerate().find_map(|(i, key)| {
            let mut buf = body.clone();
            key.open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad(purpose, binding)),
                &mut buf,
            )
            .ok()
            .map(|plain| (i, plain.to_vec()))
        })
    }
}

/// What [`SealKey::reseal`] makes of a stored value.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Resealed {
    /// Opens under the first key.
    Unchanged,
    /// Opened under a later key; this is the value sealed under the first.
    New(String),
    /// Opens under no key.
    Unreadable,
}

/// Per-store outcome of a `reseal` walk.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tally {
    pub(crate) resealed: u64,
    pub(crate) unchanged: u64,
    pub(crate) unreadable: u64,
    /// Rows whose stored value changed between the read and the compare-and-set.
    pub(crate) changed_concurrently: u64,
}

impl Tally {
    /// Counts `outcome`; returns the value to write when there is one.
    pub(crate) fn needs_write(&mut self, outcome: Resealed) -> Option<String> {
        match outcome {
            Resealed::Unchanged => self.unchanged += 1,
            Resealed::Unreadable => self.unreadable += 1,
            Resealed::New(value) => return Some(value),
        }
        None
    }

    /// Counts the compare-and-set of a value [`Self::needs_write`] returned.
    pub(crate) fn written(&mut self, swapped: bool) {
        if swapped {
            self.resealed += 1;
        } else {
            self.changed_concurrently += 1;
        }
    }
}

/// `N` bytes from the operating system's CSPRNG.
pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    use rand::TryRng as _;
    let mut buf = [0u8; N];
    // An OS without a working random source cannot mint keys or tokens safely; there is no fallback.
    rand::rngs::SysRng
        .try_fill_bytes(&mut buf)
        .expect("OS random source is available");
    buf
}

/// Lowercase hex SHA-256, the form token hashes are stored in.
#[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SealKey {
        SealKey::new(&[0x11; 32])
    }

    #[test]
    fn round_trip() {
        let k = key();
        let sealed = k.seal("totp-secret", "identity-1", b"secret bytes");
        assert!(sealed.starts_with("v1."));
        assert_eq!(
            k.open("totp-secret", "identity-1", &sealed).as_deref(),
            Some(&b"secret bytes"[..])
        );
        assert_ne!(sealed, k.seal("totp-secret", "identity-1", b"secret bytes"));
    }

    #[test]
    fn mismatches_fail_closed() {
        let k = key();
        let sealed = k.seal("totp-secret", "identity-1", b"secret bytes");
        assert!(k.open("mail-payload", "identity-1", &sealed).is_none());
        assert!(k.open("totp-secret", "identity-2", &sealed).is_none());
        assert!(
            SealKey::new(&[0x12; 32])
                .open("totp-secret", "identity-1", &sealed)
                .is_none()
        );
        assert!(
            k.open(
                "totp-secret",
                "identity-1",
                &sealed.replacen("v1.", "v2.", 1)
            )
            .is_none()
        );
        assert!(
            k.open("totp-secret", "identity-1", &format!("{sealed}.x"))
                .is_none()
        );
        assert!(
            k.open("totp-secret", "identity-1", "v1.short.body")
                .is_none()
        );
        assert!(k.open("totp-secret", "identity-1", "").is_none());
        let mut tampered = sealed.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        assert!(k.open("totp-secret", "identity-1", &tampered).is_none());
    }

    #[test]
    fn purpose_and_binding_do_not_alias() {
        let k = key();
        let sealed = k.seal("ab", "c", b"x");
        assert!(k.open("a", "bc", &sealed).is_none());
    }

    #[test]
    fn golden_vector() {
        let k = key();
        let sealed = k.seal_with_nonce([0x22; NONCE_LEN], "totp-secret", "identity-1", b"hello");
        assert_eq!(sealed, GOLDEN);
        assert_eq!(
            k.open("totp-secret", "identity-1", GOLDEN).as_deref(),
            Some(&b"hello"[..])
        );
    }

    #[test]
    fn opens_under_any_key_and_seals_under_the_first() {
        let (old, new) = ([0x31; 32], [0x32; 32]);
        let label = b"forseti::test::seal::v1";
        let list = SealKey::from_secrets(&Secrets::new(vec![new.into(), old.into()]), label);
        let under_old = SealKey::from_secrets(&Secrets::single(&old), label);
        let under_new = SealKey::from_secrets(&Secrets::single(&new), label);
        let sealed_old = under_old.seal("totp-secret", "identity-1", b"old");
        assert_eq!(
            list.open("totp-secret", "identity-1", &sealed_old)
                .as_deref(),
            Some(&b"old"[..])
        );
        assert!(
            list.open("totp-secret", "identity-2", &sealed_old)
                .is_none()
        );
        let sealed = list.seal("totp-secret", "identity-1", b"new");
        assert_eq!(
            under_new
                .open("totp-secret", "identity-1", &sealed)
                .as_deref(),
            Some(&b"new"[..])
        );
        assert!(
            under_old
                .open("totp-secret", "identity-1", &sealed)
                .is_none()
        );
        assert_eq!(
            list.seal_with_nonce([0x22; NONCE_LEN], "p", "b", b"x"),
            under_new.seal_with_nonce([0x22; NONCE_LEN], "p", "b", b"x")
        );
    }

    #[test]
    fn a_single_secret_seals_under_its_label_subkey() {
        let label = b"forseti::test::seal::v1";
        let k = SealKey::from_secrets(&Secrets::single(&[0x33; 32]), label);
        let by_subkey = SealKey::new(&derive_subkey(&[0x33; 32], label));
        assert_eq!(
            k.seal_with_nonce([0x22; NONCE_LEN], "p", "b", b"x"),
            by_subkey.seal_with_nonce([0x22; NONCE_LEN], "p", "b", b"x")
        );
    }

    // Computed independently with Python `cryptography` AESGCM.
    const GOLDEN: &str = "v1.IiIiIiIiIiIiIiIi.f5JrJa9CB5TVv9F4fU95ME_mAPOG";
}
