//! The operator cookie secrets: the first entry seals, signs and MACs, every entry opens and verifies.

#[derive(Clone)]
pub struct Secrets(Vec<Box<[u8]>>);

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secrets([redacted; {} entries])", self.0.len())
    }
}

impl Secrets {
    /// Panics on an empty list; config resolution refuses one before it gets here.
    pub fn new(entries: Vec<Box<[u8]>>) -> Self {
        assert!(!entries.is_empty(), "a secret list has at least one entry");
        Self(entries)
    }

    pub fn single(secret: &[u8]) -> Self {
        Self(vec![secret.into()])
    }

    /// The entry new values are sealed, signed and MAC'd under.
    pub fn first(&self) -> &[u8] {
        &self.0[0]
    }

    /// Every entry, first one first.
    pub fn all(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.0.iter().map(|s| &**s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_is_the_first_entry_and_all_keeps_order() {
        let s = Secrets::new(vec![b"a".as_slice().into(), b"b".as_slice().into()]);
        assert_eq!(s.first(), b"a");
        assert_eq!(s.all().collect::<Vec<_>>(), [b"a".as_slice(), b"b"]);
        assert_eq!(Secrets::single(b"x").all().len(), 1);
    }

    #[test]
    fn debug_hides_the_entries() {
        let s = Secrets::new(vec![
            b"s3cret-one".as_slice().into(),
            b"two".as_slice().into(),
        ]);
        assert_eq!(format!("{s:?}"), "Secrets([redacted; 2 entries])");
    }

    #[test]
    #[should_panic(expected = "at least one entry")]
    fn an_empty_list_is_refused() {
        let _ = Secrets::new(Vec::new());
    }
}
