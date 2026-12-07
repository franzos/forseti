//! Short one-time codes: 8 characters of Crockford base32 (40 bits).

use rand::RngExt;

/// Crockford base32: digits and uppercase letters without I, L, O, U.
pub(crate) const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A fresh code from 8 random bytes.
pub(crate) fn generate() -> String {
    from_bytes(rand::rng().random())
}

/// The code for `bytes`; each byte's low five bits pick one character.
pub(crate) fn from_bytes(bytes: [u8; 8]) -> String {
    bytes
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(b & 31)]))
        .collect()
}

/// The form a code is compared in: whitespace and hyphens dropped, uppercased, `O` read as `0`
/// and `I`/`L` as `1`. Six-digit codes pass through unchanged.
pub(crate) fn normalise(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_is_8_crockford_chars() {
        for _ in 0..200 {
            let code = generate();
            assert_eq!(code.len(), 8, "{code}");
            assert!(code.bytes().all(|b| ALPHABET.contains(&b)), "{code}");
        }
        assert_eq!(from_bytes([0, 1, 31, 32, 255, 18, 20, 27]), "01Z0ZJMV");
    }

    #[test]
    fn normalise_folds_case_hyphens_spaces_and_oil() {
        assert_eq!(normalise(" 7k3m-9qxa "), "7K3M9QXA");
        assert_eq!(normalise("o1i2-l3 OIL"), "011213011");
        assert_eq!(normalise("ab\tcd\nef-gh"), "ABCDEFGH");
        assert_eq!(normalise("UUUU"), "UUUU");
        assert_eq!(normalise(""), "");
    }

    #[test]
    fn legacy_six_digits_pass_through() {
        assert_eq!(normalise("012345"), "012345");
        assert_eq!(normalise(" 987654 "), "987654");
    }
}
