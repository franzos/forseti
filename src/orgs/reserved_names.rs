//! Reserved-name denylist + the Unicode normalisation pipeline that
//! folds spoof inputs (zero-width splits, fullwidth, NBSP separators,
//! combining marks, bidi controls, cross-script homoglyphs) down to the
//! ASCII shape the denylist checks against.

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;
use unicode_security::skeleton;

/// Default name denylist. Case-insensitive substring match so an org can't
/// pose as e.g. "Microsoft Login" on member-facing surfaces. Operators
/// replace it wholesale via `[orgs].reserved_names`.
pub const RESERVED_NAMES_DEFAULT: &[&str] = &[
    "ory",
    "hydra",
    "kratos",
    "google",
    "apple",
    "microsoft",
    "github",
    "gitlab",
    "anthropic",
    "claude",
    "openai",
    "chatgpt",
    "okta",
    "auth0",
    "admin",
    "forseti",
    "portal",
    "system",
    "root",
];

/// Substring search for any reserved-name pattern in `name`, returning
/// the match (for logging only; the response doesn't echo it). Falls back to
/// [`RESERVED_NAMES_DEFAULT`] when unconfigured. Inputs are normalised first
/// (see [`normalise_for_reserved_check`]) so Unicode spoofs collapse to the
/// covered skeleton.
pub(crate) fn reserved_name_hit(configured: &Option<Vec<String>>, name: &str) -> Option<String> {
    let needle = normalise_for_reserved_check(name);
    if needle.is_empty() {
        return None;
    }
    match configured {
        Some(list) => list
            .iter()
            .find(|p| !p.is_empty() && needle.contains(&normalise_for_reserved_check(p)))
            .cloned(),
        None => RESERVED_NAMES_DEFAULT
            .iter()
            .find(|p| needle.contains(&normalise_for_reserved_check(p)))
            .map(|p| (*p).to_string()),
    }
}

/// Fold a string into the canonical shape for reserved-name matching:
///
/// 1. NFKD: collapse compatibility forms (fullwidth, ligatures) and split
///    precomposed accents into base + combining mark.
/// 2. Strip combining marks (`"Göogle"` → `"Google"`).
/// 3. Strip zero-width and bidi controls (the step-6 skeleton does not).
/// 4. Collapse whitespace runs (incl. NBSP, ideographic space) to one space.
/// 5. Lowercase: the case-sensitive skeleton needs both sides lowered to
///    line up against the lowercase denylist.
/// 6. UTS 39 confusable skeleton: fold cross-script homoglyphs.
///
/// Order matters: the skeleton leaves invisible controls / whitespace alone
/// and doesn't case-fold, so steps 3-5 must precede it.
fn normalise_for_reserved_check(input: &str) -> String {
    // NFKD also splits precomposed accents, so the combining-mark strip below
    // catches both `"Go\u{0308}ogle"` and `"Göogle"`.
    let nfkd: String = input.nfkd().collect();
    let mut stripped = String::with_capacity(nfkd.len());
    let mut last_was_space = false;
    for c in nfkd.chars() {
        if is_combining_mark(c) || is_invisible_control(c) {
            continue;
        }
        if c.is_whitespace() {
            if !last_was_space {
                stripped.push(' ');
                last_was_space = true;
            }
            continue;
        }
        last_was_space = false;
        for lc in c.to_lowercase() {
            stripped.push(lc);
        }
    }
    skeleton(stripped.trim()).collect()
}

/// Zero-width, bidi-control, variation-selector and tag characters that render
/// as nothing (or flip direction) and so could spoof a reserved name or an address.
pub(crate) fn is_invisible_control(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD            // soft hyphen
        | 0x034F          // combining grapheme joiner
        | 0x061C          // Arabic letter mark
        | 0x180E          // Mongolian vowel separator
        | 0x200B..=0x200F // ZWSP, ZWNJ, ZWJ, LRM, RLM
        | 0x2060..=0x2064 // word joiner, invisible operators
        | 0xFE00..=0xFE0F // variation selectors
        | 0xFEFF          // BOM / zero-width no-break space
        | 0x202A..=0x202E // LRE, RLE, PDF, LRO, RLO
        | 0x2066..=0x206F // LRI, RLI, FSI, PDI, deprecated format characters
        | 0xE0000..=0xE007F // tags
        | 0xE0100..=0xE01EF // variation selectors supplement
    )
}

#[cfg(test)]
mod tests {
    //! Fast cargo-test feedback on the reserved-name normalisation pipeline;
    //! DB/HTTP paths are covered by the integration suite.
    use super::*;

    /// Self-test: a plain ASCII reserved name still trips after the
    /// normalisation pipeline. Guards against accidentally over-stripping.
    #[test]
    fn reserved_plain_ascii_still_matches() {
        let hit = reserved_name_hit(&None, "Google Login");
        assert_eq!(hit.as_deref(), Some("google"));
    }

    /// An emoji's variation selector and joiner stay legitimate in a name.
    #[test]
    fn emoji_names_are_not_reserved() {
        for name in [
            "Caf\u{00E9} \u{2615}\u{FE0F}",
            "\u{1F469}\u{200D}\u{1F373} Kitchen",
        ] {
            assert_eq!(reserved_name_hit(&None, name), None, "{name}");
        }
        let hit = reserved_name_hit(&None, "Goo\u{200E}gle\u{E0061}");
        assert_eq!(hit.as_deref(), Some("google"));
    }

    /// Zero-width space split: `"Goog\u{200B}le"` should fold to "google".
    #[test]
    fn reserved_zero_width_split_is_caught() {
        let hit = reserved_name_hit(&None, "Goog\u{200B}le Account");
        assert_eq!(hit.as_deref(), Some("google"));
    }

    /// Fullwidth spoof: NFKC maps `Ｇ` → `G`, etc.
    #[test]
    fn reserved_fullwidth_is_caught() {
        let hit = reserved_name_hit(&None, "ＧＯＯＧＬＥ Sign-In");
        assert_eq!(hit.as_deref(), Some("google"));
    }

    /// NBSP-separated reserved name: U+00A0 folds to a regular space without
    /// breaking the `"microsoft"` match.
    #[test]
    fn reserved_nbsp_separated_is_caught() {
        let hit = reserved_name_hit(&None, "Microsoft\u{00A0}Login");
        assert_eq!(hit.as_deref(), Some("microsoft"));
    }

    /// Combining mark spoof: `"Go\u{0308}ogle"` decomposes to base `o` +
    /// combining diaeresis; after stripping the mark, "google" remains.
    #[test]
    fn reserved_combining_mark_is_caught() {
        let hit = reserved_name_hit(&None, "Go\u{0308}ogle Drive");
        assert_eq!(hit.as_deref(), Some("google"));
    }

    /// Bidi-control wrap: U+202E (right-to-left override) used to break
    /// rendering. Should be stripped before the substring check.
    #[test]
    fn reserved_bidi_control_is_stripped() {
        let hit = reserved_name_hit(&None, "Goo\u{202E}gle\u{202C}");
        assert_eq!(hit.as_deref(), Some("google"));
    }

    /// Cyrillic-homoglyph spoof: `"Gооgle"` swaps the two ASCII `o`s for
    /// Cyrillic U+043E (`о`). NFKD/case-folding alone left these distinct;
    /// the UTS 39 skeleton folds both onto the same representative, so the
    /// candidate now collapses to the reserved-name skeleton.
    #[test]
    fn reserved_cyrillic_homoglyph_is_caught() {
        let hit = reserved_name_hit(&None, "G\u{043E}\u{043E}gle Sign-In");
        assert_eq!(hit.as_deref(), Some("google"));
    }

    /// Cyrillic-homoglyph spoof of a privilege name: `"аdmin"` leads with
    /// Cyrillic U+0430 (`а`) for ASCII `a`.
    #[test]
    fn reserved_cyrillic_admin_is_caught() {
        let hit = reserved_name_hit(&None, "\u{0430}dmin Console");
        assert_eq!(hit.as_deref(), Some("admin"));
    }

    /// Honest non-matching name passes through untouched.
    #[test]
    fn unreserved_name_does_not_match() {
        let hit = reserved_name_hit(&None, "Acme MCP Server");
        assert!(hit.is_none());
    }

    /// Empty / whitespace-only names short-circuit without a match — an
    /// absent name isn't a reserved-name hit (emptiness is rejected by
    /// the caller's own validation downstream).
    #[test]
    fn empty_name_does_not_match() {
        assert!(reserved_name_hit(&None, "").is_none());
        assert!(reserved_name_hit(&None, "   \u{00A0}\u{200B}  ").is_none());
    }

    #[test]
    fn reserved_forseti_is_caught() {
        let hit = reserved_name_hit(&None, "Forseti");
        assert_eq!(hit.as_deref(), Some("forseti"));
    }

    /// `"F\u{043E}rseti"` swaps the ASCII `o` for Cyrillic U+043E (`о`).
    #[test]
    fn reserved_forseti_cyrillic_homoglyph_is_caught() {
        let hit = reserved_name_hit(&None, "F\u{043E}rseti");
        assert_eq!(hit.as_deref(), Some("forseti"));
    }

    #[test]
    fn org_name_acme_corp_does_not_match() {
        assert!(reserved_name_hit(&None, "Acme Corp").is_none());
    }
}
