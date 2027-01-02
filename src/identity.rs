//! The one key a login identity (a user's email, or an admin API key name)
//! is compared and stored by.
//!
//! Before this, SQLite's `lower()` (ASCII only) decided who a user was,
//! while VDI folded Unicode case with Rust's `to_lowercase()`. An email with
//! the Kelvin sign (U+212A) was therefore a new user to the database and
//! `kate@corp.com` to VDI: it got kate's desktop and home directory
//! (audit 2027-01, P13). Every identity comparison, and everything derived
//! from an identity (user lookups, VDI accounts and container owners,
//! favourites, email-based folder access), now goes through [`key`].

use unicode_normalization::UnicodeNormalization;

/// The identity key of an email or key name: surrounding whitespace
/// removed, NFKC-normalised, then lower-cased (full Unicode), then
/// normalised again, since lower-casing can leave a string that is not
/// NFKC. `\u{212A}ate@corp.com`, `KATE@corp.com` and `kate@corp.com` all give
/// `kate@corp.com`; `ZOË@x` and `zoë@x` (composed or not) give one key.
pub fn key(identity: &str) -> String {
    let nfkc: String = identity.trim().nfkc().collect();
    nfkc.to_lowercase().nfkc().collect()
}

/// Whether two identities are the same person's: their keys are equal.
pub fn same(a: &str, b: &str) -> bool {
    key(a) == key(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    // audit 2027-01, P13
    #[test]
    fn lookalikes_and_case_variants_have_one_key() {
        for e in [
            "kate@corp.com",
            "KATE@corp.com",
            "\u{212A}ate@corp.com",
            " kate@corp.com\u{00a0}",
            "\u{FF4B}ate@corp.com", // fullwidth k
        ] {
            assert_eq!(key(e), "kate@corp.com", "{e:?}");
        }
        assert_eq!(key("ZOË@corp.com"), key("zoë@corp.com"));
        assert_eq!(key("zoe\u{0308}@corp.com"), key("zoë@corp.com"));
        assert!(same("Kate@Corp.com", "\u{212A}ATE@corp.com"));
        assert!(!same("kate@corp.com", "kate@corp.co"));
        // Plain ASCII is only lower-cased, so stored keys of ASCII emails
        // do not change.
        assert_eq!(key("Bob.Smith+x@Example.COM"), "bob.smith+x@example.com");
    }
}
