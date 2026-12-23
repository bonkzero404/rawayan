//! The discovery domain rule of SPEC §12.8, shared by `Discovery::new`, the
//! record codec and `rawayan-relay --domain`.

/// The longest discovery domain in bytes: it keeps a DNS reply under 512 bytes.
pub const MAX_LEN: usize = 150;

/// Whether `domain` is 1 to [`MAX_LEN`] bytes of lowercase LDH labels: each
/// label 1 to 63 bytes of `a-z`, `0-9` and `-`, not starting or ending with
/// `-`. Empty labels, so a trailing dot too, are refused. The domain is signed
/// into every record byte for byte, so it must have one spelling.
pub fn is_valid(domain: &str) -> bool {
    domain.len() <= MAX_LEN
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ldh_labels_only() {
        let at_max = format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(22));
        assert_eq!(at_max.len(), MAX_LEN);
        for good in [
            "example.org",
            "a",
            "a-b.c0.example",
            "0.example",
            at_max.as_str(),
        ] {
            assert!(is_valid(good), "{good}");
        }
        let too_long = format!("{at_max}c");
        let long_label = format!("{}.org", "a".repeat(64));
        for bad in [
            "",
            ".",
            "..",
            "a..b",
            ".example.org",
            "example.org.",
            "Example.ORG",
            "a b",
            "a_b.org",
            "-a.org",
            "a-.org",
            "exämple.org",
            long_label.as_str(),
            too_long.as_str(),
        ] {
            assert!(!is_valid(bad), "{bad}");
        }
    }
}
